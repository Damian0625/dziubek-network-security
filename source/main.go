package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui/*
var assets embed.FS

type Runner func(context.Context, string, ...string) ([]byte, error)
type app struct {
	key, root string
	run       Runner
	mu        sync.Mutex
	stop      func()
	tshark    string
}
type adapter struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type stat struct {
	Protocol string `json:"protocol"`
	Packets  int    `json:"packets"`
	Bytes    uint64 `json:"bytes"`
}

type reportEntry struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified string `json:"modified"`
}

func command(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	hide(c)
	return c.Output()
}
func locate(root string) string {
	paths := []string{filepath.Join(root, "engines", "Wireshark", "tshark.exe"), filepath.Join(root, "engines", "WiresharkPortable", "App", "Wireshark", "tshark.exe"), filepath.Join(root, "engines", "WiresharkPortable", "App", "Wireshark64", "tshark.exe")}
	for _, d := range []string{"Wireshark", "Wireshark64", "WiresharkPortable/App/Wireshark", "WiresharkPortable/App/Wireshark64"} {
		paths = append(paths, filepath.Join(root, filepath.FromSlash(d), "tshark.exe"), filepath.Join(root, "engines", filepath.FromSlash(d), "tshark.exe"))
	}
	for _, k := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if p := os.Getenv(k); p != "" {
			paths = append(paths, filepath.Join(p, "Wireshark", "tshark.exe"))
		}
	}
	for _, p := range paths {
		if s, e := os.Stat(p); e == nil && !s.IsDir() {
			return p
		}
	}
	p, _ := exec.LookPath("tshark.exe")
	return p
}
func (a *app) engine() string {
	if a.tshark != "" {
		return a.tshark
	}
	return locate(a.root)
}
func (a *app) call(ctx context.Context, name string, args ...string) ([]byte, error) {
	return a.run(ctx, name, args...)
}
func (a *app) ps(ctx context.Context, script string) (json.RawMessage, error) {
	b, e := a.call(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "+script)
	if e != nil {
		return nil, e
	}
	b = []byte(strings.TrimPrefix(strings.TrimSpace(string(b)), "\ufeff"))
	if !json.Valid(b) {
		return nil, errors.New("Nieprawidłowa odpowiedź PowerShell")
	}
	return json.RawMessage(b), nil
}

const snap = `$a=@(Get-NetAdapter | Select-Object Name,InterfaceDescription,@{n='Status';e={$_.Status.ToString()}},LinkSpeed);$s=@(Get-NetAdapterStatistics | Select-Object Name,ReceivedBytes,SentBytes);$n=@(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {$_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00-00-00-00-00-00|FF-FF-FF-FF-FF-FF)$' -and $_.IPAddress -notmatch '^(224\.|239\.|255\.)'} | Select-Object IPAddress,LinkLayerAddress,@{n='State';e={$_.State.ToString()}},InterfaceIndex);$t=@(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess);$d=@(Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -First 100 Entry,Data,TimeToLive);$p=Get-Service npcap -ErrorAction SilentlyContinue;$u=@(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object {$_.InstanceId -like 'USB\VID_0CF3&PID_9271*' -or $_.FriendlyName -match 'AR9271|AWUS036NHA'} | Select-Object FriendlyName,Status,InstanceId,Class,Problem);$w=@(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name,Enabled);[pscustomobject]@{adapters=$a;stats=$s;neighbors=$n;connections=$t;dns=$d;npcap=$(if($p){$p.Status.ToString()}else{'Brak'});usb=$u;firewall=$w}|ConvertTo-Json -Depth 5 -Compress`
const audit = `$w=@(Get-NetFirewallProfile | Select-Object Name,Enabled);$s=@(Get-NetConnectionProfile | Select-Object Name,InterfaceAlias,@{n='NetworkCategory';e={$_.NetworkCategory.ToString()}});$u=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object -First 200 LocalAddress,LocalPort,OwningProcess);[pscustomobject]@{firewall=$w;profiles=$s;udp=$u}|ConvertTo-Json -Depth 4 -Compress`

var adapterLine = regexp.MustCompile(`^([0-9]+)\.\s+(.+)$`)

func parseAdapters(b []byte) []adapter {
	r := []adapter{}
	for _, line := range strings.Split(string(b), "\n") {
		m := adapterLine.FindStringSubmatch(strings.TrimSpace(line))
		if m != nil && strings.Contains(strings.ToUpper(m[2]), `\DEVICE\NPF_`) {
			r = append(r, adapter{m[1], m[2]})
		}
	}
	return r
}
func (a *app) adapters(ctx context.Context) ([]adapter, error) {
	t := a.engine()
	if t == "" {
		return nil, errors.New("Nie znaleziono TShark")
	}
	b, e := a.call(ctx, t, "-D")
	if e != nil {
		return nil, e
	}
	return parseAdapters(b), nil
}
func ownFilter() (string, error) {
	ls, e := net.InterfaceAddrs()
	if e != nil {
		return "", e
	}
	parts := []string{}
	for _, x := range ls {
		ip, _, e := net.ParseCIDR(x.String())
		if e != nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		parts = append(parts, "host "+ip.String())
	}
	if len(parts) == 0 {
		return "", errors.New("Brak lokalnych adresów IP")
	}
	return "(" + strings.Join(parts, " or ") + ")", nil
}
func protocol(s string) string {
	for _, p := range []string{"dns", "tls", "quic", "http", "icmpv6", "icmp", "tcp", "udp", "arp", "ipv6", "ip"} {
		for _, v := range strings.Split(strings.ToLower(s), ":") {
			if v == p {
				return strings.ToUpper(p)
			}
		}
	}
	return "INNE"
}
func aggregate(b []byte) []stat {
	m := map[string]stat{}
	for _, line := range strings.Split(string(b), "\n") {
		p := strings.Split(strings.TrimSpace(line), "\t")
		if len(p) != 2 {
			continue
		}
		n, e := strconv.ParseUint(p[1], 10, 32)
		if e != nil {
			continue
		}
		k := protocol(p[0])
		v := m[k]
		v.Protocol = k
		v.Packets++
		v.Bytes += n
		m[k] = v
	}
	r := []stat{}
	for _, v := range m {
		r = append(r, v)
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Protocol < r[j].Protocol })
	return r
}
func fields() []string {
	return []string{"-n", "-T", "fields", "-e", "frame.protocols", "-e", "frame.len", "-E", "separator=/t"}
}

// A synthetic ARP frame validates the installed dissector without using a live interface.
func fixturePCAP() []byte {
	var b bytes.Buffer
	put := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	put(uint32(0xa1b2c3d4))
	put(uint16(2))
	put(uint16(4))
	put(uint32(0))
	put(uint32(0))
	put(uint32(65535))
	put(uint32(1))
	frame := []byte{255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2}
	put(uint32(1))
	put(uint32(0))
	put(uint32(len(frame)))
	put(uint32(len(frame)))
	b.Write(frame)
	return b.Bytes()
}
func (a *app) selftest(ctx context.Context) (map[string]any, error) {
	t := a.engine()
	if t == "" {
		return nil, errors.New("Nie znaleziono TShark")
	}
	f, e := os.CreateTemp("", "dziubek-selftest-*.pcap")
	if e != nil {
		return nil, e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(fixturePCAP())
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return nil, e
	}
	b, e := a.call(ctx, t, append([]string{"-r", f.Name(), "-c", "1"}, fields()...)...)
	if e != nil {
		return nil, e
	}
	st := aggregate(b)
	if len(st) != 1 || st[0].Protocol != "ARP" || st[0].Packets != 1 || st[0].Bytes != 42 {
		return nil, errors.New("TShark zwrócił nieoczekiwany wynik testowego pakietu ARP")
	}
	return map[string]any{"passed": true, "message": "TShark poprawnie odczytał syntetyczny pakiet ARP (42 bajty). Nie jest to test Npcap ani Monitor Mode."}, nil
}
func (a *app) saveReport(report map[string]any) (map[string]string, error) {
	dir := filepath.Join(a.root, "reports")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	b, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		return nil, e
	}
	f, e := os.CreateTemp(dir, "Dziubek-raport-*.json")
	if e != nil {
		return nil, e
	}
	_, e = f.Write(b)
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		os.Remove(f.Name())
		return nil, e
	}
	return map[string]string{"path": f.Name()}, nil
}
// Lists saved report files without reading their contents.
func (a *app) listReports() ([]reportEntry, error) {
	dir := filepath.Join(a.root, "reports")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []reportEntry{}, nil
		}
		return nil, err
	}
	r := []reportEntry{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		r = append(r, reportEntry{Name: e.Name(), Size: info.Size(), Modified: info.ModTime().UTC().Format(time.RFC3339)})
	}
	sort.Slice(r, func(i, j int) bool { return r[i].Modified > r[j].Modified })
	return r, nil
}

// Reads one previously saved report by file name only; rejects anything that is
// not a plain file name inside the reports directory.
func (a *app) readReport(name string) (json.RawMessage, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, "/\\:") || !strings.HasSuffix(name, ".json") {
		return nil, errors.New("Nieprawidłowa nazwa raportu")
	}
	dir := filepath.Join(a.root, "reports")
	p := filepath.Join(dir, name)
	if filepath.Dir(p) != dir {
		return nil, errors.New("Nieprawidłowa nazwa raportu")
	}
	info, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("Nieprawidłowy plik raportu")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, errors.New("Uszkodzony plik raportu")
	}
	return json.RawMessage(b), nil
}

func (a *app) api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Dziubek-Key")), []byte(a.key)) != 1 {
		fail(w, 403, "Brak autoryzacji")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	post := path == "pcap" || path == "live/sample" || path == "exit" || path == "report" || path == "selftest" || path == "loopbacktest" || path == "readiness"
	if (post && r.Method != "POST") || (!post && r.Method != "GET") {
		fail(w, 405, "Niedozwolona metoda")
		return
	}
	var v any
	var e error
	switch path {
	case "engines":
		engine := a.engine()
		result := map[string]string{"tshark": engine, "root": a.root, "version": "Nie wykryto", "capture": "Nie sprawdzono"}
		if engine != "" {
			b, er := a.call(ctx, engine, "--version")
			if er != nil {
				result["version"] = "Błąd uruchomienia: " + er.Error()
			} else {
				result["version"] = strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
				ls, er := a.adapters(ctx)
				if er != nil {
					result["capture"] = "Błąd odczytu kart: " + er.Error()
				} else {
					result["capture"] = fmt.Sprintf("Wykryto kart Npcap: %d (nie jest to test przechwytywania)", len(ls))
				}
			}
		}
		v = result
	case "selftest":
		v, e = a.selftest(ctx)
	case "loopbacktest":
		v, e = a.loopbackTest(ctx)
	case "readiness":
		v, e = a.readinessAndSave(ctx)
	case "report":
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		var report map[string]any
		dec := json.NewDecoder(r.Body)
		if e = dec.Decode(&report); e != nil {
			break
		}
		if report == nil {
			e = errors.New("Pusty raport")
			break
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			e = errors.New("Nieprawidłowy raport JSON")
			break
		}
		v, e = a.saveReport(report)
	case "reports":
		v, e = a.listReports()
	case "reports/view":
		v, e = a.readReport(r.URL.Query().Get("name"))
	case "snapshot":
		v, e = a.ps(ctx, snap)
	case "audit":
		v, e = a.ps(ctx, audit)
	case "wifi":
		var b []byte
		b, e = a.call(ctx, "netsh.exe", "wlan", "show", "networks", "mode=bssid")
		v = map[string]string{"text": string(b)}
	case "live/adapters":
		v, e = a.adapters(ctx)
	case "live/sample":
		if !a.mu.TryLock() {
			fail(w, 409, "Trwa inny pomiar")
			return
		}
		defer a.mu.Unlock()
		id := r.URL.Query().Get("adapter")
		var ls []adapter
		ls, e = a.adapters(ctx)
		if e != nil {
			break
		}
		device := ""
		for _, x := range ls {
			if x.ID == id {
				device = strings.SplitN(x.Name, " (", 2)[0]
				break
			}
		}
		if device == "" {
			e = errors.New("Nieprawidłowy interfejs Npcap")
			break
		}
		f, er := ownFilter()
		if er != nil {
			e = er
			break
		}
		start := time.Now()
		var b []byte
		b, e = a.call(ctx, a.engine(), append([]string{"-i", device, "-p", "-f", f, "-a", "duration:10", "-c", "1000"}, fields()...)...)
		v = map[string]any{"stats": aggregate(b), "seconds": time.Since(start).Seconds()}
	case "pcap":
		if !a.mu.TryLock() {
			fail(w, 409, "Trwa inna analiza")
			return
		}
		defer a.mu.Unlock()
		t := a.engine()
		if t == "" {
			e = errors.New("Nie znaleziono TShark")
			break
		}
		r.Body = http.MaxBytesReader(w, r.Body, 33<<20)
		if e = r.ParseMultipartForm(1 << 20); e != nil {
			break
		}
		defer r.MultipartForm.RemoveAll()
		f, h, er := r.FormFile("capture")
		if er != nil {
			e = er
			break
		}
		defer f.Close()
		ext := strings.ToLower(filepath.Ext(h.Filename))
		if ext != ".pcap" && ext != ".pcapng" && ext != ".cap" {
			e = errors.New("Niewłaściwe rozszerzenie")
			break
		}
		if h.Size > 32<<20 {
			e = errors.New("Limit 32 MiB")
			break
		}
		tmp, er := os.CreateTemp("", "dziubek-*.pcap")
		if er != nil {
			e = er
			break
		}
		defer os.Remove(tmp.Name())
		_, e = io.Copy(tmp, io.LimitReader(f, 32<<20))
		ce := tmp.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			break
		}
		var b []byte
		b, e = a.call(ctx, t, append([]string{"-r", tmp.Name(), "-c", "2000"}, fields()...)...)
		lines := []string{"Protokół | Pakiety | Bajty"}
		for _, s := range aggregate(b) {
			lines = append(lines, fmt.Sprintf("%s | %d | %d", s.Protocol, s.Packets, s.Bytes))
		}
		v = map[string]string{"text": strings.Join(lines, "\n")}
	case "exit":
		v = map[string]bool{"ok": true}
		if a.stop != nil {
			defer a.stop()
		}
	default:
		fail(w, 404, "Nieznana funkcja")
		return
	}
	if e != nil {
		fail(w, 502, e.Error())
		return
	}
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int, s string) {
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": s})
}
func (a *app) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			a.api(w, r)
			return
		}
		if r.Method != "GET" || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("k")), []byte(a.key)) != 1 {
			http.Error(w, "Brak dostępu", 403)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		mime := map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8", "brand.jpg": "image/jpeg", "art.jpg": "image/jpeg"}
		ct, ok := mime[p]
		if !ok {
			http.NotFound(w, r)
			return
		}
		b, e := assets.ReadFile("ui/" + p)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		if p == "index.html" {
			b = []byte(strings.ReplaceAll(string(b), "__KEY__", a.key))
		}
		w.Write(b)
	})
}
func main() {
	if runtime.GOOS != "windows" {
		log.Print("Wymagany Windows 10/11")
		return
	}
	exe, e := os.Executable()
	if e != nil {
		log.Fatal(e)
	}
	k := make([]byte, 32)
	if _, e = rand.Read(k); e != nil {
		log.Fatal(e)
	}
	a := &app{root: filepath.Dir(exe), key: hex.EncodeToString(k), run: command}
	if len(os.Args) == 2 && os.Args[1] == "--test-gotowosci" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		v, err := a.readinessAndSave(ctx)
		if err != nil {
			notify(err.Error())
			os.Exit(1)
		}
		notify("Raport gotowości zapisano: " + fmt.Sprint(v["path"]))
		return
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		log.Fatal(e)
	}
	srv := &http.Server{Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 45 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second}
	a.stop = func() { go func() { time.Sleep(150 * time.Millisecond); srv.Shutdown(context.Background()) }() }
	u := "http://" + ln.Addr().String() + "/?k=" + a.key
	go func() {
		if e := openUI(u, a.root); e != nil {
			notify("Nie udało się otworzyć okna: " + e.Error())
			a.stop()
		}
	}()
	if e = srv.Serve(ln); e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
