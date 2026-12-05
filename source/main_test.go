package main

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAggregate(t *testing.T) {
	s := aggregate([]byte("eth:ip:tcp:tls\t100\neth:ip:udp:dns\t42\neth:ip:tcp:tls\t50\ninvalid\n"))
	if len(s) != 2 || s[0].Protocol != "DNS" || s[0].Bytes != 42 || s[1].Packets != 2 || s[1].Bytes != 150 {
		t.Fatal(s)
	}
}
func TestAdapters(t *testing.T) {
	s := parseAdapters([]byte("1. \\Device\\NPF_{123} (Wi-Fi)\n2. randpkt (Random)\n3. \\Device\\NPF_{456} (Ethernet)\n"))
	if len(s) != 2 || s[1].ID != "3" {
		t.Fatal(s)
	}
}
func fake(ctx context.Context, n string, args ...string) ([]byte, error) {
	if n == "powershell.exe" {
		return []byte(`{"adapters":[],"firewall":[]}`), nil
	}
	if n == "netsh.exe" {
		return []byte("SSID 1 : TEST"), nil
	}
	if len(args) > 0 && args[0] == "-D" {
		return []byte("1. \\Device\\NPF_{123} (Wi-Fi)"), nil
	}
	return []byte("eth:ip:tcp:tls\t100\neth:ip:udp:dns\t42\n"), nil
}
func TestEndpoints(t *testing.T) {
	a := &app{key: "test", root: t.TempDir(), run: fake, tshark: "mock-tshark"}
	h := a.handler()
	for _, x := range []struct {
		path, method, key string
		code              int
	}{{"/", "GET", "", 403}, {"/?k=test", "GET", "", 200}, {"/app.js?k=test", "GET", "", 200}, {"/brand.jpg?k=test", "GET", "", 200}, {"/api/snapshot", "GET", "", 403}, {"/api/snapshot", "GET", "test", 200}, {"/api/audit", "GET", "test", 200}, {"/api/wifi", "GET", "test", 200}, {"/api/engines", "GET", "test", 200}, {"/api/live/adapters", "GET", "test", 200}, {"/api/live/sample?adapter=9", "POST", "test", 502}, {"/api/live/sample?adapter=1", "GET", "test", 405}, {"/api/live/sample?adapter=1", "POST", "test", 200}, {"/api/exit", "POST", "test", 200}, {"/api/missing", "GET", "test", 404}} {
		r := httptest.NewRequest(x.method, x.path, nil)
		r.Header.Set("X-Dziubek-Key", x.key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != x.code {
			t.Errorf("%s %d expected %d: %s", x.path, w.Code, x.code, w.Body.String())
		}
		if x.path == "/?k=test" && !strings.Contains(w.Body.String(), "app.js?k=test") {
			t.Fatal("missing auth token")
		}
	}
}
func TestCapture(t *testing.T) {
	a := &app{key: "test", run: fake, tshark: "mock"}
	for _, n := range []string{"test.pcap", "test.exe"} {
		var b bytes.Buffer
		m := multipart.NewWriter(&b)
		f, _ := m.CreateFormFile("capture", n)
		f.Write([]byte("test fixture"))
		m.Close()
		r := httptest.NewRequest(http.MethodPost, "/api/pcap", &b)
		r.Header.Set("X-Dziubek-Key", "test")
		r.Header.Set("Content-Type", m.FormDataContentType())
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		want := 200
		if n == "test.exe" {
			want = 502
		}
		if w.Code != want {
			t.Fatalf("%s %s", n, w.Body.String())
		}
		if want == 200 {
			var v map[string]string
			json.Unmarshal(w.Body.Bytes(), &v)
			if !strings.Contains(v["text"], "TLS | 1 | 100") {
				t.Fatal(v)
			}
		}
	}
}

func TestSelftest(t *testing.T) {
	a := &app{key: "test", tshark: "mock", root: t.TempDir(), run: func(ctx context.Context, n string, args ...string) ([]byte, error) {
		b, e := os.ReadFile(args[1])
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(b, fixturePCAP()) || len(b) != 82 {
			t.Fatal("wrong fixture")
		}
		return []byte("eth:arp\t42\n"), nil
	}}
	r := httptest.NewRequest("POST", "/api/selftest", nil)
	r.Header.Set("X-Dziubek-Key", "test")
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"passed":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	a.run = fake
	w = httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	if w.Code != 502 {
		t.Fatal(w.Code)
	}
}
func TestReport(t *testing.T) {
	a := &app{key: "test", root: t.TempDir(), run: fake}
	for _, x := range []struct {
		body string
		code int
	}{{`{"test":42}`, 200}, {`null`, 502}, {`{} {}`, 502}} {
		r := httptest.NewRequest("POST", "/api/report", strings.NewReader(x.body))
		r.Header.Set("X-Dziubek-Key", "test")
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != x.code {
			t.Fatal(w.Code, w.Body.String())
		}
		if x.code == 200 {
			var v map[string]string
			json.Unmarshal(w.Body.Bytes(), &v)
			b, e := os.ReadFile(v["path"])
			if e != nil || !strings.Contains(string(b), `"test": 42`) {
				t.Fatal(e, string(b))
			}
		}
	}
}

func TestReportHistory(t *testing.T) {
	a := &app{key: "test", root: t.TempDir(), run: fake}
	entries, err := a.listReports()
	if err != nil || len(entries) != 0 {
		t.Fatalf("empty history: %v, %v", entries, err)
	}
	dir := filepath.Join(a.root, "reports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"old.json", "new.json", "ignored.txt"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(`{"test":42}`), 0600); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(int64(1700000000+i*60), 0)
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	entries, err = a.listReports()
	if err != nil || len(entries) != 2 || entries[0].Name != "new.json" || entries[1].Name != "old.json" || entries[0].Size != 11 {
		t.Fatalf("unexpected report list: %v, %v", entries, err)
	}
	if _, err := time.Parse(time.RFC3339, entries[0].Modified); err != nil {
		t.Fatal(err)
	}
	b, err := a.readReport("new.json")
	if err != nil || string(b) != `{"test":42}` {
		t.Fatalf("report: %s, %v", b, err)
	}
	for _, name := range []string{"", "../outside.json", "..\\outside.json", "C:outside.json", "missing.json", "ignored.txt"} {
		if _, err := a.readReport(name); err == nil {
			t.Errorf("accepted invalid report name %q", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.readReport("bad.json"); err == nil {
		t.Fatal("accepted invalid JSON")
	}
}

func TestReportHistoryEndpoints(t *testing.T) {
	a := &app{key: "test", root: t.TempDir(), run: fake}
	saved, err := a.saveReport(map[string]any{"test": 42})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(saved["path"])
	for _, x := range []struct {
		method, path, key string
		code              int
		want              string
	}{
		{"GET", "/api/reports", "test", 200, name},
		{"GET", "/api/reports/view?name=" + name, "test", 200, `"test":42`},
		{"GET", "/api/reports", "", 403, ""},
		{"GET", "/api/reports/view?name=" + name, "", 403, ""},
		{"POST", "/api/reports", "test", 405, ""},
		{"POST", "/api/reports/view?name=" + name, "test", 405, ""},
		{"GET", "/api/reports/view?name=..%2Foutside.json", "test", 502, ""},
		{"GET", "/api/reports/view?name=missing.json", "test", 502, ""},
	} {
		r := httptest.NewRequest(x.method, x.path, nil)
		r.Header.Set("X-Dziubek-Key", x.key)
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != x.code || !strings.Contains(w.Body.String(), x.want) {
			t.Errorf("%s %s: %d %s", x.method, x.path, w.Code, w.Body.String())
		}
	}
}

func TestLoopbackProbe(t *testing.T) {
	a := &app{key: "test", tshark: "mock", root: t.TempDir(), run: func(ctx context.Context, n string, args ...string) ([]byte, error) {
		if args[0] == "-D" {
			return []byte("1. \\Device\\NPF_Loopback (Loopback)\n"), nil
		}
		if args[0] != "-i" || args[1] != `\Device\NPF_Loopback` || args[2] != "-p" || !strings.Contains(args[4], "src host 127.0.0.1 and dst host 127.0.0.1 and tcp port ") {
			t.Fatal(args)
		}
		return []byte("eth:ip:tcp\t54\n"), nil
	}}
	for _, x := range []struct {
		method, key string
		status      int
	}{{"GET", "test", 405}, {"POST", "wrong", 403}, {"POST", "test", 200}} {
		r := httptest.NewRequest(x.method, "/api/loopbacktest", nil)
		r.Header.Set("X-Dziubek-Key", x.key)
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		if w.Code != x.status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	a.run = fake
	r := httptest.NewRequest("POST", "/api/loopbacktest", nil)
	r.Header.Set("X-Dziubek-Key", "test")
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	if w.Code != 502 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestLoopbackActualSocket(t *testing.T) {
	a := &app{tshark: "mock", root: t.TempDir(), run: func(ctx context.Context, n string, args ...string) ([]byte, error) {
		if args[0] == "-D" {
			return []byte("1. \\Device\\NPF_Loopback (Loopback)\n"), nil
		}
		filter := strings.Fields(args[4])
		port := filter[len(filter)-1]
		c, e := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
		return nil, nil // No packets: an engine returning nothing must not be reported as success.
	}}
	if _, err := a.loopbackTest(context.Background()); err == nil || !strings.Contains(err.Error(), "Nie odebrano") {
		t.Fatal(err)
	}
}
