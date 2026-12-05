package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestReadinessSuccess(t *testing.T) {
	a := &app{root: t.TempDir(), key: "test", tshark: "mock", run: func(ctx context.Context, n string, args ...string) ([]byte, error) {
		if n == "powershell.exe" {
			return []byte(`{"npcap":"Running","usb":["OK"]}`), nil
		}
		switch args[0] {
		case "--version":
			return []byte("TShark (Wireshark) 4.6.0\n"), nil
		case "-D":
			return []byte("1. \\Device\\NPF_Loopback (Loopback)\n"), nil
		case "-r":
			return []byte("eth:arp\t42\n"), nil
		case "-i":
			return []byte("eth:ip:tcp\t54\n"), nil
		}
		return nil, errors.New("unexpected")
	}}
	req := httptest.NewRequest("POST", "/api/readiness", nil)
	req.Header.Set("X-Dziubek-Key", "test")
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var v struct {
		Report readinessReport `json:"report"`
		Path   string          `json:"path"`
	}
	if e := json.Unmarshal(w.Body.Bytes(), &v); e != nil {
		t.Fatal(e)
	}
	if !v.Report.AnalysisReady || !v.Report.LiveReady || v.Report.Complete {
		t.Fatal(v)
	}
	if len(v.Report.Checks) != 9 {
		t.Fatal(v.Report.Checks)
	}
	b, e := os.ReadFile(v.Path)
	if e != nil || !strings.Contains(string(b), "NIEZWERYFIKOWANO") {
		t.Fatal(e, string(b))
	}
}
func TestReadinessFailure(t *testing.T) {
	a := &app{root: t.TempDir(), tshark: "mock", run: func(ctx context.Context, n string, args ...string) ([]byte, error) {
		if n == "powershell.exe" {
			return nil, errors.New("Windows unavailable")
		}
		return []byte("not tshark"), nil
	}}
	r := a.readiness(context.Background())
	if r.AnalysisReady || r.LiveReady || r.Complete {
		t.Fatal(r)
	}
	for _, c := range r.Checks {
		if c.Status == "OK" {
			t.Fatal(c)
		}
	}
}
func TestReadinessEmptyCapture(t *testing.T) {
	a := &app{root: t.TempDir(), tshark: "mock", run: func(ctx context.Context, n string, args ...string) ([]byte, error) {
		if n == "powershell.exe" {
			return []byte(`{"npcap":"Running","usb":[]}`), nil
		}
		switch args[0] {
		case "--version":
			return []byte("TShark (Wireshark) 4.6.0"), nil
		case "-D":
			return []byte("1. \\Device\\NPF_Loopback (Loopback)"), nil
		case "-r":
			return []byte("eth:arp\t42\n"), nil
		}
		return nil, nil
	}}
	r := a.readiness(context.Background())
	if !r.AnalysisReady || r.LiveReady || r.Complete {
		t.Fatal(r)
	}
}
