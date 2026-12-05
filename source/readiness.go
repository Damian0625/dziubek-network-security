package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type readinessReport struct {
	Created       string  `json:"created"`
	Version       string  `json:"version"`
	Checks        []check `json:"checks"`
	AnalysisReady bool    `json:"analysisReady"`
	LiveReady     bool    `json:"liveReady"`
	Complete      bool    `json:"complete"`
}

// Only local configuration, a synthetic fixture and a new local loopback socket are tested.
// A detected radio is not proof of raw wireless support.
func (a *app) readiness(ctx context.Context) readinessReport {
	r := readinessReport{Created: time.Now().UTC().Format(time.RFC3339), Version: "0.9", Checks: []check{}}
	add := func(n, s, d string) { r.Checks = append(r.Checks, check{n, s, d}) }
	b, err := a.ps(ctx, `$p=Get-Service npcap -ErrorAction SilentlyContinue;$u=@(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object {$_.InstanceId -like 'USB\VID_0CF3&PID_9271*'} | Select-Object -ExpandProperty Status);[pscustomobject]@{npcap=$(if($p){$p.Status.ToString()}else{'Brak'});usb=$u}|ConvertTo-Json -Compress`)
	var hw struct {
		Npcap string   `json:"npcap"`
		USB   []string `json:"usb"`
	}
	if err == nil {
		err = json.Unmarshal(b, &hw)
	}
	if err != nil {
		add("Diagnostyka Windows", "BŁĄD", err.Error())
		add("Npcap – usługa", "NIEZWERYFIKOWANO", "Brak odpowiedzi diagnostyki Windows.")
		add("ALFA / AR9271", "NIEZWERYFIKOWANO", "Brak odpowiedzi diagnostyki Windows.")
	} else {
		add("Diagnostyka Windows", "OK", "Poprawny odczyt stanu urządzeń i usługi.")
		if hw.Npcap == "Running" {
			add("Npcap – usługa", "OK", "Usługa uruchomiona. Wymaga jeszcze testu pakietów.")
		} else {
			add("Npcap – usługa", "UWAGA", "Stan: "+hw.Npcap+". Sam stan usługi nie potwierdza przechwytywania.")
		}
		found := false
		for _, s := range hw.USB {
			if strings.EqualFold(s, "OK") {
				found = true
			}
		}
		if found {
			add("ALFA / AR9271", "OK", "Wykryto USB AR9271 ze stanem OK. Nie potwierdza Monitor Mode.")
		} else if len(hw.USB) > 0 {
			add("ALFA / AR9271", "UWAGA", "Urządzenie wykryte; stan: "+strings.Join(hw.USB, ", "))
		} else {
			add("ALFA / AR9271", "UWAGA", "Nie wykryto urządzenia USB 0CF3:9271.")
		}
	}
	t := a.engine()
	versionOK := false
	if t == "" {
		add("TShark – wersja", "BRAK", "Nie znaleziono oryginalnego silnika TShark.")
	} else {
		v, e := a.call(ctx, t, "--version")
		line := strings.TrimSpace(strings.SplitN(string(v), "\n", 2)[0])
		if e != nil {
			add("TShark – wersja", "BŁĄD", e.Error())
		} else if !strings.HasPrefix(line, "TShark (") {
			add("TShark – wersja", "BŁĄD", "Nieoczekiwana odpowiedź programu.")
		} else {
			versionOK = true
			add("TShark – wersja", "OK", line)
		}
	}
	if versionOK {
		if _, e := a.selftest(ctx); e != nil {
			add("TShark – analiza PCAP", "BŁĄD", e.Error())
		} else {
			r.AnalysisReady = true
			add("TShark – analiza PCAP", "OK", "Odczyt testowego pakietu ARP: 42 bajty.")
		}
		if ls, e := a.adapters(ctx); e != nil {
			add("Interfejsy Npcap", "BŁĄD", e.Error())
		} else if len(ls) == 0 {
			add("Interfejsy Npcap", "BRAK", "Nie znaleziono kart Npcap.")
		} else {
			add("Interfejsy Npcap", "OK", fmt.Sprintf("Wykryto %d interfejsów.", len(ls)))
		}
		if v, e := a.loopbackTest(ctx); e != nil {
			add("Npcap – lokalne połączenie TCP", "BŁĄD", e.Error())
		} else {
			r.LiveReady = r.AnalysisReady
			add("Npcap – lokalne połączenie TCP", "OK", fmt.Sprint(v["message"]))
		}
	} else {
		for _, n := range []string{"TShark – analiza PCAP", "Interfejsy Npcap", "Npcap – lokalne połączenie TCP"} {
			add(n, "POMINIĘTO", "Najpierw potrzebny działający TShark.")
		}
	}
	add("Monitor Mode", "NIEZWERYFIKOWANO", "Wersja nie przeprowadza testu radiowego ani nie włącza trybu monitorowania.")
	add("Wifit3", "BRAK", "Brak integracji silnika.")
	return r
}

func (a *app) readinessAndSave(ctx context.Context) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := a.readiness(ctx)
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err = json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	p, err := a.saveReport(m)
	if err != nil {
		return nil, errors.New("Nie udało się zapisać raportu gotowości: " + err.Error())
	}
	return map[string]any{"report": r, "path": p["path"]}, nil
}
