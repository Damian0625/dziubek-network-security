package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Probe only a new local TCP listener on 127.0.0.1. No external traffic or payload output.
func (a *app) loopbackTest(ctx context.Context) (map[string]any, error) {
	if !a.mu.TryLock() {
		return nil, errors.New("Trwa inny pomiar")
	}
	defer a.mu.Unlock()
	if a.engine() == "" {
		return nil, errors.New("Nie znaleziono TShark")
	}
	ls, err := a.adapters(ctx)
	if err != nil {
		return nil, err
	}
	dev := ""
	for _, x := range ls {
		name := strings.SplitN(x.Name, " (", 2)[0]
		if strings.EqualFold(name, `\Device\NPF_Loopback`) {
			dev = name
			break
		}
	}
	if dev == "" {
		return nil, errors.New("Nie wykryto interfejsu Npcap Loopback. Sprawdź instalację Npcap.")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			c.SetDeadline(time.Now().Add(time.Second))
			_, _ = io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	defer func() { ln.Close(); <-done }()
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-probeCtx.Done():
				return
			case <-tick.C:
				c, e := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(probeCtx, "tcp4", ln.Addr().String())
				if e == nil {
					c.Close()
				}
			}
		}
	}()
	defer func() { cancel(); <-senderDone }()
	// Unique temporary local port scopes the capture to this probe alone.
	b, err := a.call(ctx, a.engine(), append([]string{"-i", dev, "-p", "-f", "ip and src host 127.0.0.1 and dst host 127.0.0.1 and tcp port " + port, "-a", "duration:6", "-c", "24"}, fields()...)...)
	if err != nil {
		return nil, fmt.Errorf("Test przechwytywania Npcap: %w", err)
	}
	n := 0
	for _, s := range aggregate(b) {
		if s.Protocol == "TCP" {
			n += s.Packets
		}
	}
	if n == 0 {
		return nil, errors.New("Nie odebrano pakietów testowego połączenia TCP. Sterownik nie został zweryfikowany.")
	}
	return map[string]any{"passed": true, "packets": n, "message": fmt.Sprintf("Npcap + TShark: odebrano %d pakietów testowego połączenia na 127.0.0.1. Test nie potwierdza Monitor Mode ani działania karty ALFA.", n)}, nil
}
