//go:build !windows

package main

import (
	"errors"
	"log"
	"os/exec"
)

func hide(c *exec.Cmd)            {}
func openUI(u, root string) error { return errors.New("Windows required") }

func notify(s string) { log.Print(s) }
