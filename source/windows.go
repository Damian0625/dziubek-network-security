//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

func hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
func openUI(u, root string) error {
	for _, k := range []string{"ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"} {
		p := filepath.Join(os.Getenv(k), "Microsoft", "Edge", "Application", "msedge.exe")
		if _, e := os.Stat(p); e == nil {
			c := exec.Command(p, "--app="+u, "--no-first-run", "--user-data-dir="+filepath.Join(root, "config", "edge"))
			return c.Start()
		}
	}
	return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u).Start()
}

func notify(s string) {
	p, _ := syscall.UTF16PtrFromString(s)
	title, _ := syscall.UTF16PtrFromString("Dziubek Network Security")
	syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(title)), 0x10)
}
