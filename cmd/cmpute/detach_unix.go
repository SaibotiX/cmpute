//go:build unix

package main

import (
	"os/exec"
	"syscall"
)

// detach makes a program that is about to be started independent of this one: in a session of
// its own, it neither stops with the terminal nor receives the keys pressed there.
func detach(program *exec.Cmd) {
	program.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// gather puts a browser that is about to be started into a process group of its own, so that
// disband can end it together with every helper process it started. A browser whose main
// process alone is killed leaves helpers that write into its profile a moment longer, after
// the profile was thrown away.
func gather(browser *exec.Cmd) {
	browser.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// disband ends a browser and its helpers at once.
func disband(browser *exec.Cmd) {
	if syscall.Kill(-browser.Process.Pid, syscall.SIGKILL) != nil {
		browser.Process.Kill()
	}
}
