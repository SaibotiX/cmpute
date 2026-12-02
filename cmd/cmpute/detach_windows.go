package main

import (
	"os/exec"
	"syscall"
)

// detachedProcess is the Windows process creation flag DETACHED_PROCESS: no console is given.
const detachedProcess = 0x00000008

// detach makes a program that is about to be started independent of this one: without a
// console, and in a process group of its own, it neither stops with this console nor receives
// the keys pressed there.
func detach(program *exec.Cmd) {
	program.SysProcAttr = &syscall.SysProcAttr{CreationFlags: detachedProcess | syscall.CREATE_NEW_PROCESS_GROUP}
}

// gather has nothing to prepare here: a browser is ended as one process.
func gather(*exec.Cmd) {}

// disband ends a browser.
func disband(browser *exec.Cmd) { browser.Process.Kill() }
