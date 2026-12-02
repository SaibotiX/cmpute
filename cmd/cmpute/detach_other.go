//go:build !unix && !windows

package main

import "os/exec"

// detach has nothing to do on a system without sessions or consoles.
func detach(*exec.Cmd) {}

// gather has nothing to prepare here: a browser is ended as one process.
func gather(*exec.Cmd) {}

// disband ends a browser.
func disband(browser *exec.Cmd) { browser.Process.Kill() }
