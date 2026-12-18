//go:build !windows

package scbhash

import "os/exec"

func configureCmdPlatform(_ *exec.Cmd) {}
