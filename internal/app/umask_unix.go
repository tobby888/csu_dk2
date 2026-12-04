//go:build unix

package app

import "syscall"

// setUmask mirrors os.umask(0o077): files created later default to 600.
func setUmask() { syscall.Umask(0o077) }
