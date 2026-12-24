package host

import (
	"os"
	"syscall"
	"unsafe"
)

// IsTerminal reports whether the file is a terminal.
func IsTerminal(file *os.File) bool {
	if file == nil {
		return false
	}
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, file.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&termios)))
	return errno == 0
}
