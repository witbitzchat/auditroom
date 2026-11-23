// COPIED from Witbitz's infra/build-enclave/supervisor/sys.go (2026-11-23): loopback and splice. Not imported (auditroom/README.md § Separable).
package main

import (
	"io"
	"net"
	"sync"
	"syscall"
	"unsafe"
)

type ifreqFlags struct {
	name  [16]byte
	flags uint16
	_     [22]byte
}

type ifreqAddr struct {
	name [16]byte
	addr syscall.RawSockaddrInet4
	_    [8]byte
}

func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var a ifreqAddr
	copy(a.name[:], "lo")
	a.addr.Family = syscall.AF_INET
	a.addr.Addr = [4]byte{127, 0, 0, 1}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFADDR, uintptr(unsafe.Pointer(&a))); e != 0 {
		return e
	}
	var f ifreqFlags
	copy(f.name[:], "lo")
	f.flags = syscall.IFF_UP | syscall.IFF_RUNNING | syscall.IFF_LOOPBACK
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&f))); e != 0 {
		return e
	}
	return nil
}

func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}
