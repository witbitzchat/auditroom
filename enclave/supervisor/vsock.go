// COPIED from Witbitz's infra/build-enclave/supervisor/vsock.go (2026-11-23), trimmed: the audit room's ports are in main.go.
package main

import (
	"encoding/binary"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	afVsock = 40
)

// struct sockaddr_vm { u16 family; u16 reserved; u32 port; u32 cid; u8 zero[4] } — 16 bytes.
func sockaddrVM(cid, port uint32) [16]byte {
	var sa [16]byte
	binary.LittleEndian.PutUint16(sa[0:], afVsock)
	binary.LittleEndian.PutUint32(sa[4:], port)
	binary.LittleEndian.PutUint32(sa[8:], cid)
	return sa
}

// ★ Every vsock socket is CLOEXEC. The agent tree is confined from CREATING one (confine.go); a socket it INHERITED
// across the exec would be a road the filter never sees — the control listener, an idle Sentinel channel. Go's
// os/exec passes through anything without FD_CLOEXEC, and syscall.Socket sets nothing unless asked.
func vsockDial(cid, port uint32) (net.Conn, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	sa := sockaddrVM(cid, port)
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), 16); e != 0 {
		syscall.Close(fd)
		return nil, e
	}
	return fileConn(fd, "vsock-out")
}

type vsockListener struct{ fd int }

func vsockListen(port uint32) (*vsockListener, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	sa := sockaddrVM(cidAny, port)
	if _, _, e := syscall.Syscall(syscall.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&sa[0])), 16); e != 0 {
		syscall.Close(fd)
		return nil, e
	}
	if err := syscall.Listen(fd, backlog); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &vsockListener{fd: fd}, nil
}

// ⚑ accept4 directly, with a NULL sockaddr. `syscall.Accept` parses the peer address through `anyToSockaddr`, which
// does not know AF_VSOCK — it returns EAFNOSUPPORT and CLOSES the freshly accepted descriptor. The symptom is a
// listener that accepts every connection and drops it with no data, which reads like a crashed enclave rather than a
// libc detail. We do not need the peer address: on vsock it can only be the parent.
func (l *vsockListener) Accept() (net.Conn, error) {
	nfd, _, e := syscall.Syscall6(syscall.SYS_ACCEPT4, uintptr(l.fd), 0, 0, syscall.SOCK_CLOEXEC, 0, 0) // CLOEXEC: see vsockDial
	if e != 0 {
		return nil, e
	}
	return fileConn(int(nfd), "vsock-in")
}

func (l *vsockListener) Close() error { return syscall.Close(l.fd) }

// ⚑ NOT net.FileConn. That helper calls getsockname and resolves the address family through `anyToSockaddr`, which
// does not know AF_VSOCK — so it fails on every vsock descriptor, in both directions, with an error that looks
// nothing like the cause. os.File is enough: for a socket descriptor it registers with the runtime poller and
// already provides Read/Write/Close and the three SetDeadline methods. Only the two address methods are missing,
// and neither carries information on a transport with exactly one possible peer.
type vconn struct{ *os.File }

// A request/response splice must HALF-close: signal end-of-stream to the peer and let the kernel flush what is
// already queued. Closing the whole socket instead discards unsent bytes — which presents as a server that answered
// correctly and a client that received nothing.
func (c vconn) CloseWrite() error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var e error
	if cerr := rc.Control(func(fd uintptr) { e = syscall.Shutdown(int(fd), syscall.SHUT_WR) }); cerr != nil {
		return cerr
	}
	return e
}

func (vconn) LocalAddr() net.Addr  { return vaddr{} }
func (vconn) RemoteAddr() net.Addr { return vaddr{} }

type vaddr struct{}

func (vaddr) Network() string { return "vsock" }
func (vaddr) String() string  { return "vsock" }

func fileConn(fd int, name string) (net.Conn, error) {
	return vconn{os.NewFile(uintptr(fd), name)}, nil
}
