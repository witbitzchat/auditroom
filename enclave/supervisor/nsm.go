// COPIED from Witbitz's infra/build-enclave/supervisor/nsm.go (2026-11-23), not imported (auditroom/README.md § Separable).
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"syscall"
	"unsafe"
)

const (
	nonceLen = 32

	// Linux drivers/misc/nsm.c: NSM_IOCTL_RAW = _IOWR(0x0A, 0x0, struct nsm_raw{iovec request; iovec response})
	// _IOC(dir,type,nr,size) = (dir<<30)|(size<<16)|(type<<8)|nr ; _IOWR dir=3 ; sizeof(2 iovecs)=32 on x86_64.
	nsmIoctlRaw = 0xC0200A00
	nsmRespMax  = 0x4000
)

type iovec struct {
	base unsafe.Pointer
	len  uintptr
}

type nsmRaw struct {
	request  iovec
	response iovec
}

// ---- the CBOR the NSM protocol needs ----------------------------------------------------------------------------

func cborText(s string) []byte {
	if len(s) >= 24 {
		panic("cborText: only short keys are needed here")
	}
	return append([]byte{0x60 | byte(len(s))}, s...)
}

func cborBytes(b []byte) []byte {
	switch {
	case b == nil:
		return []byte{0xf6} // null
	case len(b) < 24:
		return append([]byte{0x40 | byte(len(b))}, b...)
	case len(b) < 256:
		return append([]byte{0x58, byte(len(b))}, b...)
	default:
		h := []byte{0x59, 0, 0}
		binary.BigEndian.PutUint16(h[1:], uint16(len(b)))
		return append(h, b...)
	}
}

// Pull the document out of {"Attestation": {"document": bstr}} without a general CBOR decoder — the response shape is
// fixed, and a parser here would be more code in the measured image than the job needs.
func extractDocument(resp []byte) ([]byte, error) {
	key := append([]byte{0x68}, "document"...) // text(8) "document"
	i := bytes.Index(resp, key)
	if i < 0 {
		return nil, errors.New("NSM did not return a document: " + string(resp[:min(len(resp), 160)]))
	}
	p := i + len(key)
	if p >= len(resp) {
		return nil, errors.New("truncated NSM response")
	}
	var n int
	switch resp[p] {
	case 0x58:
		n, p = int(resp[p+1]), p+2
	case 0x59:
		n, p = int(binary.BigEndian.Uint16(resp[p+1:])), p+3
	case 0x5a:
		n, p = int(binary.BigEndian.Uint32(resp[p+1:])), p+5
	default:
		return nil, errors.New("unexpected document encoding")
	}
	if p+n > len(resp) {
		return nil, errors.New("document runs past the response")
	}
	return resp[p : p+n], nil
}

func attest(nonce, publicKey, userData []byte) ([]byte, error) {
	var req bytes.Buffer
	req.WriteByte(0xa1) // {
	req.Write(cborText("Attestation"))
	req.WriteByte(0xa3) // { user_data, nonce, public_key }
	req.Write(cborText("user_data"))
	req.Write(cborBytes(userData))
	req.Write(cborText("nonce"))
	req.Write(cborBytes(nonce))
	req.Write(cborText("public_key"))
	req.Write(cborBytes(publicKey))

	fd, err := syscall.Open("/dev/nsm", syscall.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	in := req.Bytes()
	out := make([]byte, nsmRespMax)
	raw := nsmRaw{
		request:  iovec{base: unsafe.Pointer(&in[0]), len: uintptr(len(in))},
		response: iovec{base: unsafe.Pointer(&out[0]), len: uintptr(len(out))},
	}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), nsmIoctlRaw, uintptr(unsafe.Pointer(&raw))); e != 0 {
		return nil, e
	}
	return extractDocument(out[:raw.response.len])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
