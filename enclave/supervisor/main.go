// main.go — THE AUDIT ROOM ENCLAVE'S SUPERVISOR (auditroom/README.md). PID 1 of the enclave, standard library only. It:
//
//  1. brings up loopback;
//  2. starts the EGRESS forwarders — the enclave's ONLY way out, measured here: 127.0.0.2:443 → vsock 8001 (the parent forwards it to
//     inference.tinfoil.sh:443) and 127.0.0.3:443 → vsock 8002 (atc.tinfoil.sh:443). TLS is made INSIDE the enclave and pinned to
//     Tinfoil's attested key (lib/model.mjs), so the parent carries bytes it cannot read and cannot redirect undetected. No DNS: the
//     Node server maps the two names to these addresses itself. No AWS, no other host;
//  3. relays the parent's requests IN: vsock 5000 → the Node server on 127.0.0.1:8080;
//  4. answers ATTESTATION requests on a root-only unix socket (/run/auditroom/nsm.sock): {userData, publicKey} (base64) → {doc};
//  5. runs the Node server (as root, so it can drop git to an unprivileged uid — lib/history.mjs AUDITROOM_GIT_UID); if it exits,
//     this exits and the enclave stops: a dead server is never quietly replaced.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

const (
	cidParent    = 3
	cidAny       = 0xFFFFFFFF
	portIn       = 5000
	nodeAddr     = "127.0.0.1:8080"
	nsmSock      = "/run/auditroom/nsm.sock"
	nodeBin      = "/usr/local/bin/node"
	serverScript = "/opt/auditroom/server.mjs"
	backlog      = 16
)

// THE EGRESS, measured: a local address the server dials → the vsock port the parent forwards to one named host.
var egress = []struct {
	local string
	port  uint32
	host  string // what the parent must forward it to (its own copy of this table is checked by the parent's tests)
}{
	{"127.0.0.2:443", 8001, "inference.tinfoil.sh"},
	{"127.0.0.3:443", 8002, "atc.tinfoil.sh"},
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "auditroom: "+format+"\n", a...)
}

func forwardOut(local string, port uint32) {
	ln, err := net.Listen("tcp", local)
	if err != nil {
		logf("egress %s: %v", local, err)
		os.Exit(1)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			v, err := vsockDial(cidParent, port)
			if err != nil {
				c.Close()
				return
			}
			splice(c, v)
		}(c)
	}
}

func relayIn() {
	l, err := vsockListen(portIn)
	if err != nil {
		logf("vsock listen %d: %v", portIn, err)
		os.Exit(1)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func(c net.Conn) {
			n, err := net.DialTimeout("tcp", nodeAddr, 5*time.Second)
			if err != nil {
				c.Close()
				return
			}
			splice(c, n)
		}(c)
	}
}

func serveAttest() {
	os.MkdirAll("/run/auditroom", 0o700)
	os.Remove(nsmSock)
	ln, err := net.Listen("unix", nsmSock)
	if err != nil {
		logf("attest socket: %v", err)
		os.Exit(1)
	}
	os.Chmod(nsmSock, 0o600)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			if uid, ok := peerUID(c); !ok || uid != 0 {
				json.NewEncoder(c).Encode(map[string]string{"error": "not root"})
				return
			}
			line, err := bufio.NewReaderSize(c, 64<<10).ReadBytes('\n')
			var req struct{ UserData, PublicKey string }
			if err != nil || json.Unmarshal(line, &req) != nil {
				json.NewEncoder(c).Encode(map[string]string{"error": "bad request"})
				return
			}
			ud, e1 := base64.StdEncoding.DecodeString(req.UserData)
			pk, e2 := base64.StdEncoding.DecodeString(req.PublicKey)
			if e1 != nil || e2 != nil || len(ud) > 1024 || len(pk) > 1024 {
				json.NewEncoder(c).Encode(map[string]string{"error": "bad request"})
				return
			}
			doc, err := attest(nil, pk, ud)
			if err != nil {
				json.NewEncoder(c).Encode(map[string]string{"error": "attestation: " + err.Error()})
				return
			}
			json.NewEncoder(c).Encode(map[string]string{"doc": base64.StdEncoding.EncodeToString(doc)})
		}(c)
	}
}

// peerUID: the connecting process's uid, from the kernel (SO_PEERCRED).
func peerUID(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *syscall.Ucred
	var cerr error
	raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if cerr != nil || cred == nil {
		return 0, false
	}
	return int(cred.Uid), true
}

func main() {
	if err := loopbackUp(); err != nil {
		logf("loopback: %v", err)
	}
	for _, e := range egress {
		go forwardOut(e.local, e.port)
	}
	go serveAttest()
	go relayIn()
	cmd := exec.Command(nodeBin, serverScript)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/root", "LANG=C.UTF-8", "AUDITROOM_ENCLAVE=1", "AUDITROOM_GIT_UID=2000", "AUDITROOM_WORK=/work"}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		logf("the server stopped: %v", err)
	} else {
		logf("the server stopped")
	}
	os.Exit(1)
}
