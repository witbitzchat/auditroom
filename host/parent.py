#!/usr/bin/env python3
"""parent.py — the audit room's HOST side (auditroom/README.md). Nothing here is trusted with an audit: it moves bytes the enclave seals,
signs or checks itself.

  parent.py egress            the enclave's only way out, as its supervisor names it (enclave/supervisor/main.go `egress`): vsock 8001 →
                              inference.tinfoil.sh:443, vsock 8002 → atc.tinfoil.sh:443 — raw TCP; TLS is made and pinned inside
  parent.py call METHOD PATH [--body FILE] [--header K:V] [--out FILE]
                              one HTTP request to the enclave's server over vsock 5000; the answer to --out (or stdout)
"""
import http.client, json, shutil, socket, subprocess, sys, threading

ENCLAVE_PORT = 5000
EGRESS = {8001: "inference.tinfoil.sh", 8002: "atc.tinfoil.sh"}  # == the supervisor's table (test_parent.py holds them equal)
VMADDR_CID_ANY = 0xFFFFFFFF


def enclave_cid():
    out = json.loads(subprocess.check_output(["nitro-cli", "describe-enclaves"]))
    running = [e for e in out if e.get("State") == "RUNNING"]
    if not running:
        raise SystemExit("no audit-room enclave is running (run-enclave.sh)")
    return int(running[0]["EnclaveCID"])


class VsockHTTPConnection(http.client.HTTPConnection):
    def __init__(self, cid, port, timeout=3600):
        super().__init__("enclave", timeout=timeout)
        self.cid, self.vport = cid, port

    def connect(self):
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect((self.cid, self.vport))
        self.sock = s


def call(argv):
    method, path = argv[0], argv[1]
    body_file, out_file, headers = None, None, {}
    i = 2
    while i < len(argv):
        if argv[i] == "--body":
            body_file = argv[i + 1]; i += 2
        elif argv[i] == "--out":
            out_file = argv[i + 1]; i += 2
        elif argv[i] == "--header":
            k, v = argv[i + 1].split(":", 1); headers[k.strip()] = v.strip(); i += 2
        else:
            raise SystemExit("unknown argument " + argv[i])
    conn = VsockHTTPConnection(enclave_cid(), ENCLAVE_PORT)
    if body_file:
        import os
        size = os.path.getsize(body_file)
        headers.setdefault("content-type", "application/json")
        headers["content-length"] = str(size)
        with open(body_file, "rb") as f:
            conn.request(method, path, body=f, headers=headers)
    else:
        conn.request(method, path, headers=headers)
    res = conn.getresponse()
    data = res.read()
    if out_file:
        with open(out_file, "wb") as f:
            f.write(data)
    else:
        sys.stdout.buffer.write(data + b"\n")
    if res.status >= 300 and res.status != 202:
        sys.stderr.write(f"enclave answered {res.status}: {data[:400]!r}\n")
        sys.exit(1)


def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def serve_egress(port, host):
    ln = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    ln.bind((VMADDR_CID_ANY, port))
    ln.listen(32)
    while True:
        c, _ = ln.accept()

        def handle(c=c):
            try:
                t = socket.create_connection((host, 443), timeout=30)
            except OSError:
                c.close()
                return
            t.settimeout(None)
            x = threading.Thread(target=pipe, args=(c, t), daemon=True)
            x.start()
            pipe(t, c)
            x.join()
            c.close(); t.close()

        threading.Thread(target=handle, daemon=True).start()


def egress():
    for port, host in EGRESS.items():
        threading.Thread(target=serve_egress, args=(port, host), daemon=True).start()
    print("egress: " + ", ".join(f"vsock {p} → {h}:443" for p, h in EGRESS.items()), flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "egress":
        egress()
    elif len(sys.argv) >= 4 and sys.argv[1] == "call":
        call(sys.argv[2:])
    else:
        raise SystemExit(__doc__)
