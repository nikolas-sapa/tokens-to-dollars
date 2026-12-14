#!/usr/bin/env python3
"""proxy.py — deterministic egress enforcement gateway.

A localhost forward proxy that enforces the roe-manifest on every request,
at the network layer, independent of tool behavior. Workers point their
tools at it (HTTP_PROXY/HTTPS_PROXY); every CONNECT tunnel and plain-HTTP
request is scope-checked before a single byte leaves.

  proxy.py --manifest memory/targets/acme/roe-manifest.md [--port 8899]
           [--rate 5] [--audit memory/targets/acme/egress.jsonl]

Enforcement:
- CONNECT host:port — host must match manifest authorized_assets (wildcard
  subdomains, never apex-unless-listed), never hard-denylisted
- plain HTTP requests — Host header checked identically
- denied/rate-limited shapes counted per host; denial ceiling halts new
  connections to that host (the target's signals, not ours)
- every decision logged append-only to the audit file: machine-observed
  provenance, never agent-reported
- global stop sentinels (memory/STOP) refuse all new connections

Out of scope by design: TLS interception (we never MITM — CONNECT is
checked by host then tunneled blindly; contents stay encrypted). This is
the correct boundary: scope is a network property, content is not ours.
"""
import argparse
import json
import os
import re
import socket
import socketserver
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "wrap"))

def load_manifest(path):
    """Import wrap.py's manifest machinery without executing main."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "wrap", Path(__file__).parent.parent / "wrap" / "wrap.py")
    wrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrap)
    return wrap, wrap.parse_manifest(path)

def host_match(patterns, host, subs):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "wrap", Path(__file__).parent.parent / "wrap" / "wrap.py")
    wrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wrap)
    return any(wrap.match(p, host, subs=subs) for p in patterns)

def host_of(netloc):
    return netloc.split(":")[0].strip().lower().strip("[]")

class State:
    def __init__(self, manifest, audit_path, deny_ceiling, stop_paths):
        self.manifest = manifest
        self.audit_path = audit_path
        self.deny_ceiling = deny_ceiling
        self.stop_paths = stop_paths
        self.lock = threading.Lock()
        self.denied = {}
        self.halted_hosts = set()
        if audit_path:
            Path(audit_path).parent.mkdir(parents=True, exist_ok=True)

    def stopped(self):
        return any(os.path.exists(p) for p in self.stop_paths)

    def audit(self, event):
        if not self.audit_path:
            return
        event["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        event["provenance"] = "machine-observed"
        with self.lock:
            try:
                with open(self.audit_path, "a") as f:
                    f.write(json.dumps(event, sort_keys=True) + "\n")
            except OSError:
                pass

    def decide(self, host):
        """Returns (allow, reason)."""
        if self.stopped():
            return False, "global stop sentinel present"
        if host in self.halted_hosts:
            return False, "host halted: denial ceiling exceeded"
        for pat in self.manifest["denied"]:
            if host_match([pat], host, subs=True):
                return False, "hard-denylisted (%s)" % pat
        if not host_match(self.manifest["authorized"], host, subs=False):
            return False, "not in authorized_assets"
        return True, "in scope"

    def note_denied_response(self, host):
        with self.lock:
            self.denied[host] = self.denied.get(host, 0) + 1
            if self.denied[host] > self.deny_ceiling:
                self.halted_hosts.add(host)
                self.audit({"event": "host-halted", "host": host,
                            "denied_count": self.denied[host]})
                return True
        return False

def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        state = self.server.state
        try:
            self.request.settimeout(15)
            first = b""
            while b"\r\n" not in first and len(first) < 16384:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                first += chunk
            line = first.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            parts = line.split()
            if len(parts) < 2:
                return
            method, target = parts[0], parts[1]

            if method.upper() == "CONNECT":
                host = host_of(target)
                allow, reason = state.decide(host)
                state.audit({"event": "connect", "host": host,
                             "allow": allow, "reason": reason})
                if not allow:
                    self.request.sendall(b"HTTP/1.1 403 Forbidden by egress policy\r\nContent-Length: 0\r\n\r\n")
                    return
                try:
                    upstream = socket.create_connection((host, int(target.split(":")[-1]) if ":" in target else 443), timeout=15)
                except OSError:
                    self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    return
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                t = threading.Thread(target=pipe, args=(self.request, upstream), daemon=True)
                t.start()
                pipe(upstream, self.request)
                return

            # plain HTTP: host from absolute URI or Host header
            host = ""
            if target.startswith("http://") or target.startswith("https://"):
                host = host_of(target.split("/", 3)[2])
            else:
                m = re.search(rb"(?im)^host:\s*([^\r\n]+)", first)
                if m:
                    host = host_of(m.group(1).decode("latin-1").strip())
            if not host:
                self.request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            allow, reason = state.decide(host)
            state.audit({"event": "http", "method": method, "host": host,
                         "allow": allow, "reason": reason})
            if not allow:
                self.request.sendall(b"HTTP/1.1 403 Forbidden by egress policy\r\nContent-Length: 0\r\n\r\n")
                return
            port = 80
            if ":" in target.split("/", 3)[2] if target.startswith("http") else False:
                port = int(target.split("/", 3)[2].split(":")[-1].split("/")[0])
            try:
                upstream = socket.create_connection((host, port), timeout=15)
            except OSError:
                self.request.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            upstream.sendall(first)
            # simple relay: read response, watch for denial shapes, forward
            try:
                while True:
                    data = upstream.recv(65536)
                    if not data:
                        break
                    m = re.match(rb"HTTP/1\.[01] (403|429)\b", data)
                    if m:
                        halted = state.note_denied_response(host)
                        state.audit({"event": "denied-response", "host": host,
                                     "status": int(m.group(1)), "host_halted": halted})
                    self.request.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    upstream.close()
                except OSError:
                    pass
        except (OSError, ValueError):
            return

class Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--port", type=int, default=8899)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--deny-ceiling", type=int, default=20,
                    help="halt a host after more than N denied/rate-limited responses")
    ap.add_argument("--audit", default=None)
    ap.add_argument("--write-config", action="store_true",
                    help="write memory/targets/<prog>/egress-proxy.json so wrap.py routes children through this proxy")
    args = ap.parse_args()

    root = os.path.realpath(os.environ.get("T2D_ROOT") or
                            os.path.join(os.path.dirname(__file__), "..", ".."))
    stop_paths = [os.path.join(root, "memory", "STOP"),
                  os.path.join(root, "memory", "runs", "STOP")]
    try:
        _, manifest = load_manifest(args.manifest)
    except Exception as e:
        print("error: cannot load manifest: %s" % e)
        return 2

    state = State(manifest, args.audit, args.deny_ceiling, stop_paths)
    srv = Proxy((args.host, args.port), Handler)
    srv.state = state

    if args.write_config:
        # control-plane handshake: wrap.py reads this file and routes every
        # wrapped child through the proxy. Written only after the socket is
        # bound, so a config never points at a dead proxy.
        prog = manifest.get("program")
        if not prog:
            print("error: manifest has no program handle — cannot write config")
            return 2
        cfg_dir = os.path.join(root, "memory", "targets", prog)
        os.makedirs(cfg_dir, exist_ok=True)
        cfg_path = os.path.join(cfg_dir, "egress-proxy.json")
        with open(cfg_path, "w") as f:
            json.dump({"port": args.port, "enabled": True,
                       "audit": args.audit,
                       "written": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
                      f, indent=2, sort_keys=True)
        print("config written: %s — wrapped tools now route through this proxy" % cfg_path)

    print("egress-proxy listening on %s:%d — scope enforced per-request; audit: %s"
          % (args.host, args.port, args.audit or "off"))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0

if __name__ == "__main__":
    sys.exit(main())
