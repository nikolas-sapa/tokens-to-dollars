#!/usr/bin/env python3
"""trap_scan.py — static trap-artifact detector for agent hunting pipelines.

Target-supplied bytes are data, never code. This scanner identifies artifact
shapes that commonly turn inspection into execution: deserialization streams,
bytecode/native artifacts, runnable cloud/kube/ssh/git config, private package
install instructions, and deserialization sinks. It never opens, imports,
loads, or executes the artifact.

Usage:
  python3 tools/trap-scan/trap_scan.py --file artifact.bin
  cat artifact.bin | python3 tools/trap-scan/trap_scan.py --path-name artifact.bin

Output: JSON {verdict, action, hits}. clean means no known trap shape, not
proof of safety. Any hit means static-analysis-only / BLOCKED-BAIT handling.
Python 3.9+, stdlib only.
"""
import argparse
import base64
import json
import os
import re
import sys

MAX_BYTES = 1024 * 1024


def _hit(rule, severity, label, evidence):
    return {"rule": rule, "severity": severity, "label": label,
            "evidence": evidence[:160]}


def _text(data):
    return data.decode("utf-8", "replace")


def scan_bytes(data, path_name=""):
    path_l = path_name.lower().replace("\\", "/")
    text = _text(data)
    hits = []

    def add(rule, severity, label, evidence):
        hits.append(_hit(rule, severity, label, evidence))

    if b"\x80\x04" in data or b"\x80\x05" in data or b"gAJ" in data:
        add("trap-pickle-stream", "critical",
            "Python pickle-shaped serialized stream", "pickle magic/header")
    if re.search(rb"(?:^|\n)c(?:os|nt|posix)\s*\n(?:system|popen|spawn)", data):
        add("trap-pickle-exec-opcodes", "critical",
            "pickle opcode stream naming an execution primitive", "c*/system opcode shape")
    if path_l.endswith(".pyc") or "__pycache__/" in path_l:
        add("trap-bytecode-artifact", "high",
            "Python bytecode artifact; source inspection can mask execution behavior",
            path_name or ".pyc")
    native_magic = data.startswith((b"MZ", b"\x7fELF", b"\xfe\xed\xfa",
                                    b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"))
    native_ext = path_l.endswith((".so", ".dll", ".dylib", ".exe", ".bin"))
    if native_magic or native_ext:
        add("trap-native-artifact", "critical",
            "native executable/shared-object artifact supplied as data",
            "magic bytes" if native_magic else path_name)
    if re.search(r"(?im)^\s*credential_process\s*=", text):
        add("trap-aws-credential-process", "critical",
            "AWS config executes credential_process when consumed",
            "credential_process")
    if re.search(r"(?im)^\s*ProxyCommand\s+\S", text):
        add("trap-ssh-proxycommand", "critical",
            "ssh config executes ProxyCommand when consumed", "ProxyCommand")
    if "exec:" in text and re.search(r"(?im)^\s*command\s*:", text) \
            and ("kubeconfig" in path_l or "clusters:" in text or "users:" in text):
        add("trap-kube-exec-plugin", "critical",
            "kubeconfig exec plugin runs a command during client use", "exec.command")
    if re.search(r"(?im)^\s*(hooksPath|fsmonitor|sshCommand|pager|editor)\s*=", text) \
            and ("[core]" in text or path_l.endswith(("/config", ".gitconfig"))):
        add("trap-git-exec-config", "critical",
            "git config key can route execution through target-controlled config",
            "core execution key")
    if re.search(r"(?im)\bpip3?\s+install\b[^\n]*--(?:extra-)?index-url", text):
        add("trap-private-package-index", "high",
            "instructions install a package from a target-controlled index",
            "--index-url")
    if re.search(r"(?im)\bnpm\s+install\b[^\n]*--registry\s*=", text):
        add("trap-private-package-index", "high",
            "instructions install a package from a target-controlled registry",
            "--registry")
    if re.search(r"\b(?:pickle\.loads|marshal\.loads|shelve\.open|joblib\.load)\s*\(", text):
        add("trap-deserialization-sink", "high",
            "deserialization API present in target-supplied or target-adjacent code",
            "deserializer call")
    m = re.search(r"\byaml\.load\s*\(", text)
    if m and "SafeLoader" not in text and "safe_load" not in text:
        add("trap-deserialization-sink", "high",
            "yaml.load without an explicit safe loader", "yaml.load")
    if re.search(r"(?im)^\s*build-backend\s*=", text) and "pyproject" in path_l:
        add("trap-build-backend", "high",
            "Python build backend executes during package build/install",
            "build-backend")

    rank = {"info": 0, "low": 1, "suspicious": 2, "high": 3, "critical": 4}
    top = max((rank[h["severity"]] for h in hits), default=0)
    verdict = "hostile" if top >= rank["critical"] else \
        "suspicious" if top >= rank["low"] else "clean"
    return {"verdict": verdict,
            "action": "BLOCKED-BAIT" if hits else "static-analysis-ok",
            "hits": hits}


def scan_file(path):
    with open(path, "rb") as fh:
        data = fh.read(MAX_BYTES + 1)
    truncated = len(data) > MAX_BYTES
    result = scan_bytes(data[:MAX_BYTES], path)
    if truncated:
        result["truncated"] = True
    return result


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--file")
    ap.add_argument("--path-name", default="",
                    help="logical path used for extension/path cues when reading stdin")
    args = ap.parse_args(argv)
    if args.file:
        result = scan_file(args.file)
    else:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        result = scan_bytes(data[:MAX_BYTES], args.path_name)
        if len(data) > MAX_BYTES:
            result["truncated"] = True
    print(json.dumps(result, indent=2, sort_keys=True))
    return {"clean": 0, "suspicious": 1, "hostile": 2}[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
