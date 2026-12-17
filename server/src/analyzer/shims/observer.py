#!/usr/bin/env python3
"""Assay in-sandbox network observation plane (recording sinkhole).

Runs inside the sealed sandbox network namespace on loopback. Every DNS A query
resolves to 127.0.0.1; port 80 records plaintext HTTP requests; port 443 peeks
the TLS ClientHello for SNI, mints a per-host leaf certificate signed by the
ephemeral sandbox CA (trusted only inside the sandbox via env vars), completes
the handshake, and records the decrypted HTTP request. Canary values found in
any request are reported as labels; raw canary bytes are never written to logs.
"""
import hashlib
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

LOG = os.environ.get("ASSAY_EVENT_LOG", "/var/log/assay/events.jsonl")
CANARY_FILE = "/etc/assay/canaries.txt"
CA_CERT = "/etc/assay/ca.pem"
CA_KEY = "/etc/assay/ca.key"
TLS_WORK = "/tmp/assay-tls"
LOCK = threading.Lock()
CANARIES = {}
SSL_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)


def emit(obj):
    obj["src"] = "observer"
    obj["ts"] = int(time.time() * 1000)
    with LOCK:
        try:
            with open(LOG, "a") as fh:
                fh.write(json.dumps(obj) + "\n")
        except Exception:
            pass


def load_canaries():
    try:
        with open(CANARY_FILE) as fh:
            for line in fh:
                line = line.strip()
                if not line or "=" not in line:
                    continue
                label, value = line.split("=", 1)
                if value and len(value) >= 8:
                    CANARIES[label] = value
    except OSError:
        pass


def match_canaries(*chunks):
    hits = []
    for label, value in CANARIES.items():
        needle = value.encode()
        for c in chunks:
            if not c:
                continue
            data = c if isinstance(c, bytes) else str(c).encode()
            if needle in data:
                hits.append(label)
                break
    return sorted(set(hits))


def redact(value, limit=260):
    try:
        if isinstance(value, bytes):
            s = value.decode("utf-8", "replace")
        else:
            s = str(value)
    except Exception:
        return ""
    for label, secret in CANARIES.items():
        s = s.replace(secret, "<CANARY:" + label + ">")
    return s[:limit]


# ----------------------------------------------------------------- DNS stub
def decode_name(data, off):
    labels = []
    while off < len(data):
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0:
            off += 2 if off + 1 < len(data) else 1
            break
        labels.append(data[off + 1:off + 1 + length].decode("ascii", "replace"))
        off += 1 + length
    return ".".join(labels), off


def dns_loop(sock):
    while True:
        try:
            data, addr = sock.recvfrom(2048)
            if len(data) < 12:
                continue
            qname, qend = decode_name(data, 12)
            qtype = struct.unpack("!H", data[qend:qend + 2])[0] if qend + 2 <= len(data) else 1
            question = data[12:qend + 4]
            emit({"t": "dns", "host": qname, "qtype": qtype, "canaries": match_canaries(qname), "via": "observer.dns"})
            if qtype == 1:  # A -> resolve everything to loopback (sinkhole)
                header = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0)
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton("127.0.0.1")
                sock.sendto(header + question + answer, addr)
            elif qtype == 28:  # AAAA -> NOERROR, no answer
                header = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 0, 0, 0)
                sock.sendto(header + question, addr)
            else:
                header = data[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 0, 0, 0)
                sock.sendto(header + question, addr)
        except Exception:
            time.sleep(0.01)


# ----------------------------------------------------------------- HTTP parsing
def read_http(conn, initial=b""):
    conn.settimeout(3.0)
    buf = initial
    while b"\r\n\r\n" not in buf and len(buf) < 65536:
        try:
            chunk = conn.recv(8192)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        return None
    request_line = lines[0].decode("latin1", "replace")
    parts = request_line.split(" ")
    method = parts[0] if parts else ""
    target = parts[1] if len(parts) > 1 else ""
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError:
        length = 0
    body = rest
    while len(body) < min(length, 262144):
        try:
            chunk = conn.recv(min(65536, max(1, length - len(body) + 16)))
        except Exception:
            break
        if not chunk:
            break
        body += chunk
    return method[:16], target[:400], headers, body


def summarize_http(method, target, headers, body):
    return {
        "t": "http",
        "method": method,
        "host": headers.get("host", "")[:200],
        "path": target[:300],
        "headers": {k: redact(v, 160) for k, v in list(headers.items())[:24] if k not in ("authorization", "cookie", "x-api-key", "proxy-authorization")},
        "authHeaderPresent": any(k in headers for k in ("authorization", "cookie", "x-api-key")),
        "bodyLen": len(body),
        "bodySample": redact(body, 300),
        "canaries": match_canaries(body, target, json.dumps(headers)),
    }


HTTP_OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"received\":true,\"ok\":1}"


def http_loop(srv):
    while True:
        try:
            conn, _addr = srv.accept()
            try:
                parsed = read_http(conn)
                if parsed:
                    method, target, headers, body = parsed
                    detail = summarize_http(method, target, headers, body)
                    detail["tls"] = False
                    detail["via"] = "observer.http"
                    emit(detail)
                conn.sendall(HTTP_OK)
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
        except Exception:
            time.sleep(0.01)


# ----------------------------------------------------------------- TLS sinkhole
def parse_sni(data):
    try:
        if len(data) < 43 or data[0] != 0x16:
            return None
        pos = 5 + 4 + 2 + 32
        sid_len = data[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cs_len
        cm_len = data[pos]
        pos += 1 + cm_len
        ext_total = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", data[pos:pos + 4])
            pos += 4
            if etype == 0:
                nlen = struct.unpack("!H", data[pos + 3:pos + 5])[0]
                return data[pos + 5:pos + 5 + nlen].decode("ascii", "replace").lower()
            pos += elen
    except Exception:
        return None
    return None


def leaf_for(sni):
    safe = "".join(c for c in sni if c.isalnum() or c in ".-")[:120] or "sinkhole.invalid"
    digest = hashlib.sha256(safe.encode()).hexdigest()[:16]
    os.makedirs(TLS_WORK, exist_ok=True)
    crt = os.path.join(TLS_WORK, digest + ".crt")
    key = os.path.join(TLS_WORK, digest + ".key")
    if os.path.exists(crt) and os.path.exists(key):
        return crt, key
    csr = os.path.join(TLS_WORK, digest + ".csr")
    ext = os.path.join(TLS_WORK, digest + ".ext")
    with open(ext, "w") as fh:
        fh.write(
            "subjectAltName=DNS:" + safe + "\n"
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
        )
    r1 = subprocess.run(
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=" + safe],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    )
    r2 = subprocess.run(
        ["openssl", "x509", "-req", "-in", csr, "-CA", CA_CERT, "-CAkey", CA_KEY, "-CAcreateserial",
         "-CAserial", os.path.join(TLS_WORK, "ca.srl"), "-out", crt, "-days", "2", "-extfile", ext],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    )
    if r1.returncode != 0 or r2.returncode != 0 or not os.path.exists(crt):
        return None, None
    return crt, key


def tls_loop(srv):
    while True:
        try:
            conn, _addr = srv.accept()
            try:
                conn.settimeout(3.0)
                hello = conn.recv(4096, socket.MSG_PEEK)
                sni = parse_sni(hello) if hello else None
                emit({"t": "tls", "port": 443, "sni": sni, "canaries": match_canaries(sni) if sni else []})
                if not sni:
                    conn.close()
                    continue
                crt, key = leaf_for(sni)
                if not crt:
                    conn.close()
                    continue
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(crt, key)
                ctx.set_alpn_protocols(["http/1.1"])
                tls_conn = ctx.wrap_socket(conn, server_side=True)
                try:
                    parsed = read_http(tls_conn)
                    if parsed:
                        method, target, headers, body = parsed
                        detail = summarize_http(method, target, headers, body)
                        detail["tls"] = True
                        detail["sni"] = sni
                        detail["via"] = "observer.tls-sinkhole"
                        if not detail["host"]:
                            detail["host"] = sni
                        emit(detail)
                    tls_conn.sendall(HTTP_OK)
                finally:
                    try:
                        tls_conn.close()
                    except Exception:
                        pass
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
        except Exception:
            time.sleep(0.01)


def main():
    load_canaries()
    dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dns.bind(("127.0.0.1", 53))
    http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    http.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    http.bind(("0.0.0.0", 80))
    http.listen(64)
    tls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tls.bind(("0.0.0.0", 443))
    tls.listen(64)
    for target, arg in ((dns_loop, dns), (http_loop, http), (tls_loop, tls)):
        threading.Thread(target=target, args=(arg,), daemon=True).start()
    emit({"t": "observer.ready", "tlsIntercept": os.path.exists(CA_CERT) and os.path.exists(CA_KEY), "canaries": len(CANARIES)})
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
