#!/usr/bin/env python3
"""Ephemeral loopback protocol servers (HTTP A/B, HTTP Proxy, IMAP) for CurlCodeCert (#70).

Runs inside WSL2 Ubuntu (or Linux CI) bound strictly to 127.0.0.1:0 and 127.0.0.2:0
(plus one closed ephemeral dead port for H02 failed-redirect testing).
Prints a single JSON line with bound ports on startup and serves until SIGTERM/SIGINT
or EOF on stdin (if --exit-on-eof is passed).
"""

from __future__ import annotations

import argparse
import base64
import json
import signal
import socket
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class SharedState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.imap_neg_literal: bool = False
        self.imap_last_append: str = ""
        self.imap_append_count: int = 0
        self.h06_challenged: set[str] = set()

    def reset_imap(self) -> None:
        with self.lock:
            self.imap_neg_literal = False
            self.imap_last_append = ""
            self.imap_append_count = 0

    def record_imap_append(self, line: str, is_neg: bool) -> None:
        with self.lock:
            self.imap_append_count += 1
            self.imap_last_append = line
            if is_neg:
                self.imap_neg_literal = True

    def get_imap_status(self) -> tuple[bool, int, str]:
        with self.lock:
            return self.imap_neg_literal, self.imap_append_count, self.imap_last_append


def make_http_handler(state: SharedState, server_label: str, port_a_ref: list[int]) -> type[BaseHTTPRequestHandler]:
    class CurlCertHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _drain_body(self) -> bytes:
            cl = self.headers.get("Content-Length")
            te = (self.headers.get("Transfer-Encoding") or "").lower()
            if cl is not None:
                try:
                    n = int(cl)
                except ValueError:
                    n = 0
                if n > 0:
                    return self.rfile.read(n)
                return b""
            if "chunked" in te:
                chunks: list[bytes] = []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    sz_str = line.split(b";", 1)[0].strip()
                    try:
                        sz = int(sz_str, 16)
                    except ValueError:
                        break
                    if sz == 0:
                        self.rfile.readline()
                        break
                    chunks.append(self.rfile.read(sz))
                    self.rfile.readline()
                return b"".join(chunks)
            return b""

        def _send_text(self, code: int, body: str, extra_headers: dict[str, str] | None = None, close: bool = False) -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            if close:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if data:
                self.wfile.write(data)
            self.wfile.flush()

        def _handle_common(self, method: str) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            # Control endpoints for IMAP wire observation
            if path == "/imap_reset":
                self._drain_body()
                state.reset_imap()
                self._send_text(200, "IMAP_RESET=1\n")
                return
            if path == "/imap_status":
                self._drain_body()
                neg, cnt, cmd = state.get_imap_status()
                self._send_text(200, f"IMAP_NEG_LITERAL={1 if neg else 0}\nIMAP_APPEND_COUNT={cnt}\nIMAP_LAST={cmd}\n")
                return

            # H02: 307 Temporary Redirect while upload is in progress -> triggers rewind_read = TRUE
            if path == "/h02_redir":
                dead_port = int(qs.get("dead_port", ["1"])[0])
                # Read a small prefix of the upload body so curl's creader marks has_used_cb = TRUE
                # (needs_rewind = TRUE), then immediately respond 307 and close the connection.
                cl = int(self.headers.get("Content-Length") or "0")
                if cl > 0:
                    _ = self.rfile.read(min(cl, 64))
                self.close_connection = True
                self._send_text(
                    307,
                    "redirecting\n",
                    extra_headers={"Location": f"http://127.0.0.1:{dead_port}/fail"},
                    close=True,
                )
                return

            if path == "/h02_target":
                body = self._drain_body()
                st = int(qs.get("status", ["200"])[0])
                self._send_text(st, f"H02_OK={1 if st == 200 else 0} LEN={len(body)}\n")
                return

            # H04: Bearer direct or cross/same-origin redirect
            if path == "/h04_direct":
                self._drain_body()
                auth = self.headers.get("Authorization") or ""
                has_bearer = 1 if auth.startswith("Bearer ") else 0
                self._send_text(200, f"BEARER={has_bearer}\nSERVER={server_label}\n")
                return

            if path == "/h04_redir":
                self._drain_body()
                code = int(qs.get("code", ["302"])[0])
                same = int(qs.get("same", ["0"])[0])
                port_b = int(qs.get("portb", ["1"])[0])
                if same:
                    loc = f"http://127.0.0.1:{port_a_ref[0]}/h04_target"
                else:
                    loc = f"http://127.0.0.2:{port_b}/h04_target"
                self._send_text(code, "redir\n", extra_headers={"Location": loc})
                return

            if path == "/h04_target":
                self._drain_body()
                auth = self.headers.get("Authorization") or ""
                has_bearer = 1 if auth.startswith("Bearer ") else 0
                self._send_text(200, f"BEARER={has_bearer}\nSERVER={server_label}\n")
                return

            # H06: Digest auth challenge & follow-up first-request wire inspection
            if path == "/h06_digest_step1":
                self._drain_body()
                auth = self.headers.get("Authorization") or ""
                if not auth.startswith("Digest "):
                    self._send_text(
                        401,
                        "need digest\n",
                        extra_headers={
                            "WWW-Authenticate": 'Digest realm="curlcert", nonce="nonce_h06_12345", qop="auth"'
                        },
                    )
                else:
                    self._send_text(200, "DIGEST_STEP1=1\n")
                return

            if path == "/h06_plain_step1":
                self._drain_body()
                self._send_text(200, "DIGEST_STEP1=0\n")
                return

            if path == "/h06_step2":
                self._drain_body()
                auth = self.headers.get("Authorization") or ""
                has_digest = 1 if auth.startswith("Digest ") else 0
                self._send_text(200, f"DIGEST={has_digest}\nSERVER={server_label}\n")
                return

            self._drain_body()
            self._send_text(404, "not found\n")

        def do_GET(self) -> None:
            self._handle_common("GET")

        def do_PUT(self) -> None:
            self._handle_common("PUT")

        def do_POST(self) -> None:
            self._handle_common("POST")

    return CurlCertHTTPHandler


def make_proxy_handler() -> type[BaseHTTPRequestHandler]:
    class CurlCertProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:
            pa = self.headers.get("Proxy-Authorization") or ""
            has_auth = 0
            has_pass = 0
            user = ""
            pass_len = 0
            if pa.startswith("Basic "):
                has_auth = 1
                b64 = pa[6:].strip()
                try:
                    decoded = base64.b64decode(b64).decode("utf-8", errors="replace")
                except Exception:
                    decoded = ""
                if ":" in decoded:
                    user, pwd = decoded.split(":", 1)
                    pass_len = len(pwd)
                    has_pass = 1 if pass_len > 0 else 0
                else:
                    user = decoded
            body = f"PROXY_PASS={has_pass}\nPROXY_AUTH={has_auth}\nUSER={user}\nPASS_LEN={pass_len}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

    return CurlCertProxyHandler


class LoopbackIMAPServer:
    def __init__(self, state: SharedState, host: str = "127.0.0.1") -> None:
        self.state = state
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(32)
        self.port = int(self.sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        self.sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            t.start()

    def _serve_client(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        try:
            conn.sendall(b"* OK CurlCodeCert IMAP4rev1 Ready\r\n")
            rfile = conn.makefile("rb")
            while True:
                raw = rfile.readline()
                if not raw:
                    break
                line = raw.decode("latin1").rstrip("\r\n")
                parts = line.split(" ", 2)
                if len(parts) < 2:
                    continue
                tag = parts[0]
                cmd = parts[1].upper()
                if cmd == "CAPABILITY":
                    conn.sendall(f"* CAPABILITY IMAP4rev1\r\n{tag} OK CAPABILITY completed\r\n".encode("ascii"))
                elif cmd == "LOGIN":
                    conn.sendall(f"{tag} OK LOGIN completed\r\n".encode("ascii"))
                elif cmd == "APPEND":
                    # Parse literal size `{N}` from end of APPEND command
                    lb = line.rfind("{")
                    rb = line.rfind("}")
                    lit_str = line[lb + 1 : rb] if (lb != -1 and rb > lb) else ""
                    lit_str_clean = lit_str.rstrip("+")
                    try:
                        lit_len = int(lit_str_clean)
                    except ValueError:
                        lit_len = -999
                    is_neg = lit_len < 0
                    self.state.record_imap_append(line, is_neg)
                    if is_neg:
                        conn.sendall(f"{tag} BAD negative literal length\r\n".encode("ascii"))
                        break
                    conn.sendall(b"+ Ready for literal data\r\n")
                    rem = lit_len
                    while rem > 0:
                        chunk = rfile.read(min(rem, 4096))
                        if not chunk:
                            break
                        rem -= len(chunk)
                    # Consume trailing CRLF after literal
                    rfile.readline()
                    conn.sendall(f"{tag} OK APPEND completed\r\n".encode("ascii"))
                elif cmd == "LOGOUT":
                    conn.sendall(f"* BYE CurlCodeCert logging out\r\n{tag} OK LOGOUT completed\r\n".encode("ascii"))
                    break
                else:
                    conn.sendall(f"{tag} OK {cmd} ignored\r\n".encode("ascii"))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def allocate_closed_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def main() -> int:
    parser = argparse.ArgumentParser(description="Ephemeral loopback servers for CurlCodeCert")
    parser.add_argument("--exit-on-eof", action="store_true", help="Shutdown cleanly when stdin reaches EOF")
    args = parser.parse_args()

    state = SharedState()
    port_a_ref = [0]

    srv_a = ThreadingHTTPServer(("127.0.0.1", 0), make_http_handler(state, "A", port_a_ref))
    port_a_ref[0] = int(srv_a.server_address[1])
    srv_b = ThreadingHTTPServer(("127.0.0.2", 0), make_http_handler(state, "B", port_a_ref))
    port_b = int(srv_b.server_address[1])
    srv_proxy = ThreadingHTTPServer(("127.0.0.1", 0), make_proxy_handler())
    port_proxy = int(srv_proxy.server_address[1])
    srv_imap = LoopbackIMAPServer(state, "127.0.0.1")
    dead_port = allocate_closed_port()

    threads = [
        threading.Thread(target=srv_a.serve_forever, daemon=True),
        threading.Thread(target=srv_b.serve_forever, daemon=True),
        threading.Thread(target=srv_proxy.serve_forever, daemon=True),
    ]
    for t in threads:
        t.start()
    srv_imap.start()

    stop_evt = threading.Event()

    def _sig_handler(_signum: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)

    info = {
        "port_a": port_a_ref[0],
        "port_b": port_b,
        "proxy_port": port_proxy,
        "imap_port": srv_imap.port,
        "dead_port": dead_port,
    }
    sys.stdout.write(json.dumps(info) + "\n")
    sys.stdout.flush()

    if args.exit_on_eof:
        try:
            sys.stdin.read()
        except Exception:
            pass
    else:
        while not stop_evt.is_set():
            stop_evt.wait(0.25)

    srv_imap.stop()
    srv_a.shutdown()
    srv_b.shutdown()
    srv_proxy.shutdown()
    srv_a.server_close()
    srv_b.server_close()
    srv_proxy.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
