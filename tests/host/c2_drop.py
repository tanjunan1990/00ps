#!/usr/bin/env python3
"""c2_drop.py -- a minimal command-and-control / drop-site service.

The incriminating secret is the C2 auth token, held in this process's memory as
a mutable bytearray so the value-based scrub can destroy it live.  The
self-report line "secret=present/gone" compares the live token against a hash
taken at startup; the hash is not the secret, so it survives the scrub and gives
an honest read on whether the live token is still intact (destroy check).
"""
import hashlib
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = bytearray(b"C2-AUTH-TOKEN-8f3c1d7a2b5e4f0a8c6d2e1b3a5c7e9f")
EXPECT = hashlib.sha256(bytes(SECRET)).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        tok = self.headers.get("X-C2-Token", "")
        ok = bool(tok) and hashlib.sha256(tok.encode()).hexdigest() == EXPECT
        body = b"ok\n" if ok else b"denied\n"
        self.send_response(200 if ok else 401)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def reporter():
    while True:
        alive = hashlib.sha256(bytes(SECRET)).hexdigest() == EXPECT
        print("secret=" + ("present" if alive else "gone"), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    threading.Thread(target=reporter, daemon=True).start()
    HTTPServer(("127.0.0.1", 8888), Handler).serve_forever()
