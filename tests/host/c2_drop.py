#!/usr/bin/env python3
"""c2_drop.py -- a minimal command-and-control / drop-site service.

The incriminating token is hex-decoded straight into a bytearray, so the
plaintext never exists as a .rodata literal, in argv, in a file, or in a
temporary bytes object -- only in this one heap object.  The self-report hashes
the bytearray in place (no bytes() copy), so the plaintext has a single live
home and the value-based scrub can destroy it cleanly.
"""
import hashlib
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

HEX = "43322d415554482d544f4b454e2d3866336331643761326235653466306138633664326531623361356337653966"
SECRET = bytearray.fromhex(HEX)
EXPECT = hashlib.sha256(SECRET).hexdigest()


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
        alive = hashlib.sha256(SECRET).hexdigest() == EXPECT
        print("secret=" + ("present" if alive else "gone"), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    threading.Thread(target=reporter, daemon=True).start()
    HTTPServer(("127.0.0.1", 8888), Handler).serve_forever()
