#!/usr/bin/env python3
"""A local stand-in for Jev's /v1/systemone, for `make demo-mvp FAKE=1`.

It answers every POST with one recorded answer (testdata/jev/
bruteforce-answer.json, jev-1.13.0) and counts the calls. It checks nothing
and keeps nothing. Usage: python3 -I fake-jev.py ANSWER.json PORT
"""
import http.server
import sys

ANSWER = open(sys.argv[1], "rb").read()
PORT = int(sys.argv[2])
calls = 0


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        global calls
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path != "/v1/systemone":
            self.send_error(404)
            return
        calls += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(ANSWER)))
        self.end_headers()
        self.wfile.write(ANSWER)

    def do_GET(self):
        body = ("calls %d\n" % calls).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
