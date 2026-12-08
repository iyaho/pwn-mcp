"""Practice target: serve a binary on a TCP port, one process per connection.

usage: python3 serve.py <binary> [port]      (listens on 127.0.0.1, default port 31337)
"""
import socketserver
import subprocess
import sys

BINARY = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 31337


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        fd = self.request.fileno()
        try:
            subprocess.run([BINARY], stdin=fd, stdout=fd, stderr=subprocess.DEVNULL, timeout=30)
        except subprocess.TimeoutExpired:
            pass


class Server(socketserver.ForkingTCPServer):
    allow_reuse_address = True


Server(("127.0.0.1", PORT), Handler).serve_forever()
