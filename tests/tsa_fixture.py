"""A time-stamping authority on the test machine, for the RFC 3161 tests: openssl
makes a CA, a TSA certificate (timeStamping, critical) and answers queries."""
from pathlib import Path
import subprocess


def _run(*args, **kwargs):
    subprocess.run(args, check=True, capture_output=True, **kwargs)


class LocalTSA:
    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.ca = self.dir / "ca.pem"
        _run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "3",
             "-subj", "/CN=Test TSA root", "-keyout", str(self.dir / "ca.key"), "-out", str(self.ca))
        (self.dir / "tsa.ext").write_text("extendedKeyUsage = critical,timeStamping\nkeyUsage = critical,digitalSignature\n")
        _run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=Test TSA",
             "-keyout", str(self.dir / "tsa.key"), "-out", str(self.dir / "tsa.csr"))
        _run("openssl", "x509", "-req", "-in", str(self.dir / "tsa.csr"), "-CA", str(self.ca), "-CAkey", str(self.dir / "ca.key"),
             "-CAcreateserial", "-days", "2", "-extfile", str(self.dir / "tsa.ext"), "-out", str(self.dir / "tsa.pem"))
        (self.dir / "serial").write_text("01\n")
        (self.dir / "ts.cnf").write_text(f"""[ tsa ]
default_tsa = local
[ local ]
dir = {self.dir}
serial = $dir/serial
signer_cert = $dir/tsa.pem
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.1
digests = sha256
accuracy = secs:1
ess_cert_id_alg = sha256
""")
        self.queries = []

    def send(self, url, query):
        """Answers like a TSA at any URL; records the URL and the query."""
        self.queries.append((url, query))
        request, reply = self.dir / "request.tsq", self.dir / "reply.tsr"
        request.write_bytes(query)
        _run("openssl", "ts", "-reply", "-config", str(self.dir / "ts.cnf"), "-queryfile", str(request),
             "-out", str(reply))
        return reply.read_bytes()


def serve(directory, port_file):
    """Answers RFC 3161 queries over HTTP on 127.0.0.1 until killed; writes the port."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    tsa = LocalTSA(directory)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            reply = tsa.send(self.path, self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    Path(port_file).write_text(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    import sys
    serve(sys.argv[1], sys.argv[2])
