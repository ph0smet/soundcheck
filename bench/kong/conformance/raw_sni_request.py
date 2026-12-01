#!/usr/bin/env python3
"""Send one pinned-conformance HTTPS request with verbatim TLS SNI bytes.

curl normalizes URL hostnames and cannot test Kong's case-sensitive wildcard
SNI operators. This transport is intentionally narrow: the harness owns the
route fixture, method, path, and expected target response.
"""

import socket
import ssl
import sys


def main() -> None:
    if len(sys.argv) != 6:
        raise SystemExit("usage: raw_sni_request.py PORT METHOD PATH HOST SNI")
    port = int(sys.argv[1])
    method, path, host, sni = sys.argv[2:]
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=sni) as tls:
            tls.settimeout(10)
            request = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Kong-Debug: 1\r\n"
                "Connection: close\r\n\r\n"
            )
            tls.sendall(request.encode("ascii"))
            chunks = []
            while True:
                try:
                    chunk = tls.recv(8192)
                except ssl.SSLEOFError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
    headers = b"".join(chunks).split(b"\r\n\r\n", 1)[0]
    sys.stdout.buffer.write(headers + b"\n")


if __name__ == "__main__":
    main()
