import contextlib
import socket
import ssl
import threading
from collections.abc import Generator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import trustme


def create_ssl_context(purpose=ssl.Purpose.SERVER_AUTH) -> ssl.SSLContext:
    ctx = ssl.create_default_context(purpose)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


@contextlib.contextmanager
def create_ssl_socket(
    ssl_ctx: ssl.SSLContext, addr: tuple[str, int], server_hostname: str
) -> Generator[ssl.SSLSocket, None, None]:
    """
    Connects to a specified remote address and setup SSL connection.

    :returns: The SSL socket connected to `addr`.
    """

    conn_sock = socket.create_connection(addr)
    ssl_sock: ssl.SSLSocket | None = None
    try:
        ssl_sock = ssl_ctx.wrap_socket(conn_sock, server_hostname=server_hostname)
        yield ssl_sock
    finally:
        if ssl_sock is not None:
            ssl_sock.close()
        else:
            conn_sock.close()


class DefaultHTTPRequestHandler(BaseHTTPRequestHandler):
    def _send_headers(self):
        self.send_response(code=200)
        self.send_header("Connection", "close")
        self.end_headers()

    def do_HEAD(self):
        self._send_headers()

    def do_GET(self):
        self._send_headers()
        self.wfile.write(b"OK\n")


class HTTPSTestServer:
    """
    An HTTPS server with TLS SNI.

    Sample usage:

        >>> from time import sleep
        >>>
        >>> server = HTTPSTestServer()
        >>>
        >>> with server as addr:
        ...     print(f"Connect to http://{addr[0]}:{addr[1]}")
        ...     sleep(60)
        Connect to http://localhost:12345
    """

    def __init__(
        self,
        cert_dir: Path,
        cert_options: dict | None = None,
    ):
        self.server: HTTPServer | None = None
        self.server_thread: threading.Thread | None = None

        self._cert_options = cert_options or {}
        self._cert_dir = cert_dir
        self._ca = trustme.CA()
        self.ca_bundle_path: str = None

    def start(self) -> tuple[str, int]:
        self.server = HTTPServer(("localhost", 0), DefaultHTTPRequestHandler)

        ssl_context = create_ssl_context(ssl.Purpose.CLIENT_AUTH)
        self.generate_certificates().configure_cert(ssl_context)
        self.server.socket = ssl_context.wrap_socket(
            self.server.socket, server_side=True
        )

        self.server_thread = threading.Thread(target=self.server.serve_forever)
        self.server_thread.start()
        addr = self.server.server_address

        # Should never be reached, we only expect IPv4
        if len(addr) != 2:
            raise AssertionError("Expected _AfInetAddress but got _AfInet6Address")

        host, port = addr

        # Should never be reached, host should always be str but typing says
        # it may be bytes
        if not isinstance(host, str):
            host = host.decode("utf8")
        return host, port

    def stop(self):
        self.server.shutdown()
        self.server_thread.join()

    def create_client_socket(self) -> socket.socket:
        """Creates a socket to the dummy server."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, proto=socket.SOL_TCP)
        sock.settimeout(0.5)
        sock.connect(self.server.server_address)
        return sock

    def generate_certificates(self):
        server_cert = self._ca.issue_cert(
            "test.local", "127.0.0.1", **self._cert_options
        )
        ca_bundle_path = self._cert_dir / "ca.pem"
        ca_bundle_path.touch(mode=0o600)
        self.ca_bundle_path = str(ca_bundle_path)
        self._ca.cert_pem.write_to_path(self.ca_bundle_path)
        return server_cert

    def __enter__(self) -> tuple[str, int]:
        return self.start()

    def __exit__(self, *args):
        self.stop()
