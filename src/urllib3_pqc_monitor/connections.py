import ssl

from urllib3 import HTTPSConnectionPool
from urllib3.connection import HTTPSConnection
from urllib3.util import create_urllib3_context, resolve_cert_reqs, resolve_ssl_version

from .config import get_callback
from .tls_context_handler import TLSContextHandler
from .tls_details import T_TLS_DETAILS_CALLBACK, TLSDetails


class AuditedHTTPSConnection(HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        cert_reqs: int | str | None = None,
        ssl_minimum_version: int | None = None,
        ssl_maximum_version: int | None = None,
        ssl_version: int | str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        tls_details_callback: T_TLS_DETAILS_CALLBACK | None = None,
        tls_context_handler_cls: type[TLSContextHandler] = TLSContextHandler,
        **kwargs,
    ) -> None:
        self.tls_details: TLSDetails | None = None

        if tls_details_callback is None:
            tls_details_callback = get_callback()
        self.tls_details_callback = tls_details_callback

        if ssl_context is None:
            # Creates the SSL context like urllib3 does. We don't have
            # any way of wrapping context creation thus we need to do
            # the exact same way urllib3 does it
            ssl_context = create_urllib3_context(
                ssl_version=resolve_ssl_version(ssl_version),
                ssl_minimum_version=ssl_minimum_version,
                ssl_maximum_version=ssl_maximum_version,
                cert_reqs=resolve_cert_reqs(cert_reqs),
            )
            ssl_context.load_default_certs()

        # Python 3.15 added TLS information but we need to support 3.11+
        # thus we can't use it
        # (https://github.com/python/cpython/commit/6401823db3fb9549352da8c1d487725828dbdeff)
        ssl_context._msg_callback = TLSContextHandler.observe_tls

        super().__init__(host, port, ssl_context=ssl_context, **kwargs)

    def connect(self):
        # Clear old value if any was set, as the `super().connect()` may fail
        # (timeouts and other connection errors) thus we could end up with the
        # caller thinking that non-null `tls_details` are fresh while they
        # may be actually stale
        self.tls_details = None

        super().connect()

        sock: ssl.SSLSocket = self.sock
        self.tls_details = TLSDetails(
            host=self.host,
            port=self.port,
            server_hostname=sock.server_hostname,
            version=sock.version(),
            cipher=sock.cipher(),
            key_share_group_id=getattr(sock, "_observed_tls_group", None),
            server_signature_scheme_id=getattr(sock, "_observed_tls_server_sig", None),
            client_signature_scheme_id=getattr(sock, "_observed_tls_client_sig", None),
        )

        if self.tls_details_callback is not None:
            self.tls_details_callback(self.tls_details)

    def getresponse(self):
        response = super().getresponse()
        response.tls_details = self.tls_details
        self.tls_details = None
        return response


class AuditedHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = AuditedHTTPSConnection
