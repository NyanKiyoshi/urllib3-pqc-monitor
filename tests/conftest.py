import ssl
from unittest.mock import patch

import pytest
import trustme

from .fixtures import https_server as https_server_module
from .fixtures.https_server import HTTPSTestServer


@pytest.fixture(scope="session")
def https_server(tmp_path_factory):
    certs = tmp_path_factory.mktemp("certs")
    create_context = https_server_module.create_ssl_context

    def create_server_context(purpose=ssl.Purpose.SERVER_AUTH):
        context = create_context(purpose)
        if purpose == ssl.Purpose.CLIENT_AUTH:
            context.maximum_version = ssl.TLSVersion.TLSv1_3
            # TLS 1.3 cipher suites and hybrid groups follow OpenSSL defaults;
            # Python's ssl API does not expose controls for selecting them.
            context.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
        return context

    with patch.object(https_server_module, "create_ssl_context", create_server_context):
        yield HTTPSTestServer(
            cert_dir=certs, cert_options={"key_type": trustme.KeyType.ECDSA}
        )


@pytest.fixture(scope="session")
def https_server_addr(https_server):
    with https_server as addr:
        yield addr


@pytest.fixture(scope="session")
def ca_bundle(https_server):
    return https_server.ca_bundle_path
