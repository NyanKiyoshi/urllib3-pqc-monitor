import pytest
import requests
import urllib3
import urllib3.connection
import urllib3.connectionpool
import wrapt

from urllib3_pqc_monitor import AuditedHTTPSConnection, patch_urllib3, unpatch_urllib3
from urllib3_pqc_monitor.tls_parameters import TLS_GROUPS, TLS_SIGNATURE_SCHEMES


def expected_tls_details_dict(host: str, port: int) -> dict:
    return {
        "host": host,
        "port": port,
        "server_hostname": host,
        "version": "TLSv1.3",
        "cipher": (
            "TLS_AES_256_GCM_SHA384",
            "TLSv1.3",
            256,
        ),
        "key_share_group_id": 4588,
        "key_share_group": TLS_GROUPS[4588],
        "server_signature_scheme_id": 1027,
        "server_signature_scheme": TLS_SIGNATURE_SCHEMES[1027],
        "client_signature_scheme_id": None,
        "client_signature_scheme": None,
    }


def references():
    """List of values that are expected to be monkeypatched"""
    return {
        "urllib3.connection.HTTPSConnection": urllib3.connection.HTTPSConnection,
        "urllib3.connectionpool.HTTPSConnection": urllib3.connectionpool.HTTPSConnection,
        "urllib3.HTTPSConnectionPool.ConnectionCls": urllib3.HTTPSConnectionPool.ConnectionCls,
    }


@pytest.fixture
def patched_urllib3():
    original = references()

    # Ensure all current references are not patched yet
    for ref in original:
        assert ref is not AuditedHTTPSConnection
        assert isinstance(ref, wrapt.FunctionWrapper) is False

    try:
        patch_urllib3()

        # Ensure all references are now properly patched
        for ref in references().values():
            connection = ref("example.com")
            assert isinstance(connection, AuditedHTTPSConnection)
            connection.close()
        yield
    finally:
        unpatch_urllib3()

        # Ensure we properly unpatched
        assert references() == original


def test_patch_and_unpatch(patched_urllib3):
    patch_urllib3()
    pool = urllib3.PoolManager().connection_from_url("https://example.com")
    connection = pool._new_conn()
    assert isinstance(connection, AuditedHTTPSConnection)
    connection.close()
    pool.close()

    unpatch_urllib3()


def test_unpatch_preserves_later_wrapper():
    """
    When calling ``unpatch_urllib3()`` it should preserve unrelated wrappers,
    likewise, wrapping an existing wrapper should wrap on top of it and thus
    should be preserved.
    """

    original = urllib3.connection.HTTPSConnection
    patch_urllib3()

    # Add new wrapper
    wrapt.wrap_function_wrapper(
        urllib3.connection,
        "HTTPSConnection",
        lambda wrapped, instance, args, kwargs: wrapped(*args, **kwargs),
    )

    outer = urllib3.connection.HTTPSConnection

    try:
        assert urllib3.connection.HTTPSConnection is outer
        unpatch_urllib3()

        # Should have preserved the unrelated outer wrapper
        assert urllib3.connection.HTTPSConnection is outer

        connection = outer("example.com")
        assert type(connection) is original
        connection.close()

        # Should then preserve the existing wrapper when wrapping over it
        patch_urllib3()
        audited_wrapper = urllib3.connection.HTTPSConnection
        assert audited_wrapper.__wrapped__ is outer
        assert audited_wrapper.__wrapped__.__wrapped__ is original
        connection = audited_wrapper("example.com")
        assert isinstance(connection, AuditedHTTPSConnection)
        connection.close()
    finally:
        unpatch_urllib3()
        urllib3.connection.HTTPSConnection = original


def test_wraps_https_connection_properly(
    subtests, patched_urllib3, https_server_addr, ca_bundle
):
    """
    HTTPSConnection should be properly patched, meaning we are able to grab TLS details.
    """

    host, port = https_server_addr

    for name, cls in references().items():
        with subtests.test(name):
            conn = cls(host=host, port=port, ca_certs=ca_bundle)

            try:
                conn.request("GET", "/")
                resp = conn.getresponse()
            finally:
                conn.close()

            assert hasattr(resp, "tls_details")
            assert resp.tls_details.asdict() == expected_tls_details_dict(host, port)


def test_wraps_requests_properly(patched_urllib3, https_server_addr, ca_bundle):
    host, port = https_server_addr
    resp = requests.get(f"https://{host}:{port}", verify=ca_bundle)
    assert resp.raw.tls_details is not None
    assert resp.raw.tls_details.asdict() == expected_tls_details_dict(host, port)
