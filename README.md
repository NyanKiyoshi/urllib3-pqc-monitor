# `urllib3-pqc-monitor`

Extension for urllib3 which allows to audit & monitor a project's overall
post-quantum readiness by allowing to analyze the TLS connection.

## Features

- Python support: 3.10+
- Supports monkeypatching which allows to monitor TLS usage without necessarily
  owning all the code (thus allowing to monitoring things such as third-party libraries)
- While the project's main focus is urllib3, the module
  `urllib3_pqc_monitor.tls_context_handler` could be reused to monitor TLS sockets
  created by any other library or by Python built-ins (e.g., SMTPS connections may
  be possible). This is largely untested but may possible.

It detects:

- The signature algorithm used for certificate-based client authentication
  - available under `tls_details.client_signature_scheme_name`
- The signature algorithm used by the server to complete the TLS handshake
  (such as `ecdsa_secp256r1_sha256`) - available under
  `tls_details.server_signature_scheme_name`
- The key exchange used (such as `X25519MLKEM768`), under
  `tls_details.key_share_group_name`
- The cipher suite negotiated to protect TLS traffic, such as `TLS_AES_256_GCM_SHA384`,
  available under `tls_details.cipher`

For how to retrieve `tls_details` (`urllib3_pqc_monitor.TLSDetails`), see [Usage]

## Usage

[Usage]: #usage

You'll need to replace urllib's `HTTPSConnection` with this project's extended
version, how to do it depends on how your application uses urllib3 and on your
actual needs.

Here are some examples:

### Using urllib3's PoolManager

```python

import urllib3

from urllib3_pqc_monitor import AuditedHTTPSPool

http = urllib3.PoolManager()
http.pool_classes_by_scheme = {
    "https": AuditedHTTPSPool,
}

response = http.request("GET", f"https://{addr}", redirect=False)
print(
    f"[{addr}] HTTP {response.status} ({response.url}):",
    response.tls_details.asdict(),
)
```

You can then see the TLS details using `response.tls_details`.

### Monkey patching

If you do not fully control the usage of urllib3, then you would want to
monkeypatch urllib3 by replacing the default `HTTPSConnection` class
with this project's `AuditedHTTPSConnection`, then you should call
`urllib3_pqc_monitor.set_callback(FUNC)` which will allow you to listen/monitor
TLS details without having to change how urllib3 is actually being invoked.

So:

1. Monkeypatch/replace urllib3's `HTTPSConnection` with
   `urllib3_pqc_monitor.AuditedHTTPSConnection`
2. Configure a callback using `urllib3_pqc_monitor.set_callback(<a-callback-here>)`

The callback receives a `urllib3_pqc_monitor.TLSDetails` object.

Example:

```python
from urllib3_pqc_monitor import set_callback, TLSDetails


def my_callback(tls_details: TLSDetails) -> None:
    print(tls_details)


do_monkeypatching() # (!) you must implement this
set_callback(my_callback) # call this
```

## TODO

- `requests` support
- Ability to flag non-quantum safe connections out of the box.
  Currently this requires users to set their own policy/detection
  logics as `urllib3-pqc-monitor` doesn't know what is and what isn't
  post-quantum safe.
- Out of the box monkeypatching support (ability to run e.g., `urllib3_pqc_monitor.patch_urllib3()`)
- **Official** ability to monitor anything that uses `SSLSocket` instead of only
  urllib3 support. Currently it should in theory work but isn't officially
  guaranteed and an official support should provide a monkeypatching helper.

## License

This project is licensed under the [MIT License](LICENSE), except for
[`src/urllib3_pqc_monitor/tls_parameters/`](src/urllib3_pqc_monitor/tls_parameters/),
which is available under CC0 1.0 in accordance with the
[IANA licensing terms](https://www.iana.org/help/licensing-terms). See the
[module notice](src/urllib3_pqc_monitor/tls_parameters/LICENSE) for details.
