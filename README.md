# `urllib3-pqc-monitor`

Extension for urllib3 which allows to audit & monitor a project's overall
post-quantum readiness by allowing to analyze outgoing TLS connections.

## Features

- Python support: 3.11+
- Supports monkeypatching which allows to monitor TLS usage without necessarily
  owning all the code (thus allowing monitoring of third-party libraries).
- While the project's main focus is urllib3, the module
  `urllib3_pqc_monitor.tls_context_handler` could be reused to monitor TLS sockets
  created by any other library or by Python built-ins (e.g., SMTPS connections may
  be possible). This is largely untested but may be possible.
- [`requests`] support (only through monkeypatching/instrumentation)

It detects:

- The signature algorithm used for certificate-based client authentication - available
  under `tls_details.client_signature_scheme_name`
- The signature algorithm used by the server to complete the TLS handshake
  (such as `ecdsa_secp256r1_sha256`) - available under
  `tls_details.server_signature_scheme_name`
- The key exchange used (such as `X25519MLKEM768`), under
  `tls_details.key_share_group_name`
- The cipher suite negotiated to protect TLS traffic, such as `TLS_AES_256_GCM_SHA384`,
  available under `tls_details.cipher`

For how to retrieve `tls_details` (`urllib3_pqc_monitor.TLSDetails`), see [Usage]

[`requests`]: https://docs.python-requests.org/en/latest/index.html

## Usage

[Usage]: #usage

First of, you'll need to install the project from PyPI:

```shell
$ pip install urllib3-pqc-monitor
```

Then, you'll need to replace urllib's `HTTPSConnection` with this project's extended
version, how to do it depends on how your application uses urllib3 and on your
actual needs. Here are some examples:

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
See [`./examples/without_monkeypatch.py`] for a working example.

[`./examples/without_monkeypatch.py`]: ./examples/without_monkeypatch.py

### Monkey patching

If you do not fully control the usage of urllib3, then you would want to
monkeypatch urllib3 by replacing the default `HTTPSConnection` class
with this project's `AuditedHTTPSConnection`, then you should call
`urllib3_pqc_monitor.set_callback(FUNC)` which will allow you to listen/monitor
TLS details without having to change how urllib3 is actually being invoked.

So:

1. Call `urllib3_pqc_monitor.patch_urllib3()` during initialization (as early
   as possible)
2. Configure a callback using `urllib3_pqc_monitor.set_callback(<a-callback-here>)`

The callback receives a `urllib3_pqc_monitor.TLSDetails` object.

Example:

```python
from urllib3_pqc_monitor import patch_urllib3, set_callback, TLSDetails


def my_callback(tls_details: TLSDetails | None) -> None:
    if tls_details:
        print(tls_details)


set_callback(my_callback)
patch_urllib3()
```

The patch applies to new connections constructed through urllib3's HTTPS
connection references, including those created by existing pools. It cannot
replace connections or direct imports of `HTTPSConnection` made before the
patch thus you must ensure you call `patch_urllib3` as early as possible.

See [`./examples/urllib3_monkeypatched.py`] for a working example.

[`./examples/urllib3_monkeypatched.py`]: ./examples/urllib3_monkeypatched.py

## `requests` support (Monkeypatching)

`requests` is currently only supported using monkeypatching, this can be used like so:

```python
import requests

from urllib3_pqc_monitor import patch_urllib3, set_callback, TLSDetails


def main():
    response = requests.get("https://example.com")
    tls_details = response.raw.tls_details

    print(
        f"[{addr}] HTTP {response.status_code} ({response.url}):",
        tls_details.asdict(),
    )


if __name__ == "__main__":
    patch_urllib3()  # auto patch
    main()
```

Alternatively, instead of reading `response.raw.tls_details`, you can also use
a callback function like so:

```python
import requests

from urllib3_pqc_monitor import patch_urllib3


def my_callback(tls_details: TLSDetails | None) -> None:
    if tls_details:
        print(tls_details)


def main():
    requests.get("https://example.com")


if __name__ == "__main__":
    patch_urllib3()  # auto patch
    set_callback(my_callback)  # <---- This
    main()
```

See examples:

- [`./examples/requests_monkeypatched.py`] - without the callback
- [`./examples/requests_monkeypatched_with_callback.py`] - with callback

[`./examples/requests_monkeypatched.py`]: ./examples/requests_monkeypatched.py
[`./examples/requests_monkeypatched_with_callback.py`]: ./examples/requests_monkeypatched_with_callback.py

## Full examples

- [`./examples/without_monkeypatch.py`] - urllib3 without monkeypatching
- [`./examples/urllib3_monkeypatched.py`] - urllib3 with monkeypatching
- [`./examples/requests_monkeypatched.py`]- `requests` with monkeypatching
- [`./examples/requests_monkeypatched_with_callback.py`]- `requests` with monkeypatching and callbacks

## TODO

[TODO]: #todo

- Ability to flag non-quantum safe connections out of the box.
  Currently this requires users to set their own policy/detection
  logics as `urllib3-pqc-monitor` doesn't know what is and what isn't
  post-quantum safe.
- **Official** ability to monitor anything that uses `SSLSocket` instead of only
  urllib3 support. Currently it should in theory work but isn't officially
  guaranteed and an official support should provide a monkeypatching helper.

## License

This project is licensed under the [MIT License](LICENSE), except for
[`src/urllib3_pqc_monitor/tls_parameters/`](src/urllib3_pqc_monitor/tls_parameters/),
which is available under CC0 1.0 in accordance with the
[IANA licensing terms](https://www.iana.org/help/licensing-terms). See the
[module notice](src/urllib3_pqc_monitor/tls_parameters/LICENSE) for details.
