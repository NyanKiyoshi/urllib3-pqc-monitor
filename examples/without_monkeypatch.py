"""
Prints TLS details for given hostnames without monkeypatching/instrumenting
urllib3.

Example usage: python3 ./without_monkeypatch.py google.com:443 example.com cloudflare.com
"""

from pprint import pformat

import urllib3
from _base import parse_args

from urllib3_pqc_monitor import AuditedHTTPSPool


def main(args=None):
    ns = parse_args(args=args, file=__file__)

    http = urllib3.PoolManager()
    http.pool_classes_by_scheme = {
        "https": AuditedHTTPSPool,
    }

    for addr in ns.addr_list:
        response = http.request("GET", f"https://{addr}", redirect=False)
        print(
            f"[{addr}] HTTP {response.status} ({response.url}):",
            pformat(response.tls_details.asdict()),
        )


if __name__ == "__main__":
    main()
