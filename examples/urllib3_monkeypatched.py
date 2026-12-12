"""
This example uses automatic monkeypatching support for urllib3.

Example usage: python3 ./urllib3_monkeypatched.py google.com:443 example.com
"""

from pprint import pformat

import urllib3
from _base import parse_args

from urllib3_pqc_monitor import patch_urllib3


def main(args=None):
    ns = parse_args(args=args, file=__file__)

    http = urllib3.PoolManager()

    for addr in ns.addr_list:
        response = http.request("GET", f"https://{addr}", redirect=False)
        print(
            f"[{addr}] HTTP {response.status} ({response.url}):",
            pformat(response.tls_details.asdict()),
        )


if __name__ == "__main__":
    patch_urllib3()  # auto patch
    main()
