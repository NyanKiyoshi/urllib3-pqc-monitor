"""
This example uses automatic monkeypatching support for ``requests``.

Example usage: python3 ./requests_monkeypatched.py google.com:443 example.com
"""

from pprint import pformat

import requests
from _base import parse_args

from urllib3_pqc_monitor import patch_urllib3


def main(args=None):
    ns = parse_args(args=args, file=__file__)

    for addr in ns.addr_list:
        response = requests.get(f"https://{addr}", allow_redirects=False)
        print(
            f"[{addr}] HTTP {response.status_code} ({response.url}):",
            pformat(response.raw.tls_details.asdict()),
        )


if __name__ == "__main__":
    patch_urllib3()  # auto patch
    main()
