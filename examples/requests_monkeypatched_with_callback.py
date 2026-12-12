"""
This example uses automatic monkeypatching support for ``requests``
but uses a callback instead of `response.raw.tls_details` (unlike
./requests_monkeypatched.py)

Example usage: python3 ./requests_monkeypatched_with_callback.py example.com
"""

from pprint import pformat

import requests
from _base import parse_args

from urllib3_pqc_monitor import TLSDetails, patch_urllib3, set_callback


def my_callback(tls_details: TLSDetails | None) -> None:
    if tls_details:
        print("Details:", pformat(tls_details.asdict()))


def main(args=None):
    ns = parse_args(args=args, file=__file__)

    for addr in ns.addr_list:
        requests.get(f"https://{addr}", allow_redirects=False)


if __name__ == "__main__":
    patch_urllib3()  # auto patch
    set_callback(my_callback)
    main()
