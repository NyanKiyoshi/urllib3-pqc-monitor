"""
Prints TLS details for given hostnames.

Example usage: python3 ./simple.py google.com:443 example.com cloudflare.com
"""

import argparse
import logging
import sys

import urllib3

from urllib3_pqc_monitor import AuditedHTTPSPool


def main(args=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("addr_list", metavar="ADDR", nargs="+")  # , dest="addr_list")

    log_lvl_grp = parser.add_mutually_exclusive_group()
    log_lvl_grp.add_argument("-D", "--debug", action="store_true")
    log_lvl_grp.add_argument(
        "-L", "--loglevel", choices=logging.getLevelNamesMapping().keys()
    )

    parser.epilog = """
    Example usage:
        python3 ./simple.py google.com:443 example.com cloudflare.com
    """

    ns = parser.parse_args(args or sys.argv[1:])

    level = logging.WARNING
    if ns.loglevel:
        level = ns.loglevel
    if ns.debug:
        level = "DEBUG"

    logging.basicConfig(level=level)

    http = urllib3.PoolManager()
    http.pool_classes_by_scheme = {
        "https": AuditedHTTPSPool,
    }

    for addr in ns.addr_list:
        response = http.request("GET", f"https://{addr}", redirect=False)
        print(
            f"[{addr}] HTTP {response.status} ({response.url}):",
            response.tls_details.asdict(),
        )


if __name__ == "__main__":
    main()
