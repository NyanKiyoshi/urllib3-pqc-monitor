import argparse
import logging
import sys
from os.path import basename


def get_parser(file: str):
    parser = argparse.ArgumentParser()
    parser.add_argument("addr_list", metavar="ADDR", nargs="+")

    log_lvl_grp = parser.add_mutually_exclusive_group()
    log_lvl_grp.add_argument("-D", "--debug", action="store_true")
    log_lvl_grp.add_argument(
        "-L", "--loglevel", choices=logging.getLevelNamesMapping().keys()
    )

    parser.epilog = f"""
    Example usage:
        python3 {basename(file)} google.com:443 example.com cloudflare.com
    """
    return parser


def parse_args(
    parser: argparse.ArgumentParser | None = None,
    args: list[str] | None = None,
    *,
    file: str,
) -> argparse.Namespace:
    ns = (parser or get_parser(file)).parse_args(args or sys.argv[1:])

    level = logging.WARNING
    if ns.loglevel:
        level = ns.loglevel
    if ns.debug:
        level = "DEBUG"

    logging.basicConfig(level=level)

    return ns
