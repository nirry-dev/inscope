"""Command line: ``inscope`` filters targets against an authorized scope.

    inscope -s engagement.scope 10.0.0.5 api.example.com
    cat targets.txt | inscope -s engagement.scope | nmap -iL -

By default it prints the in-scope targets to stdout (so it drops straight into a
pipeline) and warns about the rest on stderr. Exit status: 0 normally, 1 with
``--strict`` when any target is out of scope, 2 for a bad call or scope file.
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__
from .scope import Scope, ScopeError


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inscope",
        description="Filter targets against an authorized engagement scope.",
    )
    p.add_argument("targets", nargs="*", help="targets to check (default: read from stdin)")
    p.add_argument("-s", "--scope", required=True, metavar="FILE", help="the scope file")
    p.add_argument("--explain", action="store_true", help="print a verdict for every target on stderr")
    p.add_argument("--denied", action="store_true", help="print the out-of-scope targets instead of the in-scope ones")
    p.add_argument("--strict", action="store_true", help="exit 1 if any target is out of scope")
    p.add_argument("-q", "--quiet", action="store_true", help="do not warn about out-of-scope targets")
    p.add_argument("-V", "--version", action="version", version=f"inscope {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        scope = Scope.from_file(args.scope)
    except (OSError, ScopeError) as err:
        print(f"inscope: {err}", file=sys.stderr)
        return 2

    if args.targets:
        targets = args.targets
    else:
        targets = [line.strip() for line in sys.stdin if line.strip()]

    any_denied = False
    for target in targets:
        d = scope.check(target)
        if not d.allowed:
            any_denied = True

        if args.explain:
            detail = d.reason + (f": {d.rule}" if d.rule else "")
            print(f"{'IN ' if d.allowed else 'OUT'}  {d.target}  ({detail})", file=sys.stderr)

        show = (not d.allowed) if args.denied else d.allowed
        if show:
            print(d.target)
        elif not d.allowed and not args.denied and not args.explain and not args.quiet:
            print(f"inscope: out of scope: {d.target} ({d.reason})", file=sys.stderr)

    return 1 if args.strict and any_denied else 0


if __name__ == "__main__":
    raise SystemExit(main())
