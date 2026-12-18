"""Dispatch CLI commands without importing their dependencies up front."""

import sys

from ip_geofeed.runtime import load_checkout_package, require_runtime

COMMANDS = (
    "validate",
    "compare",
    "check-registrations",
    "check-runtime",
    "bootstrap",
    "test",
    "check",
)
USAGE = f"usage: geofeed {{{','.join(COMMANDS)}}} ..."


def _operational(command: str, argv: list[str]) -> int:
    if command in {"validate", "compare"}:
        from ip_geofeed.feed.comparison import main

        return main(command, argv)
    if command == "check-registrations":
        from ip_geofeed.registrations import main as registrations_main

        return registrations_main(argv)
    from ip_geofeed.operations.maintenance import main as maintenance_main

    return maintenance_main(argv)


def _developer(command: str, argv: list[str]) -> int:
    load_checkout_package("tools")
    if command == "bootstrap":
        from tools.bootstrap import main

        return main(argv)
    from tools.verification import main as verification_main

    return verification_main(command, argv)


def main() -> int:
    """Run one command after checking the interpreter that actually started."""
    command, *argv = sys.argv[1:] or ["--help"]
    require_runtime(no_site=command == "check-runtime")
    if command in {"--help", "-h"}:
        print(USAGE)
        return 0
    if command not in COMMANDS:
        print(USAGE, file=sys.stderr)
        return 2
    if command in {"bootstrap", "test", "check"}:
        return _developer(command, argv)
    return _operational(command, argv)
