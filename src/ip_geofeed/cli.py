"""Dispatch CLI commands without importing their dependencies up front."""

import sys

from ip_geofeed.runtime import load_checkout_package, require_runtime

COMMANDS = (
    "validate",
    "compare",
    "audit",
    "verify-publication",
    "reconcile-issue",
    "check-runtime",
    "bootstrap",
    "test",
    "check",
    "ci-live",
    "inspect-evidence",
)
SITE_FREE = {"reconcile-issue", "check-runtime", "ci-live", "inspect-evidence"}
USAGE = f"usage: geofeed {{{','.join(COMMANDS)}}} ..."


def _operational(command: str, argv: list[str]) -> int:
    if command in {"validate", "compare"}:
        from ip_geofeed.geofeed.comparison import main

        return main(command, argv)
    if command in {"audit", "verify-publication"}:
        from ip_geofeed.operations.publication import main as publication_main

        return publication_main("audit" if command == "audit" else "publication", argv)
    if command == "reconcile-issue":
        from ip_geofeed.github.issues import main as issues_main

        return issues_main(argv)
    if command == "inspect-evidence":
        from ip_geofeed.operations.inspection import main as inspect_main

        return inspect_main(argv)
    from ip_geofeed.operations.maintenance import main as maintenance_main

    return maintenance_main(argv)


def _developer(command: str, argv: list[str]) -> int:
    load_checkout_package("tools")
    if command == "bootstrap":
        from tools.bootstrap import main

        return main(argv)
    if command == "ci-live":
        from tools.live_checks import main as live_main

        return live_main(argv)
    from tools.verification import main as verification_main

    return verification_main(command, argv)


def main() -> int:
    """Run one command after checking the interpreter that actually started."""
    command, *argv = sys.argv[1:] or ["--help"]
    require_runtime(no_site=command in SITE_FREE)
    if command in {"--help", "-h"}:
        print(USAGE)
        return 0
    if command not in COMMANDS:
        print(USAGE, file=sys.stderr)
        return 2
    if command in {"bootstrap", "test", "check", "ci-live"}:
        return _developer(command, argv)
    return _operational(command, argv)
