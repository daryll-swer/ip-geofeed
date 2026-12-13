"""Translate reference scope and selected groups to v3's aggregate wire format."""

from ip_geofeed.domain.networks import network
from ip_geofeed.domain.obligations import InputObligations
from tests.reference.obligations import Discovery, Scope
from tests.support import wire


def production_scope(model: Scope, feed: bytes = b"", policy: bytes = b"") -> InputObligations:
    return InputObligations.derive(
        frozenset(map(network, model.candidates)),
        frozenset(map(network, model.delegations)),
        feed,
        policy,
    )


def snapshot(mode: wire.Mode, scope: Scope, discovered: Discovery) -> wire.Object:
    return wire.document(
        mode,
        observations=wire.OBSERVED if mode == "audit" else {},
        authority=len(scope.required),
        selected=len(discovered.selected),
        managed=len(discovered.managed),
    )
