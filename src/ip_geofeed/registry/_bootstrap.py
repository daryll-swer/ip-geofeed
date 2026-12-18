"""Select and vet an RDAP endpoint from IANA's address-family bootstrap."""

from dataclasses import dataclass
from urllib.parse import urlsplit

from ip_geofeed.domain.networks import Network, Span, network
from ip_geofeed.networking.addresses import url_target
from ip_geofeed.networking.deadlines import FetchError

IANA = "data.iana.org"
RDAP_RIRS = {
    "rdap.afrinic.net": "AFRINIC",
    "rdap.apnic.net": "APNIC",
    "rdap.arin.net": "ARIN",
    "rdap.db.ripe.net": "RIPE",
    "rdap.lacnic.net": "LACNIC",
}


@dataclass(frozen=True)
class Service:
    """Vetted HTTPS base and its fixed public RIR label."""

    base: str
    rir: str


type Bootstrap = dict[Network, Service | None]


def _service(values: object) -> Service | None:
    if not isinstance(values, list) or not 1 <= len(values) <= 16:
        raise ValueError
    selected: Service | None = None
    for value in values:
        if not isinstance(value, str):
            raise ValueError
        if value.startswith("http://"):
            continue
        try:
            parts = urlsplit(value)
            target = url_target(value)
        except ValueError, FetchError:
            raise ValueError from None
        if "?" in value or "#" in value or not parts.path.endswith("/"):
            raise ValueError
        rir = RDAP_RIRS.get(target.host)
        if rir is not None:
            if selected is not None and selected.rir != rir:
                raise ValueError
            if selected is None:
                selected = Service(target.url, rir)
    return selected


def parse_bootstrap(fields: dict[str, object], version: int) -> Bootstrap:
    """Parse only the bounded service table; never contact a supplied URL here."""
    services = fields.get("services")
    if not isinstance(services, list) or not 1 <= len(services) <= 64:
        raise ValueError
    result: Bootstrap = {}
    for group in services:
        if not isinstance(group, list) or len(group) != 2:
            raise ValueError
        prefixes, values = group
        if not isinstance(prefixes, list) or not 1 <= len(prefixes) <= 2048:
            raise ValueError
        service = _service(values)
        for value in prefixes:
            if not isinstance(value, str) or "/" not in value:
                raise ValueError
            prefix = network(value)
            if prefix.version != version or (prefix in result and result[prefix] != service):
                raise ValueError
            result[prefix] = service
            if len(result) > 2048:
                raise ValueError
    return result


def select_service(bootstrap: Bootstrap, prefix: Network) -> Service:
    """Use the longest covering entry; reject a row straddling another service."""
    area = Span.of(prefix)
    best = max(
        (entry for entry in bootstrap if Span.of(entry).covers(area)),
        key=lambda entry: entry.prefixlen,
        default=None,
    )
    if best is None or (service := bootstrap[best]) is None:
        raise FetchError("bootstrap-no-service")
    # CIDR blocks are nested or disjoint. A different RIR inside the row
    # cannot be validated by querying only the covering RIR.
    if any(
        area.covers(Span.of(entry)) and (other is None or other.rir != service.rir)
        for entry, other in bootstrap.items()
    ):
        raise FetchError("bootstrap-split-authority")
    return service
