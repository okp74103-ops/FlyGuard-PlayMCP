"""Bounded IP observations from the socket and an explicit proxy trust list.

Only X-Forwarded-For is supported. Duplicate field lines and mixed forwarding
schemes are deliberately refused rather than combined. This identifies an
observation key, not an authenticated person or permission.

Trusted CIDRs are strict network literals (or individual host literals), at most
128 entries. /0 and IPv6 networks overlapping the IPv4-mapped range are refused;
configure the equivalent IPv4 CIDR for mapped peers, which normalize to IPv4.
The XFF value itself is bounded by max_header_bytes and max_hops.
"""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress


CLIENT_IP_HEADER_STATUSES = frozenset({
    'absent', 'accepted', 'ignored_unsupported', 'ignored_untrusted_peer',
    'rejected_duplicate', 'rejected_mixed', 'rejected_invalid',
    'rejected_size', 'rejected_hops', 'rejected_all_trusted',
})
_CONFIG_ERROR = 'Invalid client IP resolver configuration'
_PEER_ERROR = 'Invalid client IP peer'
_MAPPED = ipaddress.IPv6Network('::ffff:0:0/96')


@dataclass(frozen=True)
class ClientIP:
    address: str
    source: str
    header_status: str


class _InvalidHeader(Exception):
    pass


def _literal(value):
    if (type(value) is not str or not 1 <= len(value) <= 45
            or any(char not in '0123456789abcdefABCDEF:.' for char in value)):
        raise ValueError(_PEER_ERROR) from None
    address = None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    if address is None:
        raise ValueError(_PEER_ERROR) from None
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_multicast:
        raise ValueError(_PEER_ERROR) from None
    return address


def _header_fields(headers):
    """Return XFF field values and unsupported-header presence, never render input."""
    if type(headers) is dict:
        values, unsupported = [], False
        for key, value in headers.items():
            if type(key) is not str:
                continue
            name = key.lower()
            if name in {'forwarded', 'x-real-ip'}:
                unsupported = True
            elif name == 'x-forwarded-for':
                if type(value) is str:
                    values.append(value)
                elif type(value) in (list, tuple) and value:
                    # Two field lines are enough to reject a duplicate; never
                    # copy or traverse an arbitrarily long supplied list.
                    if len(value) > 1:
                        return ('', ''), unsupported
                    if type(value[0]) is not str:
                        raise _InvalidHeader
                    values.append(value[0])
                else:
                    raise _InvalidHeader
                if len(values) > 1:
                    return ('', ''), unsupported
        return tuple(values), unsupported
    get_all = getattr(headers, 'get_all', None)
    if not callable(get_all):
        raise _InvalidHeader
    values = get_all('X-Forwarded-For')
    if values is None:
        values = ()
    if type(values) not in (list, tuple):
        raise _InvalidHeader
    if len(values) > 1:
        return ('', ''), False
    if values and type(values[0]) is not str:
        raise _InvalidHeader
    unsupported = bool(get_all('Forwarded')) or bool(get_all('X-Real-IP'))
    return tuple(values), unsupported


class ClientIPResolver:
    def __init__(self, trusted_proxies=(), *, max_hops=16, max_header_bytes=2048):
        if (type(trusted_proxies) not in (list, tuple) or len(trusted_proxies) > 128
                or type(max_hops) is not int or not 1 <= max_hops <= 128
                or type(max_header_bytes) is not int or not 1 <= max_header_bytes <= 65536):
            raise ValueError(_CONFIG_ERROR) from None
        networks = []
        for value in trusted_proxies:
            network = None
            if (type(value) is str and 1 <= len(value) <= 64
                    and value == value.strip()
                    and not any(char in value for char in '%\r\n\t')):
                try:
                    network = ipaddress.ip_network(value, strict=True)
                except ValueError:
                    pass
            if (network is None or network.prefixlen == 0
                    or network.network_address.is_unspecified or network.network_address.is_multicast
                    or (network.version == 6 and network.overlaps(_MAPPED))):
                raise ValueError(_CONFIG_ERROR) from None
            networks.append(network)
        self._networks = tuple(networks)
        self._max_hops = max_hops
        self._max_header_bytes = max_header_bytes

    def _trusted(self, address):
        return any(address.version == network.version and address in network
                   for network in self._networks)

    def resolve(self, peer: str, headers) -> ClientIP:
        address = _literal(peer)
        fallback = str(address)
        invalid = False
        try:
            fields, unsupported = _header_fields(headers)
        except Exception:
            invalid = True
        if invalid:
            return ClientIP(fallback, 'socket', 'rejected_invalid')
        if not fields:
            return ClientIP(fallback, 'socket', 'ignored_unsupported' if unsupported else 'absent')
        if not self._trusted(address):
            return ClientIP(fallback, 'socket', 'ignored_untrusted_peer')
        if len(fields) != 1:
            return ClientIP(fallback, 'socket', 'rejected_duplicate')
        if unsupported:
            return ClientIP(fallback, 'socket', 'rejected_mixed')
        raw = fields[0]
        if len(raw) > self._max_header_bytes:
            return ClientIP(fallback, 'socket', 'rejected_size')
        if any(ord(char) > 126 or (ord(char) < 32 and char != '\t') for char in raw):
            return ClientIP(fallback, 'socket', 'rejected_invalid')
        if raw.count(',') + 1 > self._max_hops:
            return ClientIP(fallback, 'socket', 'rejected_hops')
        hops = []
        try:
            for item in raw.split(','):
                hops.append(_literal(item.strip(' \t')))
        except ValueError:
            return ClientIP(fallback, 'socket', 'rejected_invalid')
        for hop in reversed(hops):
            if not self._trusted(hop):
                return ClientIP(str(hop), 'trusted_proxy', 'accepted')
        return ClientIP(fallback, 'socket', 'rejected_all_trusted')
