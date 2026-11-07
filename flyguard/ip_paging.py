"""Opaque, process-bound cursors for the advisory IP inventory.

The wire format is unpadded base64url(canonical JSON || HMAC-SHA256).
The sorted, compact JSON has exactly three fields.  A cursor only identifies
an inventory range; it grants no permission and does not attest receipt.
"""
import base64
import hashlib
import hmac
import json
import math


_DOMAIN = b'FlyGuard IP inventory cursor v1\0'
_FIELDS = frozenset(('after_generation', 'upper_generation', 'expires_at'))
_ALPHABET = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_')
_MAX_GENERATION = 2**63 - 1
_MAX_TOKEN_LENGTH = 512
_MAX_TTL = 60
_MAC_BYTES = hashlib.sha256().digest_size


class IPPageRejected(ValueError):
    """A cursor or page request was rejected without echoing its contents."""

    def __init__(self):
        super().__init__('IP page cursor rejected.')


def _generation(value):
    return type(value) is int and 0 <= value <= _MAX_GENERATION


def _finite_number(value):
    # Python integers are finite without conversion through a possibly
    # overflowing float.  bool and numeric subclasses are not accepted.
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _json_bytes(payload):
    return json.dumps(payload, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def _base64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


class IPCursorCodec:
    """Authenticate a bounded inventory cursor under one watcher's key.

    issue() has no clock: the caller chooses an expiry and preserves it on
    subsequent pages.  parse() enforces now < expiry <= now + 60 seconds.
    No filesystem, network, clock, or authorization operations occur here.
    """

    __slots__ = ('_key',)

    def __init__(self, key):
        if type(key) is not bytes or len(key) != 32:
            raise IPPageRejected() from None
        self._key = key

    def issue(self, after_generation, upper_generation, expires_at):
        if (not _generation(after_generation) or not _generation(upper_generation)
                or after_generation > upper_generation or not _finite_number(expires_at)):
            raise IPPageRejected() from None
        try:
            payload = _json_bytes({'after_generation': after_generation,
                'upper_generation': upper_generation, 'expires_at': expires_at})
            signature = hmac.digest(self._key, _DOMAIN + payload, 'sha256')
            token = _base64url(payload + signature)
        except (ValueError, TypeError, OverflowError):
            raise IPPageRejected() from None
        if len(token) > _MAX_TOKEN_LENGTH:
            raise IPPageRejected() from None
        return token

    def parse(self, token, *, now, current_generation):
        if (not _finite_number(now) or not _generation(current_generation)
                or type(token) is not str or not 0 < len(token) <= _MAX_TOKEN_LENGTH
                or not all(character in _ALPHABET for character in token)):
            raise IPPageRejected() from None
        try:
            raw = base64.b64decode(token + '=' * (-len(token) % 4),
                                   altchars=b'-_', validate=True)
            if len(raw) <= _MAC_BYTES or _base64url(raw) != token:
                raise IPPageRejected()
            payload, signature = raw[:-_MAC_BYTES], raw[-_MAC_BYTES:]
            expected = hmac.digest(self._key, _DOMAIN + payload, 'sha256')
            if not hmac.compare_digest(signature, expected):
                raise IPPageRejected()
            decoded = json.loads(payload.decode('ascii'))
            if type(decoded) is not dict or frozenset(decoded) != _FIELDS:
                raise IPPageRejected()
            after = decoded['after_generation']
            upper = decoded['upper_generation']
            expires = decoded['expires_at']
            if (not _generation(after) or not _generation(upper)
                    or not 0 <= after <= upper <= current_generation
                    or not _finite_number(expires) or not now < expires <= now + _MAX_TTL
                    or _json_bytes(decoded) != payload):
                raise IPPageRejected()
            return after, upper, expires
        except (ValueError, TypeError, OverflowError, RecursionError):
            raise IPPageRejected() from None
