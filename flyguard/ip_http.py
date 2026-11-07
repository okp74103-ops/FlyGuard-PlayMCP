"""Server-owned client address/HTTP observations, outside release leases.

IP observations never authorize, deny, revoke or train a normal example. Keep
the handler finish hook outside the engine's emitter/transaction to avoid an
engine -> observer -> engine lock inversion.
"""
import threading
import time
from dataclasses import asdict
from urllib.parse import urlsplit

from .client_ip import ClientIPResolver
from .ip_watch import IPWatchConfig, IPWatcher
from .ip_paging import IPPageRejected


def validate_ip_settings(ip_watch_config=None, trusted_proxies=(), ip_clock=time.monotonic):
    config = IPWatchConfig() if ip_watch_config is None else ip_watch_config
    if type(config) is not IPWatchConfig or not callable(ip_clock):
        raise ValueError('Use trusted IP observation settings and a clock') from None
    return IPWatchConfig(**asdict(config)), ClientIPResolver(trusted_proxies)


def ip_settings_from_config(value):
    """Validate operator configuration before credential/policy persistence."""
    try:
        if type(value) is not dict:
            raise ValueError
        values = dict(value)
        proxies = values.pop('trusted_proxies', ())
        config = IPWatchConfig(**values)
        validate_ip_settings(config, proxies)
        return {'ip_watch_config': config, 'trusted_proxies': tuple(proxies)}
    except Exception:
        raise ValueError('Invalid IP observation configuration') from None


class HTTPIPObservation:
    def __init__(self, engine, path_mapper, *, ip_watch_config=None, trusted_proxies=(), ip_clock=time.monotonic):
        config, self.resolver = validate_ip_settings(ip_watch_config, trusted_proxies, ip_clock)
        self.engine, self.path_mapper = engine, path_mapper
        self._lock, self._errors = threading.Lock(), 0
        self.watchers = IPWatcher(config, encoder=self._encode, clock=ip_clock)

    def _encode(self, features):
        # The current common model is read dynamically after model refreshes;
        # retain one object reference for this pure encoding operation. encode
        # reads the unchanged projection, not mutable learned memory. Advisory
        # observation must not wait on a network-held engine release lock.
        brain = self.engine.brain
        return brain.encode(features)

    def failed(self):
        with self._lock:
            self._errors += 1

    def path(self, request_target):
        try:
            path = urlsplit(request_target).path
            if (len(path) > 256 or '?' in path or '#' in path
                    or any(ord(char) < 32 or ord(char) == 127 for char in path)):
                return '<unregistered>'
            return self.path_mapper(path)
        except Exception:
            return '<unregistered>'

    def summary(self):
        try:
            result = self.watchers.summary()
        except Exception:
            self.failed()
            result = {'available':False, 'observations_only':True, 'degraded':True,
                      'enforcement_actions':0, 'active_ips':None}
        return self._status(result)

    def snapshot(self):
        try:
            result = self.watchers.snapshot()
        except Exception:
            self.failed()
            result = {'available':False, 'observations_only':True, 'degraded':True,
                      'enforcement_actions':0, 'ips':None, 'active_ips':None}
        return self._status(result)

    def page(self, limit=100, cursor=None):
        try:
            result = self.watchers.page(limit=limit, cursor=cursor)
        except IPPageRejected:
            # A rejected observation cursor is not a backend observation error.
            raise
        except Exception:
            self.failed()
            result = {'available':False, 'observations_only':True, 'degraded':True,
                      'enforcement_actions':0, 'ips':None, 'active_ips':None,
                      'inventory_page':True, 'has_more':None, 'next_cursor':None,
                      'generation_watermark':None}
        return self._status(result)

    def _status(self, result):
        with self._lock:
            incomplete = (self._errors or result.get('degraded',False) or result.get('unknown_requests',0)
                or result.get('inflight_requests',0) or result.get('history_truncated_ips',0)
                or result.get('identity_history_truncated_ips',0) or result.get('identity_errors',0)
                or result.get('inventory_page',False)
                or result.get('has_more',False))
            rows = result.get('ips')
            if rows is not None:
                incomplete = incomplete or any(not row['read_bytes_complete'] or not row['export_bytes_complete']
                                                or row.get('identity_history_truncated',False)
                                                for row in rows)
            return {'available':True, **result, 'observer_errors':self._errors,
                    'degraded':bool(self._errors or result.get('degraded',False)),
                    'observations_complete':not incomplete}


class IPObservedHTTPHandler:
    """Mixin for existing QuietHandler subclasses; no replacement guard path."""
    def handle_one_request(self):
        self._ip_started, self._ip_ticket, self._ip_client = False, None, None
        self._ip_principal, self._ip_decision = None, None
        self._ip_operation, self._ip_requested = 'other', 0
        self._ip_released, self._ip_uncertain, self._ip_status = 0, False, None
        self.response_started = False
        try:
            return super().handle_one_request()
        finally:
            service = getattr(self.server, 'ip_observation', None)
            if service is not None and getattr(self, 'raw_requestline', b''):
                if not self._ip_started:
                    self._ip_start(parsed=False)
                if self._ip_ticket is not None:
                    try:
                        decision = self._ip_decision
                        service.watchers.finish(self._ip_ticket, principal=self._ip_principal,
                            operation=self._ip_operation, requested_bytes=self._ip_requested,
                            released_bytes=None if self._ip_uncertain else self._ip_released,
                            status=self._ip_status or 503,
                            decision_id=None if decision is None else decision.event_id,
                            code=None if decision is None else decision.code,
                            novelty=0.0 if decision is None else decision.novelty)
                    except Exception:
                        # An advisory observation failure cannot alter existing
                        # authentication, policy, receipt or response semantics.
                        service.failed()

    def parse_request(self):
        parsed = super().parse_request()
        if parsed:
            self._ip_start(parsed=True)
        return parsed

    def _ip_start(self, *, parsed):
        self._ip_started = True
        service = getattr(self.server, 'ip_observation', None)
        if service is None:
            return
        try:
            client = service.resolver.resolve(self.client_address[0], self.headers if parsed else {})
            self._ip_client = client
            path = service.path(self.path) if parsed else '<unregistered>'
            method = getattr(self, 'command', 'OTHER')
            if method not in {'GET','POST','PUT','PATCH','DELETE','OPTIONS','HEAD'}:
                method = 'OTHER'
            self._ip_ticket = service.watchers.begin(client, path, method)
        except Exception:
            service.failed()

    def send_response(self, code, message=None):
        self._ip_status = code
        return super().send_response(code, message)

    def ip_identity(self, principal):
        self._ip_principal = principal

    def ip_inspect(self, op, payload_bytes):
        self._ip_operation = op.action if op.action in {'read','export'} else 'other'
        self._ip_requested = op.source_bytes if op.source_bytes is not None else payload_bytes

    def ip_result(self, decision, *, released_bytes=None):
        self._ip_decision = decision
        if released_bytes is not None:
            self._ip_released = released_bytes

    def ip_delivery_unknown(self):
        self._ip_uncertain = True

    def ip_read_delivery(self, data):
        try:
            self.respond(200, data, 'application/octet-stream')
        except BaseException:
            self._ip_uncertain = True
            raise
        self._ip_released = len(data)
