"""Opt-in IP/session control for registered HTTP operations only.

IP observations remain advisory. Separate host-control and automatic-admission
tickets bind authenticated requests, check final engine admission, and connect
their one-way cancellation signals to a registered sender or response socket.
"""
import socket
import math
import time
from contextlib import contextmanager

from .cancellation import CancellationToken
from .engine import GuardUnavailable, PermitRejected
from .ip_control import IPControlDenied, IPControlUnavailable
from .ip_admission import IPAdmissionHeld, IPAdmissionUnavailable
from .ip_review_journal import IPReviewJournalUnavailable
from .ip_review_state import IPReviewStateUnavailable
from .ip_active_attempts import IPActiveReceipt
from .ip_peer_cancellation import IPPeerTicket
from .ip_peer_stops import IPPeerStopStore
from .ip_shared_attempts import IPSharedWriterBusy, IPSharedAttemptsUnavailable


class IPSharedWaitHeld(PermissionError):
    """A queued request is already stopped; do not publish on the Main writer."""
    def __init__(self):
        super().__init__('Peer review already holds the queued request.')


def validate_shared_attempts(enabled, config, shared_review):
    if (type(enabled) is not bool or (enabled and (not config.enabled
            or not config.persist_reviews or shared_review is not True))):
        raise ValueError('Shared IP attempts require persistent shared review.') from None
    return enabled


def validate_shared_active_attempts(enabled, config, shared_attempts):
    if (type(enabled) is not bool or (enabled and (shared_attempts is not True
            or not config.enabled or not config.persist_reviews))):
        raise ValueError('Shared active IP attempts require persistent shared attempts.') from None
    return enabled


def validate_peer_cancellation(enabled, config, *, live_release, shared_review,
                               shared_attempts, shared_active, coherent_release):
    if (type(enabled) is not bool or (enabled and (not config.enabled
            or not config.persist_reviews or any(value is not True for value in
                (live_release, shared_review, shared_attempts, shared_active, coherent_release))))):
        raise ValueError('Peer IP cancellation requires coherent persistent active shared review.') from None
    return enabled


def validate_shared_preflight(enabled, *, peer_cancellation):
    if type(enabled) is not bool or (enabled and peer_cancellation is not True):
        raise ValueError('Shared IP review preflight requires peer review cancellation.') from None
    return enabled


def validate_writer_recheck(enabled, *, shared_preflight):
    if type(enabled) is not bool or (enabled and shared_preflight is not True):
        raise ValueError('Shared writer recheck requires shared review preflight.') from None
    return enabled


def validate_generation_stops(enabled, *, writer_recheck):
    if type(enabled) is not bool or (enabled and writer_recheck is not True):
        raise ValueError('Generation-bound IP stops require shared writer recheck.') from None
    return enabled


@contextmanager
def _linked_cancellation(tokens):
    """Request-local, one-way fan-in; never cancel a source or retain a link."""
    sources = tuple(dict.fromkeys(token for token in tokens if token is not None))
    if any(type(token) is not CancellationToken for token in sources):
        raise IPAdmissionUnavailable() from None
    if len(sources) < 2:
        yield sources[0] if sources else None
        return
    linked, unsubscribe = CancellationToken(), []
    try:
        for source in sources:
            unsubscribe.append(source._subscribe(linked.cancel))
        yield linked
    finally:
        for detach in reversed(unsubscribe):
            try:
                detach()
            except Exception:
                # Attempt every cleanup. A link-detach fault cannot replace
                # the registered transport's known or uncertain I/O result.
                pass


def control_status(server, *, detailed=False):
    control = server.ip_control
    try:
        result = control.snapshot() if detailed else control.summary()
    except Exception:
        result = {'enabled':control.config.enabled, 'available':False,
                  'active_requests':None, 'held_scopes':None}
        if detailed:
            result.update(active=None, recent=None, holds=None)
    failed = bool(getattr(server, 'ip_control_finish_failed', False))
    return {**result, 'available':bool(result.get('available', True) and not failed),
            'http_finish_failed':failed}


def admission_status(server, *, detailed=False):
    admission = server.ip_admission
    try:
        result = admission.snapshot() if detailed else admission.summary()
    except Exception:
        result = {'enabled':admission.config.enabled, 'available':False,
                  'active_requests':None, 'retained_scopes':None, 'held_scopes':None}
        if detailed:
            result['scopes'] = None
    failed = bool(getattr(server, 'ip_admission_finish_failed', False))
    evidence_failed = bool(getattr(server, 'ip_admission_evidence_failed', False))
    state_failed = bool(getattr(server, 'ip_admission_review_state_failed', False))
    live = getattr(server, 'ip_live_release', None)
    live_status = live.status() if live is not None else {'enabled':False, 'available':True}
    shared = getattr(server, 'ip_shared_review', None)
    shared_status = shared.status() if shared is not None else {'enabled':False, 'available':True}
    attempts = getattr(server, 'ip_shared_attempts', None)
    attempts_status = attempts.status() if attempts is not None else {'enabled':False, 'available':True}
    generation = getattr(server, 'ip_review_generation', None)
    generation_status = generation.status() if generation is not None else {'enabled':False, 'available':True}
    local_generation = getattr(server, 'ip_local_generation_release', None)
    local_generation_status = local_generation.status() if local_generation is not None else {'enabled':False, 'available':True}
    active_failed = getattr(server, 'ip_shared_active_finish_failed', False)
    peer = getattr(server, 'ip_peer_cancellation', None)
    peer_status = peer.status() if peer is not None else {'enabled':False, 'available':True}
    peer_failed = getattr(server, 'ip_peer_finish_failed', False)
    preview_failed = getattr(server, 'ip_shared_preflight_finish_failed', False)
    if peer is None:
        try:
            path = getattr(server, 'ip_peer_stop_path', None)
            if path is not None:
                IPPeerStopStore.assert_disabled_allowed(path)
        except Exception:
            peer_status = {'enabled':False, 'available':False, 'disabled_conflict':True}
    return {**result, 'available':bool(result.get('available', True) and not failed and not evidence_failed and not state_failed and not active_failed and not peer_failed and not preview_failed and live_status['available'] and shared_status['available'] and attempts_status['available'] and generation_status['available'] and peer_status['available'] and local_generation_status['available']),
            'http_finish_failed':failed, 'evidence_failed':evidence_failed,
            'shared_preflight_enabled':getattr(server, 'ip_shared_review_preflight', False),
            'writer_recheck_enabled':getattr(server, 'ip_shared_writer_recheck', False),
            'generation_stops_enabled':getattr(server, 'ip_generation_stops', False),
            'shared_preflight_finish_failed':preview_failed,
            'review_state_failed':state_failed,
            'shared_active_finish_failed':active_failed,
            'peer_finish_failed':peer_failed,
            'peer_cancellation':peer_status,
            'live_release':live_status,
            'shared_review':shared_status,
            'shared_attempts':attempts_status,
            'coherent_release':generation_status,
            'local_generation_release':local_generation_status,
            'review_state_connected':getattr(server, 'ip_review_state', None) is not None,
            'evidence_connected':getattr(server, 'ip_review_journal', None) is not None}


class IPControlledHTTPHandler:
    def handle_one_request(self):
        self._control_ticket = None
        self._admission_ticket, self._admission_required, self._admission_seen = None, False, False
        self._shared_review_scope = None
        self._shared_attempt_reserved = False
        self._shared_active_receipt = None
        self._shared_active_action, self._shared_active_amount = None, None
        self._review_generation = None
        self._peer_ticket = None
        self._shared_preview, self._shared_preview_generation = None, None
        try:
            return super().handle_one_request()
        finally:
            if self._shared_preview is not None:
                try:
                    if self.server.ip_shared_attempts.finish_preview(self._shared_preview) is not True:
                        raise IPReviewStateUnavailable()
                except Exception:
                    self.server.ip_shared_preflight_finish_failed = True
            if self._peer_ticket is not None:
                try:
                    if self.server.ip_peer_cancellation.finish(self._peer_ticket) is not True:
                        raise IPReviewStateUnavailable()
                except Exception:
                    self.server.ip_peer_finish_failed = True
            if self._shared_active_receipt is not None:
                try:
                    recorded = self.server.ip_shared_attempts.finish_active(
                        self._shared_active_receipt, uncertain=bool(getattr(self, '_ip_uncertain', False)))
                    if recorded is not True:
                        raise IPReviewStateUnavailable()
                except Exception:
                    # The response may already be delivered. Preserve its I/O
                    # result while fencing later work after uncertain cleanup.
                    self.server.ip_shared_active_finish_failed = True
            if self._control_ticket is not None:
                try:
                    decision = getattr(self, '_ip_decision', None)
                    self.server.ip_control.finish(self._control_ticket,
                        released_bytes=None if self._ip_uncertain else self._ip_released,
                        decision_id=None if decision is None else decision.event_id,
                        code=None if decision is None else decision.code)
                except Exception:
                    # A failed cleanup cannot turn a future controlled operation
                    # into an untracked release. Management stays reachable.
                    self.server.ip_control_finish_failed = True
            if self._admission_ticket is not None:
                try:
                    self.server.ip_admission.finish(self._admission_ticket)
                except Exception:
                    self.server.ip_admission_finish_failed = True

    def control_begin(self, principal):
        self._peer_disabled_check()
        control = self.server.ip_control
        if control.config.enabled and getattr(self.server, 'ip_control_finish_failed', False):
            raise IPControlUnavailable() from None
        self._control_ticket = control.begin(self._ip_client, principal,
            path=self.server.ip_observation.path(self.path))
        if control.config.enabled and self._control_ticket is None:
            raise IPControlUnavailable() from None
        if self._control_ticket is not None:
            control.advance(self._control_ticket, 'inspecting')

    def control_check(self):
        self._peer_disabled_check()
        if getattr(self.server, 'ip_shared_preflight_finish_failed', False):
            raise IPReviewStateUnavailable() from None
        if getattr(self.server, 'ip_peer_finish_failed', False):
            raise IPReviewStateUnavailable() from None
        if self.server.ip_control.config.enabled and getattr(self.server, 'ip_control_finish_failed', False):
            raise IPControlUnavailable() from None
        self.server.ip_control.check(self._control_ticket)
        admission = getattr(self.server, 'ip_admission', None)
        if admission is not None and admission.config.enabled:
            if getattr(self.server, 'ip_shared_active_finish_failed', False):
                raise IPReviewStateUnavailable() from None
            if getattr(self.server, 'ip_admission_review_state_failed', False):
                raise IPReviewStateUnavailable() from None
            if getattr(self.server, 'ip_admission_evidence_failed', False):
                raise IPReviewJournalUnavailable() from None
            if (getattr(self.server, 'ip_admission_finish_failed', False)
                    or not self._admission_seen
                    or (self._admission_required and self._admission_ticket is None)):
                raise IPAdmissionUnavailable() from None
            if (self._admission_required and getattr(self.server, 'ip_shared_attempts', None) is not None
                    and self._shared_attempt_reserved is not True):
                raise IPAdmissionUnavailable() from None
            live = getattr(self.server, 'ip_live_release', None)
            if live is not None:
                live.synchronize()
            admission.check(self._admission_ticket)
            shared = getattr(self.server, 'ip_shared_review', None)
            if shared is not None and self._admission_required:
                scope = admission.ticket_scope(self._admission_ticket)
                if scope != self._shared_review_scope:
                    raise IPAdmissionUnavailable() from None
                shared.check_scope(scope)
            generation = getattr(self.server, 'ip_review_generation', None)
            if generation is not None and self._admission_required:
                generation.check_ticket(self._admission_ticket)
            attempts = getattr(self.server, 'ip_shared_attempts', None)
            if self._admission_required and attempts is not None and attempts.track_active:
                if type(self._shared_active_receipt) is not IPActiveReceipt:
                    raise IPReviewStateUnavailable() from None
                attempts.check_active(self._shared_active_receipt, self._shared_review_scope,
                                      self._shared_active_action, self._shared_active_amount)
            peer = getattr(self.server, 'ip_peer_cancellation', None)
            if self._admission_required and peer is not None:
                if type(self._peer_ticket) is not IPPeerTicket:
                    raise IPReviewStateUnavailable() from None
                peer.check(self._peer_ticket)

    def _peer_disabled_check(self):
        if getattr(self.server, 'ip_peer_cancellation', None) is None:
            path = getattr(self.server, 'ip_peer_stop_path', None)
            if path is not None:
                IPPeerStopStore.assert_disabled_allowed(path)

    def ip_inspect(self, op, payload_bytes):
        if self._control_ticket is not None:
            self.server.ip_control.advance(self._control_ticket, 'authorizing')
        super().ip_inspect(op, payload_bytes)
        admission = getattr(self.server, 'ip_admission', None)
        if admission is not None and admission.config.enabled:
            if getattr(self.server, 'ip_shared_preflight_finish_failed', False):
                raise IPReviewStateUnavailable() from None
            if getattr(self.server, 'ip_peer_finish_failed', False):
                raise IPReviewStateUnavailable() from None
            if getattr(self.server, 'ip_shared_active_finish_failed', False):
                raise IPReviewStateUnavailable() from None
            if getattr(self.server, 'ip_admission_review_state_failed', False):
                raise IPReviewStateUnavailable() from None
            if getattr(self.server, 'ip_admission_evidence_failed', False):
                raise IPReviewJournalUnavailable() from None
            if getattr(self.server, 'ip_admission_finish_failed', False) or self._admission_seen:
                raise IPAdmissionUnavailable() from None
            self._admission_seen = True
            self._admission_required = op.classification in {'internal', 'restricted'} and op.action in {'read', 'export'}
            # Preserve the common engine's fixed denial and its existing audit/
            # containment path. An automatic volume review cannot replace a
            # clearance, tenant or egress-boundary refusal with a soft hold.
            if self.server.ip_observation.engine._metadata_denial(op) is not None:
                self._admission_required = False
                return
            live = getattr(self.server, 'ip_live_release', None)
            if live is not None:
                live.synchronize()
            shared = getattr(self.server, 'ip_shared_review', None)
            if shared is not None and self._admission_required:
                self._shared_review_scope = admission.review_scope(self._ip_client, self._ip_principal, op)
                shared.check_scope(self._shared_review_scope)
            local_generation = getattr(self.server, 'ip_local_generation_release', None)
            if local_generation is not None and self._admission_required:
                local_generation.synchronize(self._shared_review_scope)
            generation = getattr(self.server, 'ip_review_generation', None)
            if generation is not None and self._admission_required:
                self._review_generation = generation.prepare_scope(self._shared_review_scope)
            peer = getattr(self.server, 'ip_peer_cancellation', None)
            if peer is not None and self._admission_required:
                self._peer_ticket = peer.begin(self._shared_review_scope)
                if type(self._peer_ticket) is not IPPeerTicket:
                    raise IPReviewStateUnavailable() from None
            local_held = None
            try:
                if self._review_generation is None:
                    self._admission_ticket = admission.admit(self._ip_client, self._ip_principal, op, payload_bytes)
                else:
                    self._admission_ticket = admission.admit(self._ip_client, self._ip_principal, op,
                        payload_bytes, expected_generation=self._review_generation)
            except IPAdmissionHeld as held:
                # Preserve local sticky cancellation before waiting for a
                # shared write. A global reservation never revives local work.
                local_held = held
            attempts = getattr(self.server, 'ip_shared_attempts', None)
            local_held = self._reserve_shared_with_preflight(peer, attempts, op, payload_bytes, local_held)
            if local_held is not None:
                raise local_held
            if self._admission_required and self._admission_ticket is None:
                raise IPAdmissionUnavailable() from None

    def _reserve_shared_with_preflight(self, peer, attempts, op, payload_bytes, local_held):
        recheck = getattr(self.server, 'ip_shared_writer_recheck', False) and self._admission_required
        deadline, waiting = None, False
        if recheck:
            if attempts is None or not getattr(self.server, 'ip_shared_review_preflight', False):
                raise IPReviewStateUnavailable() from None
            budget = attempts.writer_wait_seconds
            if type(budget) not in (int, float) or not math.isfinite(budget) or budget < 0:
                raise IPSharedAttemptsUnavailable() from None
            # Bound this opt-in writer-wait stage, not arbitrary host callbacks
            # or the whole request. The smaller original SQLite budget wins.
            deadline = time.monotonic() + min(float(budget), 5.)
        while True:
            if waiting:
                self.server.ip_control.check(self._control_ticket)
                if peer is None:
                    raise IPReviewStateUnavailable() from None
                try:
                    peer.check(self._peer_ticket)
                except IPAdmissionHeld as stopped:
                    if (local_held is None or stopped.evidence != local_held.evidence
                            or stopped.checkpoint != local_held.checkpoint):
                        # A foreign stop already covers this queued ticket.
                        # Reply without a blocking evidence publication or a
                        # new Main charge. Our own source may still publish
                        # within the bounded writer budget below.
                        raise IPSharedWaitHeld() from None
            if waiting and time.monotonic() >= deadline:
                raise IPSharedAttemptsUnavailable() from None
            if (local_held is None and self._admission_required
                    and getattr(self.server, 'ip_shared_review_preflight', False)):
                if attempts is None or peer is None or self._review_generation is None:
                    raise IPReviewStateUnavailable() from None
                self._shared_preview = attempts.preview_review(self._admission_ticket,
                    self._shared_review_scope, op.action, max(payload_bytes, op.source_bytes or 0),
                    expected_generation=self._review_generation)
                if self._shared_preview is not None:
                    self._shared_preview_generation = attempts.preview_generation(self._shared_preview)
                    if (type(self._shared_preview_generation) is not int
                            or not 0 <= self._shared_preview_generation <= 2**63 - 1):
                        raise IPReviewStateUnavailable() from None
                    local_held = attempts.apply_review(self._shared_preview, self._admission_ticket)
                    if type(local_held) is not IPAdmissionHeld:
                        raise IPReviewStateUnavailable() from None
            if local_held is not None and peer is not None:
                # This independent control COMMIT and cooperative signal must
                # precede the main audit write, which can be held by peer I/O.
                if recheck:
                    if (type(self._review_generation) is not int
                            or not 0 <= self._review_generation <= 2**63 - 1):
                        raise IPReviewStateUnavailable() from None
                    generation = {'expected_generation':self._review_generation}
                else:
                    generation = ({} if self._shared_preview is None else
                        {'expected_generation':self._shared_preview_generation})
                if getattr(self.server, 'ip_generation_stops', False):
                    if not recheck:
                        raise IPReviewStateUnavailable() from None
                    generation['fence_generation'] = True
                publication = peer.publish_local(local_held.evidence, local_held.checkpoint, **generation)
                if (type(publication) is not dict
                        or set(publication) != {'published', 'already_reviewed', 'stop_event_id'}
                        or type(publication.get('published')) is not bool
                        or type(publication.get('already_reviewed')) is not bool):
                    raise IPReviewStateUnavailable() from None
                stop_id = publication['stop_event_id']
                if ((publication['already_reviewed'] and
                        (publication['published'] or (stop_id is not None and
                            (type(stop_id) is not int or not 0 < stop_id <= 2**63 - 1))))
                        or (not publication['already_reviewed'] and
                            (type(stop_id) is not int or not 0 < stop_id <= 2**63 - 1))):
                    raise IPReviewStateUnavailable() from None
                if publication['already_reviewed']:
                    raise local_held
            if attempts is not None and self._admission_required:
                if self._shared_attempt_reserved:
                    raise IPAdmissionUnavailable() from None
                # Preserve this request's local cancellation evidence even if
                # the shared reservation independently chooses another hold.
                # Both proofs must commit together before either is reported.
                review = {} if local_held is None else {
                    'local_review': (local_held.evidence, local_held.checkpoint)}
                if self._shared_preview is not None:
                    review['expected_generation'] = self._shared_preview_generation
                if recheck:
                    review['blocking'] = False
                    # A normal preview grants no reservation. Its original
                    # generation must still win the Main mutation boundary.
                    if (type(self._review_generation) is not int
                            or not 0 <= self._review_generation <= 2**63 - 1):
                        raise IPReviewStateUnavailable() from None
                    review['expected_generation'] = self._review_generation
                try:
                    event_id = attempts.reserve(self._shared_review_scope, op.action,
                        max(payload_bytes, op.source_bytes or 0), **review)
                except IPSharedWriterBusy:
                    if not recheck:
                        raise
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise IPSharedAttemptsUnavailable() from None
                    waiting = True
                    time.sleep(min(.05, remaining))
                    continue
                if attempts.track_active:
                    if type(event_id) is not IPActiveReceipt:
                        raise IPReviewStateUnavailable() from None
                    self._shared_active_receipt = event_id
                    self._shared_active_action = op.action
                    self._shared_active_amount = max(payload_bytes, op.source_bytes or 0)
                elif type(event_id) is not int or not 0 < event_id <= 2**63 - 1:
                    raise IPReviewStateUnavailable() from None
                self._shared_attempt_reserved = True
            return local_held

    def _admission_enabled(self):
        admission = getattr(self.server, 'ip_admission', None)
        return admission is not None and admission.config.enabled

    def _request_cancellations(self):
        tokens = []
        if self._control_ticket is not None:
            token = self.server.ip_control.token(self._control_ticket)
            if type(token) is not CancellationToken:
                raise IPControlUnavailable() from None
            tokens.append(token)
        if self._admission_ticket is not None:
            token = self.server.ip_admission.token(self._admission_ticket)
            if type(token) is not CancellationToken:
                raise IPAdmissionUnavailable() from None
            tokens.append(token)
        if self._peer_ticket is not None:
            token = self.server.ip_peer_cancellation.token(self._peer_ticket)
            if type(token) is not CancellationToken:
                raise IPReviewStateUnavailable() from None
            tokens.append(token)
        return tokens

    def control_perform(self, engine, op, payload):
        if self._control_ticket is None:
            if self.server.ip_control.config.enabled:
                raise IPControlUnavailable() from None
            if not self._admission_enabled():
                return engine.perform(op, payload, self.ip_read_delivery)
        else:
            self.server.ip_control.advance(self._control_ticket, 'releasing')
        self.control_check()
        try:
            return engine.perform(op, payload, self.ip_read_delivery, before_emit=self.control_check)
        except (GuardUnavailable, PermitRejected):
            self.control_check()
            raise

    def control_send(self, sender, op, payload):
        if self._control_ticket is None:
            if self.server.ip_control.config.enabled:
                raise IPControlUnavailable() from None
            if not self._admission_enabled():
                return sender.send(op, payload)
        control = self.server.ip_control
        if self._control_ticket is not None:
            control.advance(self._control_ticket, 'releasing')
        self.control_check()
        try:
            with _linked_cancellation(self._request_cancellations()) as cancellation:
                return sender.send(op, payload, cancellation=cancellation,
                                   before_emit=self.control_check)
        except (GuardUnavailable, PermitRejected):
            # This registered transport uses ReleaseUncertain after release.
            # Its unavailable/rejected admission is still pre-release.
            self.control_check()
            raise

    def ip_read_delivery(self, data):
        if self._control_ticket is None and self.server.ip_control.config.enabled:
            raise IPControlUnavailable() from None
        if self._control_ticket is None and not self._admission_enabled():
            return super().ip_read_delivery(data)
        self.control_check()

        def abort():
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        with _linked_cancellation(self._request_cancellations()) as cancellation:
            if cancellation is None:
                return super().ip_read_delivery(data)
            unsubscribe = cancellation._subscribe(abort)
            try:
                return super().ip_read_delivery(data)
            finally:
                unsubscribe()

    def admission_refusal(self, held):
        # Called only by the outer HTTP exception handler: no gate/engine lease
        # is held, and admit has already issued its deferred cancellations.
        if getattr(self, 'response_started', False):
            self.ip_delivery_unknown()
        checkpoint_id = None
        state = getattr(self.server, 'ip_review_state', None)
        if self.server.ip_admission.config.persist_reviews:
            live = (getattr(self.server, 'ip_live_release', None)
                    or getattr(self.server, 'ip_shared_review', None))
            if live is not None:
                try:
                    released = live.observe_released(held.evidence)
                except IPReviewStateUnavailable:
                    # A failed read does not claim a failed write, or permanently
                    # poison the gateway. A later verified snapshot can recover.
                    return self.control_refusal(503, 'IP review state is unavailable',
                                                code='ip_review_state_unavailable')
                if released is not None:
                    return self._released_review_retry(released)
            try:
                if state is None:
                    raise IPReviewStateUnavailable()
                published = state.publish(held.evidence, held.checkpoint,
                                          journal=self.server.ip_review_journal)
                if (type(published) is not tuple or len(published) != 2
                        or any(type(value) is not int or not 0 < value <= 2**63 - 1 for value in published)
                        or published[0] >= published[1]):
                    raise IPReviewStateUnavailable()
                event_id, checkpoint_id = published
            except Exception:
                if live is not None:
                    try:
                        # A committed release may win the race after the first
                        # snapshot, causing publish to reject this old pair.
                        released = live.observe_released(held.evidence)
                        if released is not None:
                            return self._released_review_retry(released)
                    except IPReviewStateUnavailable:
                        pass
                self.server.ip_admission_review_state_failed = True
                return self.control_refusal(503, 'IP review state is unavailable',
                                            code='ip_review_state_unavailable')
        else:
            try:
                event_id = self.server.ip_review_journal.record(held.evidence)
                if type(event_id) is not int or not 0 < event_id <= 2**63 - 1:
                    raise IPReviewJournalUnavailable()
            except Exception:
                self.server.ip_admission_evidence_failed = True
                return self.control_refusal(503, 'IP review evidence is unavailable',
                                            code='ip_review_evidence_unavailable')
        return self.control_refusal(423, 'This IP and authenticated session require review',
                                    code=held.code, evidence_event_id=event_id,
                                    checkpoint_event_id=checkpoint_id)

    def _released_review_retry(self, released):
        # Sticky cancellation is never undone. The client must submit a new
        # request, which still undergoes all authority/resource/quota checks.
        return self.control_refusal(423, 'Reviewed request was cancelled; submit a fresh request',
            code='ip_admission_review_released_retry', retry_required=True,
            review_release_event_id=released['release_event_id'])

    def control_refusal(self, status, message, *, unknown=False, code=None, evidence_event_id=None,
                        checkpoint_event_id=None, retry_required=False, review_release_event_id=None):
        if not getattr(self, 'response_started', False):
            try:
                result = {'error':message, 'released_bytes':None if unknown else 0}
                if code is not None:
                    result['code'] = code
                if evidence_event_id is not None:
                    result.update(evidence_event_id=evidence_event_id, evidence_persisted=True)
                if checkpoint_event_id is not None:
                    result.update(checkpoint_event_id=checkpoint_event_id, review_state_persisted=True)
                if retry_required:
                    result['retry_required'] = True
                if review_release_event_id is not None:
                    result['review_release_event_id'] = review_release_event_id
                self.json_response(status, result)
            except OSError:
                pass  # A cancelled owned client socket may already be closed.
