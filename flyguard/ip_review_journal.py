"""Committed automatic-review intents, never active authority or byte receipts.

Uses the existing AuditLog chain and its own transaction. Intent history does
not restore a RAM review, prove received bytes, or resist a host rewriting the
entire ledger without an independent anchor.
"""
from dataclasses import asdict, fields
import json
import math

from .audit import AuditLog
from .ip_admission import IPReviewEvidence


PHASE = 'ip_admission_review'
_MAX_ID = 2**63 - 1
_FIELDS = frozenset(field.name for field in fields(IPReviewEvidence))
_BODY_FIELDS = _FIELDS | {'phase', 'schema_version', 'timestamp'}


class IPReviewJournalUnavailable(RuntimeError):
    def __init__(self):
        super().__init__('IP review evidence is unavailable.')


def _positive(value, maximum=_MAX_ID):
    return type(value) is int and 1 <= value <= maximum


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('Invalid review record')
        result[key] = value
    return result


class IPReviewJournal:
    def __init__(self, audit):
        if not isinstance(audit, AuditLog):
            raise ValueError('Use the connected audit log') from None
        self.audit = audit

    def _disk_backed(self):
        return any(row[1] == 'main' and type(row[2]) is str and bool(row[2])
                   for row in self.audit.db.execute('PRAGMA database_list'))

    @staticmethod
    def _capture(evidence):
        if type(evidence) is not IPReviewEvidence:
            raise ValueError('Use host review evidence')
        # Reconstruct even frozen instances: host code may have bypassed their
        # immutability. Only this detached, revalidated snapshot is serialized.
        return asdict(IPReviewEvidence(**asdict(evidence)))

    @staticmethod
    def _decode(event_id, raw):
        if not _positive(event_id) or type(raw) is not str or len(raw) > 8192:
            raise ValueError('Invalid review record')
        body = json.loads(raw, object_pairs_hook=_pairs)
        if (type(body) is not dict or set(body) != _BODY_FIELDS or body['phase'] != PHASE
                or type(body['schema_version']) is not int or body['schema_version'] != 1):
            raise ValueError('Invalid review record')
        stamp = body['timestamp']
        if (type(stamp) not in (int, float) or not 0 <= stamp <= 2**53
                or not math.isfinite(stamp)):
            raise ValueError('Invalid review timestamp')
        evidence = IPReviewEvidence(**{name:body[name] for name in _FIELDS})
        return {'event_id':event_id, **asdict(evidence), 'phase':PHASE,
                'schema_version':1, 'timestamp':stamp}

    def _matches(self, review_ref):
        return self.audit.db.execute(
            "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=? "
            "AND json_extract(body,'$.review_ref')=? ORDER BY id LIMIT 2",
            (PHASE, review_ref)).fetchall()

    def _record_in_transaction(self, evidence):
        """Append within the publisher's already-owned audit transaction.

        This private helper neither opens nor commits a transaction. Its ID
        must not be exposed as durable success until the outer owner commits.
        """
        if not self.audit.db.in_transaction or not self.audit.lock._is_owned() or not self._disk_backed():
            raise IPReviewJournalUnavailable()
        captured = self._capture(evidence)
        if self.audit.verify() is not True:
            raise IPReviewJournalUnavailable()
        previous = self._matches(captured['review_ref'])
        if len(previous) > 1:
            raise IPReviewJournalUnavailable()
        if previous:
            row = self._decode(*previous[0])
            if any(row[name] != captured[name] for name in _FIELDS):
                raise IPReviewJournalUnavailable()
            event_id = row['event_id']
        else:
            event_id = self.audit.append({'phase':PHASE, 'schema_version':1, **captured})
            if not _positive(event_id):
                raise IPReviewJournalUnavailable()
        return event_id

    def record(self, evidence):
        try:
            captured = IPReviewEvidence(**self._capture(evidence))
            with self.audit.lock:
                # Nested append would return an ID before the caller commits,
                # and its later rollback could erase an acknowledged intent.
                if self.audit.db.in_transaction or not self._disk_backed():
                    raise IPReviewJournalUnavailable()
                with self.audit.atomic():
                    event_id = self._record_in_transaction(captured)
            # The owned outer atomic context has committed before success.
            return event_id
        except Exception:
            raise IPReviewJournalUnavailable() from None

    def page(self, limit=50, before_event_id=None):
        try:
            if not _positive(limit, 200) or (before_event_id is not None and not _positive(before_event_id)):
                raise IPReviewJournalUnavailable()
            with self.audit.lock:
                if self.audit.db.in_transaction:
                    raise IPReviewJournalUnavailable()
                with self.audit.atomic():
                    if self.audit.verify() is not True:
                        raise IPReviewJournalUnavailable()
                    durable = self._disk_backed()
                    clause, params = '', [PHASE]
                    if before_event_id is not None:
                        clause = ' AND id < ?'
                        params.append(before_event_id)
                    params.append(limit + 1)
                    rows = self.audit.db.execute(
                        "SELECT id,body FROM events WHERE json_extract(body,'$.phase')=?" + clause +
                        ' ORDER BY id DESC LIMIT ?', params).fetchall()
                    records = []
                    for raw_row in rows[:limit]:
                        record = self._decode(*raw_row)
                        # A forged second occurrence outside this page is also
                        # a conflict, rather than a new independent intent.
                        matches = self._matches(record['review_ref'])
                        if len(matches) != 1 or matches[0][0] != record['event_id']:
                            raise IPReviewJournalUnavailable()
                        records.append(record)
            more = len(rows) > limit
            return {'records':records, 'has_more':more,
                    'next_before_event_id':records[-1]['event_id'] if more else None,
                    'durable_intents':durable, 'active_review_restored':False,
                    'intents_are_receipts':False, 'chain_verified':True,
                    'independent_anchor_verified':False}
        except Exception:
            raise IPReviewJournalUnavailable() from None
