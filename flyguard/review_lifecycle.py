"""Replay append-only reviewed experience and bound operator withdrawals.

These are local ledger bindings, not an external signature or an authenticated
operator API. Original reviews remain intact; only active reviews are replayed.
"""
import hashlib
import json
import math
import re

_REVIEW_PHASES = frozenset({'confirmed_normal', 'controller_training'})
_REVOCATION_FIELDS = {'phase', 'revocation_version', 'review_event_id', 'review_phase',
    'review_sha256', 'source_event', 'review_note', 'timestamp'}


class ReviewHistoryError(RuntimeError):
    pass


def valid_source(review_id, review, decisions):
    source = review.get('source_event')
    return type(source) is int and 0 < source < review_id and source in decisions


def valid_revocation_note(note):
    if (type(note) is not str or not 1 <= len(note) <= 240 or note.strip() != note
            or any(ord(char) < 32 or ord(char) == 127 for char in note)):
        return False
    try:
        note.encode('utf-8')
    except UnicodeError:
        return False
    return True


def read_review_history(db):
    """One SQLite statement snapshot, ordered active reviews, static failures.

    The engine calls this inside its owned model transaction. Standalone audit
    getters acquire their normal audit lock and do not commit a host transaction.
    Whole-ledger rewrite/tail loss still needs an external anchor to detect.
    """
    failed, result = False, None
    try:
        reviews, digests, revocations, decisions = {}, {}, {}, set()
        previous = '0' * 64
        for event_id, stamp, body, prior, digest in db.execute('SELECT id,ts,body,previous,digest FROM events ORDER BY id'):
            if (type(event_id) is not int or event_id < 1 or type(body) is not str
                    or prior != previous or type(digest) is not str
                    or hashlib.sha256((previous + body).encode('utf-8')).hexdigest() != digest):
                raise ValueError
            previous = digest
            entry = json.loads(body)
            if type(entry) is not dict:
                raise ValueError
            phase = entry.get('phase')
            if phase == 'decision':
                decisions.add(event_id)
            elif type(phase) is str and phase in _REVIEW_PHASES:
                reviews[event_id], digests[event_id] = entry, digest
            elif phase == 'review_revoked':
                target = entry.get('review_event_id')
                target_entry = reviews.get(target) if type(target) is int else None
                note, timestamp = entry.get('review_note'), entry.get('timestamp')
                if (set(entry) != _REVOCATION_FIELDS or type(entry.get('revocation_version')) is not int
                        or entry['revocation_version'] != 1 or type(target) is not int
                        or not 0 < target < event_id or target_entry is None or target in revocations
                        or entry.get('review_phase') != target_entry['phase']
                        or type(entry.get('review_sha256')) is not str
                        or re.fullmatch(r'[0-9a-f]{64}', entry['review_sha256']) is None
                        or entry['review_sha256'] != digests[target]
                        or not valid_source(target, target_entry, decisions)
                        or type(entry.get('source_event')) is not int
                        or entry['source_event'] != target_entry['source_event']
                        or not valid_revocation_note(note)
                        or type(timestamp) not in (int, float) or not math.isfinite(timestamp) or timestamp != stamp
                        or json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False) != body):
                    raise ValueError
                revocations[target] = {'event_id': event_id, 'entry': entry}
        result = {'reviews': reviews, 'digests': digests, 'revocations': revocations,
                  'decisions': decisions,
                  'active': [entry for event_id, entry in reviews.items() if event_id not in revocations]}
    except Exception:
        failed = True
    if failed:
        raise ReviewHistoryError('Reviewed experience history is unavailable') from None
    return result
