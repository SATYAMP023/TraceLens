"""Local, opt-in custody ledger. Records claims, not physical device tracking."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import uuid

MAX_BYTES = 20 * 1024 * 1024
GENESIS = '0' * 64
DEFAULT_DB = Path(__file__).resolve().parents[2] / 'data' / 'custody.sqlite3'


class CustodyError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def now():
    return datetime.now(timezone.utc).isoformat()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def hash_file(stream):
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(64 * 1024):
        size += len(chunk)
        if size > MAX_BYTES:
            raise CustodyError(413, 'File exceeds 20 MiB limit')
        digest.update(chunk)
    if not size:
        raise CustodyError(400, 'Empty file')
    return digest.hexdigest(), size


def token_digest(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


class CustodyStore:
    def __init__(self, path=DEFAULT_DB):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.tx() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
                enrolled_at TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1)''')
            db.execute('''CREATE TABLE IF NOT EXISTS custody_events (
                file_id TEXT NOT NULL, sequence INTEGER NOT NULL,
                body TEXT NOT NULL, event_hash TEXT NOT NULL,
                PRIMARY KEY(file_id, sequence))''')

    @contextmanager
    def tx(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def enroll(self, label, consent=False):
        if consent is not True:
            raise CustodyError(400, 'Explicit enrollment consent required')
        label = label.strip()
        if not label or len(label) > 80:
            raise CustodyError(400, 'Use a nonempty pseudonymous label of at most 80 characters')
        device_id, token = str(uuid.uuid4()), secrets.token_urlsafe(32)
        with self.tx() as db:
            db.execute('INSERT INTO devices(id,label,token_hash,enrolled_at) VALUES(?,?,?,?)',
                       (device_id, label, token_digest(token), now()))
        return {'device_id': device_id, 'label': label, 'token': token}

    def revoke(self, device_id):
        with self.tx() as db:
            if not db.execute('UPDATE devices SET active=0 WHERE id=?', (device_id,)).rowcount:
                raise CustodyError(404, 'Device account not found')

    def authenticate(self, token):
        if not isinstance(token, str) or not 1 <= len(token) <= 128:
            raise CustodyError(401, 'Invalid credential')
        with self.tx() as db:
            row = db.execute('SELECT id FROM devices WHERE token_hash=? AND active=1',
                             (token_digest(token),)).fetchone()
        if not row:
            raise CustodyError(401, 'Invalid credential')
        return row['id']

    @staticmethod
    def _active(db, device):
        if not db.execute('SELECT 1 FROM devices WHERE id=? AND active=1', (device,)).fetchone():
            raise CustodyError(403, 'Device account unavailable')

    @staticmethod
    def _append(db, file_id, events, actor, kind, payload):
        event = {'file_id': file_id, 'sequence': len(events)+1, 'actor_device_id': actor,
                 'event_type': kind, 'recorded_at_utc': now(), 'payload': payload,
                 'previous_hash': events[-1]['event_hash'] if events else GENESIS}
        body = canonical(event)
        event_hash = hashlib.sha256(body.encode('utf-8')).hexdigest()
        db.execute('INSERT INTO custody_events VALUES(?,?,?,?)',
                   (file_id, event['sequence'], body, event_hash))
        return dict(event, event_hash=event_hash)

    @staticmethod
    def _load(db, file_id):
        rows = db.execute('SELECT * FROM custody_events WHERE file_id=? ORDER BY sequence',
                          (file_id,)).fetchall()
        if not rows:
            raise CustodyError(404, 'Record not found or access denied')
        events, previous = [], GENESIS
        try:
            for i, row in enumerate(rows, 1):
                body = row['body']
                event = json.loads(body)
                digest = hashlib.sha256(body.encode('utf-8')).hexdigest()
                if (row['sequence'] != i or event['sequence'] != i or event['file_id'] != file_id
                        or event['previous_hash'] != previous or canonical(event) != body
                        or not hmac.compare_digest(digest, row['event_hash'])):
                    raise ValueError('Hash or sequence mismatch')
                events.append(dict(event, event_hash=digest))
                previous = digest
        except (ValueError, KeyError, TypeError) as exc:
            raise CustodyError(409, 'Ledger consistency check failed') from exc
        return events

    @staticmethod
    def _state(events):
        """Replay the ledger; one logical custodian, not proof of exclusive possession."""
        first = events[0]
        try:
            if first['event_type'] != 'file_registered':
                raise ValueError()
            owner = holder = first['actor_device_id']
            fingerprint = first['payload']['sha256']
            size = first['payload']['size_bytes']
            pending = None
            accepted = 0
            for event in events[1:]:
                kind, actor, p = event['event_type'], event['actor_device_id'], event['payload']
                if kind == 'transfer_offered' and pending is None and actor == holder and p['recipient_device_id'] != holder:
                    pending = dict(p, sender_device_id=actor)
                elif kind in ('transfer_confirmed', 'transfer_declined', 'transfer_cancelled') and pending and p['offer_id'] == pending['offer_id']:
                    if kind == 'transfer_cancelled':
                        if actor != holder:
                            raise ValueError()
                    else:
                        if actor != pending['recipient_device_id']:
                            raise ValueError()
                        if kind == 'transfer_confirmed':
                            if p['sha256'] != fingerprint or p['size_bytes'] != size:
                                raise ValueError()
                            holder = actor
                            accepted += 1
                    pending = None
                else:
                    raise ValueError()
            return {'owner_device_id': owner, 'current_custodian_id': holder,
                    'sha256': fingerprint, 'size_bytes': size, 'pending_offer': pending,
                    'confirmed_transfer_count': accepted}
        except (KeyError, TypeError, ValueError) as exc:
            raise CustodyError(409, 'Ledger state is inconsistent') from exc

    def register(self, actor, stream, consent=False):
        if consent is not True:
            raise CustodyError(400, 'Explicit file registration consent required')
        digest, size = hash_file(stream)
        file_id = str(uuid.uuid4())
        with self.tx() as db:
            self._active(db, actor)
            event = self._append(db, file_id, [], actor, 'file_registered',
                                 {'sha256': digest, 'size_bytes': size})
        return {'file_id': file_id, 'sha256': digest, 'size_bytes': size,
                'event': event, 'status': 'registered'}

    def offer(self, actor, file_id, recipient, consent=False):
        if consent is not True:
            raise CustodyError(400, 'Explicit transfer consent required')
        with self.tx() as db:
            self._active(db, actor)
            events = self._load(db, file_id)
            state = self._state(events)
            if actor != state['current_custodian_id']:
                raise CustodyError(404, 'Record not found or access denied')
            if recipient == actor or state['pending_offer']:
                raise CustodyError(409, 'Self-transfer or another pending offer not allowed')
            self._active(db, recipient)
            offer_id = str(uuid.uuid4())
            event = self._append(db, file_id, events, actor, 'transfer_offered',
                                 {'offer_id': offer_id, 'recipient_device_id': recipient})
        return {'file_id': file_id, 'offer_id': offer_id, 'status': 'awaiting_recipient_confirmation', 'event': event}

    def pending(self, actor, file_id):
        with self.tx() as db:
            self._active(db, actor)
            state = self._state(self._load(db, file_id))
            offer = state['pending_offer']
            if not offer or actor != offer['recipient_device_id']:
                raise CustodyError(404, 'Offer not found or access denied')
            return {'file_id': file_id, **offer, 'sha256': state['sha256'], 'size_bytes': state['size_bytes']}

    def respond(self, actor, file_id, offer_id, action, consent=False, stream=None):
        if consent is not True:
            raise CustodyError(400, 'Explicit response consent required')
        kinds = {'confirm': 'transfer_confirmed', 'decline': 'transfer_declined', 'cancel': 'transfer_cancelled'}
        if action not in kinds:
            raise CustodyError(400, 'Unsupported action')
        with self.tx() as db:
            self._active(db, actor)
            events = self._load(db, file_id)
            state = self._state(events)
            offer = state['pending_offer']
            if not offer or offer['offer_id'] != offer_id:
                raise CustodyError(404, 'Offer not found or access denied')
            expected_actor = offer['sender_device_id'] if action == 'cancel' else offer['recipient_device_id']
            if actor != expected_actor:
                raise CustodyError(404, 'Offer not found or access denied')
            payload = {'offer_id': offer_id}
            if action == 'confirm':
                if stream is None:
                    raise CustodyError(400, 'Received file required')
                digest, size = hash_file(stream)
                if digest != state['sha256'] or size != state['size_bytes']:
                    raise CustodyError(409, 'Received file fingerprint mismatch; offer remains pending')
                payload.update(sha256=digest, size_bytes=size)
            event = self._append(db, file_id, events, actor, kinds[action], payload)
        return {'file_id': file_id, 'status': kinds[action], 'event': event}

    def history(self, actor, file_id, expected_head=None):
        with self.tx() as db:
            self._active(db, actor)
            events = self._load(db, file_id)
            state = self._state(events)
            if actor not in (state['owner_device_id'], state['current_custodian_id']):
                raise CustodyError(404, 'Record not found or access denied')
        head = events[-1]['event_hash']
        return {'file_id': file_id, **state, 'event_count': len(events), 'head_hash': head,
                'chain_status': 'internally_consistent',
                'external_head_matches': None if expected_head is None else hmac.compare_digest(head, expected_head),
                'events': events,
                'limitations': ['Authorized account events, not verified physical device identities.',
                    'Receipt verifies submitted bytes, not the transport path or exclusive possession.',
                    'Server-recorded times are not independently timestamped.',
                    'A hash chain alone cannot detect a privileged rewrite or truncation without an external checkpoint.',
                    'No hidden tracking, external platform discovery or automatic file linkage.']}


def main():
    import argparse
    import os
    parser = argparse.ArgumentParser(description='Local operator enrollment/revocation only')
    commands = parser.add_subparsers(dest='command', required=True)
    add = commands.add_parser('enroll')
    add.add_argument('--label', required=True)
    add.add_argument('--consent', action='store_true', help='Participant explicitly agreed to enrollment and custody logging')
    remove = commands.add_parser('revoke')
    remove.add_argument('device_id')
    args = parser.parse_args()
    store = CustodyStore(os.getenv('TRACELENS_CUSTODY_DB', str(DEFAULT_DB)))
    try:
        if args.command == 'enroll':
            print(json.dumps(store.enroll(args.label, args.consent), indent=2))
        else:
            store.revoke(args.device_id)
            print('Account credential revoked. Existing audit records retained.')
    except CustodyError as exc:
        parser.exit(1, str(exc)+'\n')


if __name__ == '__main__':
    main()
