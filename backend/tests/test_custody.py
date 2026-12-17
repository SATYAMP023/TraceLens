import io
import sqlite3
from pathlib import Path
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.forensic_engine.custody_store import CustodyStore, CustodyError, MAX_BYTES
from app.routers.custody_router import router


@pytest.fixture
def env(tmp_path, monkeypatch):
    path = tmp_path / 'custody.sqlite3'
    monkeypatch.setenv('TRACELENS_CUSTODY_DB', str(path))
    monkeypatch.setenv('TRACELENS_ENABLE_CUSTODY', '1')
    store = CustodyStore(path)
    devices = [store.enroll(label, True) for label in ['A', 'B', 'C']]
    app = FastAPI()
    app.include_router(router, prefix='/api/v1')
    with TestClient(app) as client:
        yield store, devices, client


BASE = '/api/v1/custody/files'
DATA = b'synthetic file contents'


def auth(device):
    return {'Authorization': 'Bearer ' + device['token']}


def register(client, device, consent='true', data=DATA):
    return client.post(BASE, headers=auth(device), files={'file': ('test.bin', data)}, data={'consent': consent})


def offer(client, a, b, file_id, consent=True):
    return client.post(f'{BASE}/{file_id}/offers', headers=auth(a), json={'recipient_device_id': b['device_id'], 'consent': consent})


def confirm(client, device, file_id, offer_id, data=DATA, consent='true'):
    return client.post(f'{BASE}/{file_id}/offers/{offer_id}/confirm', headers=auth(device), files={'file': ('received.bin', data)}, data={'consent': consent})


def new_offer(client, a, b):
    f = register(client, a).json()['file_id']
    o = offer(client, a, b, f).json()['offer_id']
    return f, o


def test_enrollment_consent_and_token_storage(env):
    store, (a,b,c), client = env
    with pytest.raises(CustodyError):
        store.enroll('D', False)
    with sqlite3.connect(store.path) as db:
        stored = db.execute('SELECT token_hash FROM devices WHERE id=?', (a['device_id'],)).fetchone()[0]
    assert a['token'] != stored and len(stored) == 64
    assert store.authenticate(a['token']) == a['device_id']


def test_disabled_and_missing_auth(env, monkeypatch):
    store, (a,b,c), client = env
    assert client.get(f'{BASE}/missing/history').status_code == 401
    monkeypatch.setenv('TRACELENS_ENABLE_CUSTODY', '0')
    assert register(client,a).status_code == 503


def test_registration_requires_consent(env):
    store, (a,b,c), client = env
    assert register(client,a,'false').status_code == 400
    assert register(client,a,data=b'').status_code == 400
    assert register(client,a).status_code == 201


def test_two_consecutive_transfers_and_checkpoint(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    assert client.get(f'{BASE}/{f}/history',headers=auth(b)).status_code == 404
    assert client.get(f'{BASE}/{f}/pending',headers=auth(b)).json()['offer_id'] == o
    assert confirm(client,b,f,o).status_code == 200
    o2 = offer(client,b,c,f).json()['offer_id']
    assert confirm(client,c,f,o2).status_code == 200
    h = client.get(f'{BASE}/{f}/history',headers=auth(c)).json()
    assert h['current_custodian_id'] == c['device_id']
    assert h['confirmed_transfer_count'] == 2 and h['event_count'] == 5
    assert h['chain_status'] == 'internally_consistent'
    assert client.get(f'{BASE}/{f}/history', headers=auth(a), params={'expected_head': h['head_hash']}).json()['external_head_matches'] is True
    assert client.get(f'{BASE}/{f}/history',headers=auth(b)).status_code == 404


def test_wrong_recipient_and_unauthorized_history(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    assert confirm(client,c,f,o).status_code == 404
    assert confirm(client,a,f,o).status_code == 404
    assert client.get(f'{BASE}/{f}/pending',headers=auth(c)).status_code == 404
    assert client.get(f'{BASE}/{f}/history',headers=auth(c)).status_code == 404


def test_wrong_hash_keeps_offer_pending(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    assert confirm(client,b,f,o,b'edited').status_code == 409
    assert confirm(client,b,f,o,consent='false').status_code == 400
    assert client.get(f'{BASE}/{f}/pending',headers=auth(b)).status_code == 200
    assert confirm(client,b,f,o).status_code == 200
    assert confirm(client,b,f,o).status_code == 404


def test_offer_consent_and_double_offer(env):
    store, (a,b,c), client = env
    f = register(client,a).json()['file_id']
    assert offer(client,a,b,f,False).status_code == 400
    assert offer(client,a,a,f).status_code == 409
    assert offer(client,a,b,f).status_code == 201
    assert offer(client,a,c,f).status_code == 409


def test_cancel_and_decline(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    assert client.post(f'{BASE}/{f}/offers/{o}/cancel',headers=auth(b),json={'consent':True}).status_code == 404
    assert client.post(f'{BASE}/{f}/offers/{o}/decline',headers=auth(b),json={'consent':True}).status_code == 200
    o = offer(client,a,c,f).json()['offer_id']
    assert client.post(f'{BASE}/{f}/offers/{o}/cancel',headers=auth(a),json={'consent':True}).status_code == 200
    h = client.get(f'{BASE}/{f}/history',headers=auth(a)).json()
    assert h['current_custodian_id'] == a['device_id'] and h['pending_offer'] is None


def test_revoked_account(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    store.revoke(b['device_id'])
    assert confirm(client,b,f,o).status_code == 401
    assert client.post(f'{BASE}/{f}/offers/{o}/cancel',headers=auth(a),json={'consent':True}).status_code == 200


def test_tamper_detected(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE custody_events SET body=replace(body,'transfer_offered','transfer_cancelled') WHERE file_id=? AND sequence=2", (f,))
    assert client.get(f'{BASE}/{f}/history',headers=auth(a)).status_code == 409


def test_truncation_requires_external_checkpoint(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    h = client.get(f'{BASE}/{f}/history',headers=auth(a)).json()
    with sqlite3.connect(store.path) as db:
        db.execute('DELETE FROM custody_events WHERE file_id=? AND sequence=2',(f,))
    new = client.get(f'{BASE}/{f}/history',headers=auth(a),params={'expected_head':h['head_hash']}).json()
    assert new['chain_status'] == 'internally_consistent'
    assert new['external_head_matches'] is False


def test_size_limit(env):
    store, (a,b,c), client = env
    with pytest.raises(CustodyError) as exc:
        store.register(a['device_id'],io.BytesIO(b'x'*(MAX_BYTES+1)),True)
    assert exc.value.status == 413


def test_persistence(env):
    store, (a,b,c), client = env
    f,o = new_offer(client,a,b)
    assert confirm(client,b,f,o).status_code == 200
    reopened = CustodyStore(store.path)
    assert reopened.history(b['device_id'],f)['confirmed_transfer_count'] == 1
