import hashlib
import io
import json
import zipfile

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.forensic_engine import report_generator as rg
from app.forensic_engine.custody_store import CustodyStore
from app.routers import report_router as rr

JPEG = b'\xff\xd8\xff' + b'synthetic fixture bytes'
SOURCE = {'filename':'synthetic.jpg','file_type':'JPEG','size_bytes':len(JPEG),'sha256':hashlib.sha256(JPEG).hexdigest()}


def sample():
    return rg.build_report({'device_information':{'device_model':{'value':'Synthetic <Camera>','status':'recorded_unverified'}},
        'c2pa_analysis':{'status':'sdk_reports_valid','validation_state':'Valid','validation_status':[{'code':'signingCredential.untrusted'}]},
        'raw_metadata':{'test': 'retained in JSON'}}, SOURCE)


def test_digest_and_mutation():
    r = sample(); assert rg.verify_report(r)
    r['payload']['analysis']['new'] = True
    assert not rg.verify_report(r)


def test_json_preserves_unknown_and_normalizes_nonfinite():
    r = rg.build_report({'unknown':None,'metric':float('nan')}, SOURCE)
    p = json.loads(rg.json_bytes(r))['payload']
    assert p['analysis'] == {'unknown':None,'metric':None}
    assert p['normalization']['nonfinite_numbers_replaced_with_null'] == 1
    assert p['custody']['status'] == 'not_requested'


def test_pdf_and_bundle():
    r = sample()
    assert rg.pdf_bytes(r).startswith(b'%PDF-')
    with zipfile.ZipFile(io.BytesIO(rg.bundle_bytes(r))) as z:
        assert set(z.namelist()) == {'report.pdf','report.json','SHA256SUMS.txt'}
        assert json.loads(z.read('report.json')) == r
        for line in z.read('SHA256SUMS.txt').decode().splitlines():
            sha, name = line.split('  ')
            assert sha == rg.digest(z.read(name))


def test_size_limit(monkeypatch):
    monkeypatch.setattr(rg,'MAX_JSON',100)
    with pytest.raises(rg.ReportTooLarge): sample()


@pytest.fixture
def client(monkeypatch, tmp_path):
    # Native forensic parsers are intentionally stubbed here; API behavior is real.
    monkeypatch.setattr(rr,'analyze_uploaded',lambda p: {'file_information':{'filename':p.name},'provenance':{'findings':[]}})
    monkeypatch.setenv('TRACELENS_CUSTODY_DB',str(tmp_path/'custody.sqlite3'))
    monkeypatch.setenv('TRACELENS_ENABLE_CUSTODY','1')
    app = FastAPI(); app.include_router(rr.router,prefix='/api/v1')
    return TestClient(app)


def post(client, fmt='json', data=None, headers=None, file=JPEG, name='synthetic.jpg'):
    return client.post('/api/v1/reports/generate?format='+fmt, files={'file':(name,file)}, data=data or {}, headers=headers or {})


@pytest.mark.parametrize('fmt,media', [('json','application/json'),('pdf','application/pdf'),('bundle','application/zip')])
def test_download(client,fmt,media):
    res = post(client,fmt)
    assert res.status_code == 200
    assert res.headers['content-type'].startswith(media)
    assert res.headers['x-report-sha256'] == rg.digest(res.content)
    assert res.headers['cache-control'] == 'no-store'
    assert 'attachment' in res.headers['content-disposition']
    if fmt == 'json':
        assert res.json()['payload']['source_file'] == SOURCE
        assert res.json()['payload']['analysis']['file_information']['filename'] == SOURCE['filename']
        assert rg.verify_report(res.json())


@pytest.mark.parametrize('file,name,status',[(b'bad','a.jpg',415),(JPEG,'a.exe',415),(b'','a.jpg',400)])
def test_invalid_upload(client,file,name,status):
    assert post(client,file=file,name=name).status_code == status


def test_upload_limit(client,monkeypatch):
    monkeypatch.setattr(rr,'MAX_BYTES',3)
    assert post(client).status_code == 413


def test_custody_authorization_match_and_checkpoint(client,monkeypatch,tmp_path):
    store=CustodyStore(tmp_path/'custody.sqlite3')
    a=store.enroll('Synthetic A',True); b=store.enroll('Synthetic B',True)
    registered=store.register(a['device_id'],io.BytesIO(JPEG),True)
    form={'custody_file_id':registered['file_id']}
    auth={'Authorization':'Bearer '+a['token']}
    assert post(client,data=form).status_code == 401
    assert post(client,data=form,headers={'Authorization':'Bearer '+b['token']}).status_code == 404
    assert post(client,data=form,headers=auth,file=JPEG+b'changed').status_code == 409
    res=post(client,data={**form,'expected_head':'0'*64},headers=auth)
    assert res.status_code==200
    hist=res.json()['payload']['custody']['history']
    assert hist['event_count']==1 and hist['external_head_matches'] is False
    assert hist['sha256']==SOURCE['sha256']
    assert a['token'] not in res.text
    monkeypatch.setenv('TRACELENS_ENABLE_CUSTODY','0')
    assert post(client,data=form,headers=auth).status_code==503
    assert post(client).status_code==200


def test_checkpoint_without_custody(client):
    assert post(client,data={'expected_head':'0'*64}).status_code==400


def test_temp_cleanup_on_failure(client,monkeypatch):
    seen=[]
    def fail(path):
        seen.append(path)
        raise RuntimeError('private detail')
    monkeypatch.setattr(rr,'analyze_uploaded',fail)
    r=post(client)
    assert r.status_code==500 and 'private detail' not in r.text
    assert seen and not seen[0].exists()
