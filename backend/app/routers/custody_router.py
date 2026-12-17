"""Opt-in localhost prototype; do not expose to the internet."""
import os
from typing import Annotated
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, StrictBool
from app.forensic_engine.custody_store import CustodyStore, CustodyError, DEFAULT_DB

router = APIRouter(prefix='/custody', tags=['Consent-based custody'])
bearer = HTTPBearer(auto_error=False)


def call(fn, *args):
    try:
        return fn(*args)
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


def get_store():
    if os.getenv('TRACELENS_ENABLE_CUSTODY') != '1':
        raise HTTPException(503, 'Custody prototype disabled by operator')
    return CustodyStore(os.getenv('TRACELENS_CUSTODY_DB', str(DEFAULT_DB)))


Store = Annotated[CustodyStore, Depends(get_store)]


def get_actor(store: Store, credential: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if credential is None:
        raise HTTPException(401, 'Bearer credential required', headers={'WWW-Authenticate': 'Bearer'})
    return call(store.authenticate, credential.credentials)


Actor = Annotated[str, Depends(get_actor)]


class OfferBody(BaseModel):
    recipient_device_id: str = Field(min_length=1, max_length=80)
    consent: StrictBool


class ResponseBody(BaseModel):
    consent: StrictBool


@router.post('/files', status_code=201)
def register_file(store: Store, actor: Actor, file: Annotated[UploadFile, File()], consent: Annotated[bool, Form()] = False):
    try:
        return call(store.register, actor, file.file, consent)
    finally:
        file.file.close()


@router.post('/files/{file_id}/offers', status_code=201)
def offer(file_id: str, body: OfferBody, store: Store, actor: Actor):
    return call(store.offer, actor, file_id, body.recipient_device_id, body.consent)


@router.get('/files/{file_id}/pending')
def pending(file_id: str, store: Store, actor: Actor):
    return call(store.pending, actor, file_id)


@router.post('/files/{file_id}/offers/{offer_id}/confirm')
def confirm(file_id: str, offer_id: str, store: Store, actor: Actor, file: Annotated[UploadFile, File()], consent: Annotated[bool, Form()] = False):
    try:
        return call(store.respond, actor, file_id, offer_id, 'confirm', consent, file.file)
    finally:
        file.file.close()


@router.post('/files/{file_id}/offers/{offer_id}/decline')
def decline(file_id: str, offer_id: str, body: ResponseBody, store: Store, actor: Actor):
    return call(store.respond, actor, file_id, offer_id, 'decline', body.consent)


@router.post('/files/{file_id}/offers/{offer_id}/cancel')
def cancel(file_id: str, offer_id: str, body: ResponseBody, store: Store, actor: Actor):
    return call(store.respond, actor, file_id, offer_id, 'cancel', body.consent)


@router.get('/files/{file_id}/history')
def history(file_id: str, store: Store, actor: Actor, expected_head: Annotated[str | None, Query(pattern='^[a-f0-9]{64}$')] = None):
    return call(store.history, actor, file_id, expected_head)
