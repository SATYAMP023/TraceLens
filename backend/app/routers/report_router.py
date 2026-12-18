"""Local report export; fresh server analysis, optional authorized custody lookup."""
import hashlib
import logging
import os
from pathlib import Path
import tempfile
from typing import Annotated, Literal

from fastapi import APIRouter, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import Response

from app.forensic_engine.report_generator import (build_report, json_bytes, pdf_bytes,
    bundle_bytes, digest, ReportTooLarge)
from app.forensic_engine.custody_store import CustodyError, CustodyStore, DEFAULT_DB

router = APIRouter(prefix='/reports', tags=['Forensic reports'])
MAX_BYTES = 20 * 1024 * 1024
FORMATS = {'.jpg':'JPEG', '.jpeg':'JPEG', '.png':'PNG', '.webp':'WEBP', '.pdf':'PDF'}
logger = logging.getLogger(__name__)


def analyze_uploaded(path):
    from app.forensic_engine.metadata import analyze_file
    return analyze_file(str(path))


def magic_matches(kind, head):
    return {'JPEG':head.startswith(b'\xff\xd8\xff'), 'PNG':head.startswith(b'\x89PNG\r\n\x1a\n'),
            'WEBP':len(head)>=12 and head[:4]==b'RIFF' and head[8:12]==b'WEBP',
            'PDF':head.startswith(b'%PDF-')}[kind]


def custody_snapshot(file_id, expected_head, authorization, source):
    if os.getenv('TRACELENS_ENABLE_CUSTODY') != '1':
        raise HTTPException(503, 'Custody prototype disabled by operator')
    scheme, _, token = (authorization or '').partition(' ')
    if scheme.lower() != 'bearer' or not token:
        raise HTTPException(401, 'Bearer credential required')
    try:
        store = CustodyStore(os.getenv('TRACELENS_CUSTODY_DB', str(DEFAULT_DB)))
        actor = store.authenticate(token)
        history = store.history(actor, file_id, expected_head)
    except CustodyError as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    if history['sha256'] != source['sha256'] or history['size_bytes'] != source['size_bytes']:
        raise HTTPException(409, 'Uploaded file does not match custody record')
    return history


@router.post('/generate')
def generate_report(
    file: Annotated[UploadFile, File()],
    format: Annotated[Literal['pdf','json','bundle'], Query()] = 'pdf',
    custody_file_id: Annotated[str | None, Form(max_length=80)] = None,
    expected_head: Annotated[str | None, Form(pattern='^[a-f0-9]{64}$')] = None,
    authorization: Annotated[str | None, Header()] = None,
):
    try:
        if expected_head is not None and not custody_file_id:
            raise HTTPException(400, 'Checkpoint requires a custody file ID')
        name = (file.filename or '').replace('\\','/').rsplit('/',1)[-1]
        suffix = Path(name).suffix.lower()
        if suffix not in FORMATS or len(name)>255 or any(ord(c)<32 or ord(c)==127 for c in name):
            raise HTTPException(415, 'Unsupported file name or format')
        with tempfile.TemporaryDirectory(prefix='tracelens_report_') as directory:
            path = Path(directory) / ('evidence' + suffix)
            sha = hashlib.sha256(); size = 0
            with path.open('wb') as out:
                while chunk := file.file.read(65536):
                    size += len(chunk)
                    if size > MAX_BYTES:
                        raise HTTPException(413, 'File exceeds 20 MiB limit')
                    if size == len(chunk) and not magic_matches(FORMATS[suffix], chunk[:12]):
                        raise HTTPException(415, 'File signature does not match extension')
                    sha.update(chunk); out.write(chunk)
            if not size:
                raise HTTPException(400, 'Empty file')
            source = {'filename':name, 'file_type':FORMATS[suffix], 'size_bytes':size, 'sha256':sha.hexdigest()}
            custody = custody_snapshot(custody_file_id, expected_head, authorization, source) if custody_file_id else None
            analysis = analyze_uploaded(path)
            if not isinstance(analysis, dict):
                raise ValueError('Unexpected analysis output')
            # Never disclose the temporary server filename as the submitted filename.
            if isinstance(analysis.get('file_information'), dict):
                analysis['file_information']['filename'] = name
            report = build_report(analysis, source, custody)
            # Enforce JSON size even for PDF exports.
            json_bytes(report)
            renderer, media, extension = {
                'json':(json_bytes,'application/json','json'),
                'pdf':(pdf_bytes,'application/pdf','pdf'),
                'bundle':(bundle_bytes,'application/zip','zip'),
            }[format]
            data = renderer(report)
        return Response(data, media_type=media, headers={
            'Content-Disposition': f'attachment; filename="tracelens-{report["payload"]["report_id"]}.{extension}"',
            'Cache-Control':'no-store', 'X-Content-Type-Options':'nosniff',
            'X-Report-ID':report['payload']['report_id'], 'X-Report-SHA256':digest(data),
            'X-Evidence-SHA256':report['integrity']['payload_sha256']})
    except HTTPException:
        raise
    except ReportTooLarge as exc:
        raise HTTPException(413, str(exc)) from exc
    except Exception:
        logger.exception('Report generation failed')
        raise HTTPException(500, 'Report generation failed; inspect local server logs')
    finally:
        file.file.close()
