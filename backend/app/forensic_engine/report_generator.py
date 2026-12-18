"""Generate a bounded PDF summary and complete structured JSON evidence snapshot."""
import hashlib
import io
import json
import math
import uuid
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

MAX_JSON = 16 * 1024 * 1024
MAX_ROWS = 24
SECTIONS = (
    ('file_information', 'File information'), ('digital_fingerprint', 'Engine fingerprints'),
    ('device_information', 'Recorded device'), ('date_information', 'Recorded dates'),
    ('location_information', 'Recorded location'), ('camera_information', 'Camera metadata'),
    ('document_information', 'Document metadata'), ('perceptual_hashes', 'Perceptual hashes'),
    ('compression_analysis', 'Compression indicators'), ('tamper_analysis', 'Tamper indicators'),
    ('copy_move_analysis', 'Copy-move candidates'), ('pdf_analysis', 'PDF structure'),
    ('pdf_history', 'Retained PDF revisions'), ('embedded_image_analysis', 'Embedded images'),
    ('signature_analysis', 'PDF signature evidence'), ('provenance', 'Unified provenance'),
    ('advanced_timeline', 'Advanced timeline'), ('location_analysis', 'Location intelligence'),
    ('device_analysis', 'Device intelligence'), ('c2pa_analysis', 'Content Credentials'),
    ('sharing_history', 'Historical sharing evidence'),
)
LIMITATIONS = [
    'Development prototype; not a certification of authenticity or legal opinion.',
    'Metadata and signed assertions are claims, not independently verified real-world facts.',
    'Image manipulation indicators are heuristic; missing evidence does not prove authenticity.',
    'Signature integrity, signer trust and post-signature changes are distinct findings.',
    'C2PA Valid is not Trusted. Disabled or missing credentials are not an AI-origin verdict.',
    'Custody records are authorized account events, not verified physical movement or exclusive possession.',
    'The report digest is an integrity aid, not a digital signature or trusted timestamp.',
    'Reports may contain sensitive metadata. Store and share only with authorization.',
]


class ReportTooLarge(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('utf-8')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def clean_json(value, count):
    # Some scientific modules can emit NaN. JSON has no such value.
    if isinstance(value, float) and not math.isfinite(value):
        count[0] += 1
        return None
    if isinstance(value, dict):
        return {str(k): clean_json(v, count) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [clean_json(v, count) for v in value]
    return value


def build_report(analysis, source, custody=None):
    if custody is not None and (custody.get('sha256') != source['sha256'] or
                                custody.get('size_bytes') != source['size_bytes']):
        raise ValueError('Custody fingerprint mismatch')
    count = [0]
    payload = clean_json({
        'schema_version': '1.0', 'report_id': str(uuid.uuid4()),
        'generated_at_utc': datetime.now(timezone.utc).isoformat(),
        'report_type': 'single_file_forensic_analysis', 'source_file': source,
        'analysis': analysis,
        'custody': {'status': 'not_requested'} if custody is None else
                   {'status': 'authorized_ledger_snapshot', 'history': custody},
        'limitations': LIMITATIONS,
    }, count)
    payload['normalization'] = {'nonfinite_numbers_replaced_with_null': count[0]}
    encoded = canonical(payload)
    if len(encoded) > MAX_JSON:
        raise ReportTooLarge('Report exceeds structured evidence limit')
    return {'payload': payload, 'integrity': {'algorithm': 'SHA-256',
            'scope': 'canonical payload JSON (sorted keys, ASCII, compact separators)',
            'payload_sha256': digest(encoded)}}


def verify_report(report):
    try:
        return digest(canonical(report['payload'])) == report['integrity']['payload_sha256']
    except (KeyError, TypeError, ValueError):
        return False


def json_bytes(report):
    data = canonical(report)
    if len(data) > MAX_JSON:
        raise ReportTooLarge('Report exceeds structured evidence limit')
    return data


def _text(value, limit=600):
    if value is None:
        s = 'Unknown / not available'
    elif isinstance(value, bool):
        s = str(value).lower()
    else:
        s = str(value)
    if len(s) > limit:
        s = s[:limit] + ' ... [abbreviated; see JSON]'
    # Portable PDF fonts: escape non-ASCII/control characters visibly, not silently.
    s = ''.join(c if 32 <= ord(c) < 127 else ' ' if c in '\r\n\t' else
                c.encode('ascii', 'backslashreplace').decode('ascii') if ord(c) > 127 else
                '\\x%02x' % ord(c) for c in s)
    return escape(s)


# Prioritize status/limitations and summary evidence ahead of bulky detail.
_PRIORITY = ('status', 'available', 'validation_state', 'manifest_present', 'assessment',
             'validation_status', 'signed_digest_intact', 'cryptographic_signature_valid',
             'certificate_trusted', 'docmdp_ok', 'findings', 'active_manifest_claims', 'limitations',
             'signatures', 'changes', 'events', 'sha256')
_SKIP = {'raw_metadata', 'text_preview', 'validation_results', 'thumbnail', 'image_data'}


def _flatten(value, path='', depth=0):
    if depth > 8:
        yield path, '[nested detail; see JSON]'
    elif isinstance(value, dict) and value:
        keys = sorted(value, key=lambda k: (_PRIORITY.index(k) if k in _PRIORITY else len(_PRIORITY), k))
        for k in keys:
            key = f'{path}.{k}' if path else k
            if k in _SKIP:
                yield key, '[detail in JSON]'
            else:
                yield from _flatten(value[k], key, depth+1)
    elif isinstance(value, list) and value:
        for i, item in enumerate(value):
            yield from _flatten(item, f'{path}[{i+1}]', depth+1)
    else:
        yield path or 'value', value


def pdf_bytes(report):
    payload = report['payload']
    output = io.BytesIO()
    navy = colors.HexColor('#17324D')
    gray = colors.HexColor('#526578')
    title = ParagraphStyle('Title', fontName='Helvetica-Bold', fontSize=24, leading=29, textColor=navy, spaceAfter=10)
    h = ParagraphStyle('Heading', fontName='Helvetica-Bold', fontSize=13, leading=17, textColor=navy, spaceBefore=12, spaceAfter=6, keepWithNext=True)
    body = ParagraphStyle('Body', fontName='Helvetica', fontSize=9, leading=13, textColor=navy, splitLongWords=True)
    small = ParagraphStyle('Small', parent=body, fontSize=8, leading=11, textColor=gray)
    key = ParagraphStyle('Key', parent=small, fontName='Helvetica-Bold')
    story = [Paragraph('Forensic investigation report', title),
             Paragraph('TRACELENS / DEVELOPMENT EVIDENCE SUMMARY', small), Spacer(1, 10),
             Paragraph('PDF is a bounded summary; the JSON snapshot contains full structured evidence. '
                       'Non-ASCII characters are displayed as escape sequences. Unknown values remain unknown.', body)]

    def section(name, values, cap=MAX_ROWS):
        story.append(Paragraph(_text(name), h))
        from itertools import islice
        rows = list(islice(_flatten(values), cap+1))
        if len(rows) > cap:
            rows = rows[:cap] + [('Additional entries', 'Omitted from PDF summary; see JSON')]
        table = Table([[Paragraph(_text(k, 240), key), Paragraph(_text(v), body)] for k,v in rows],
                      colWidths=[175, 316], hAlign='LEFT')
        table.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'TOP'),
            ('ROWBACKGROUNDS',(0,0),(-1,-1),[colors.HexColor('#EDF3F7'),colors.white]),
            ('BOTTOMPADDING',(0,0),(-1,-1),5),('TOPPADDING',(0,0),(-1,-1),5),
            ('LEFTPADDING',(0,0),(-1,-1),7),('RIGHTPADDING',(0,0),(-1,-1),7)]))
        story.append(table)

    section('Report identity and file fingerprint', {
        'report_id': payload['report_id'], 'generated_at_utc': payload['generated_at_utc'],
        **payload['source_file'], 'payload_sha256': report['integrity']['payload_sha256'],
        'nonfinite_numbers_normalized': payload['normalization']['nonfinite_numbers_replaced_with_null']})
    story.append(Paragraph('Interpretation and limitations', h))
    for text in payload['limitations']:
        story.append(Paragraph(_text(text), body)); story.append(Spacer(1,4))
    missing = []
    for name, heading in SECTIONS:
        if name not in payload['analysis'] or payload['analysis'][name] is None:
            missing.append(heading)
        else:
            section(heading, payload['analysis'][name])
    if missing:
        section('Sections not reported by engine', {'not_reported': ', '.join(missing)})
    # Any extra keys remain in JSON; no misleading completeness claim.
    custody = payload['custody']
    if 'history' in custody:
        hist = custody['history']
        section('Authorized custody summary', {k:v for k,v in hist.items() if k != 'events'})
        section('Custody events (excerpt)', hist.get('events', []), cap=48)
    else:
        section('Custody evidence', custody)
    doc = SimpleDocTemplate(output, pagesize=A4, leftMargin=46, rightMargin=46,
                            topMargin=54, bottomMargin=48, title='TraceLens forensic report', author='TraceLens')
    def footer(canvas, doc):
        canvas.saveState(); canvas.setStrokeColor(colors.HexColor('#CCD7DF'))
        canvas.line(46, 806, 549, 806); canvas.setFont('Helvetica', 8); canvas.setFillColor(gray)
        canvas.drawString(46, 817, 'TRACELENS  |  PRIVATE FORENSIC EVIDENCE')
        canvas.line(46, 38, 549, 38); canvas.drawString(46, 25, payload['report_id'])
        canvas.drawRightString(549, 25, f'Page {doc.page}'); canvas.restoreState()
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return output.getvalue()


def bundle_bytes(report):
    files = {'report.json': json_bytes(report), 'report.pdf': pdf_bytes(report)}
    checksums = ''.join(f'{digest(data)}  {name}\n' for name,data in files.items())
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.writestr('SHA256SUMS.txt', checksums)
    return output.getvalue()
