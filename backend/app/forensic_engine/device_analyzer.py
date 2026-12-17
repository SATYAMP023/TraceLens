"""TraceLens Phase 4.4: recorded device evidence, not hardware attribution.
Consumes analyze_file() output; no network or file access.
"""
from copy import deepcopy
import unicodedata

MAX_IMAGES = 20
CAMERA_TAGS = {
    'manufacturer': ('IFD0:Make', 'XMP-tiff:Make'),
    'device_model': ('IFD0:Model', 'XMP-tiff:Model'),
    'lens_manufacturer': ('ExifIFD:LensMake', 'XMP-exifEX:LensMake'),
    'lens_model': ('ExifIFD:LensModel', 'XMP-exifEX:LensModel'),
}
SOFTWARE_TAGS = {
    'IFD0:Software': 'image_software_or_firmware',
    'XMP-xmp:CreatorTool': 'recorded_creator_tool',
    'PDF:Creator': 'document_creator_tool',
    'PDF:Producer': 'pdf_producer',
    'XMP-pdf:Producer': 'pdf_producer',
}


def _text(value):
    if not isinstance(value, str):
        return None
    value = value.strip().strip('\x00').strip()
    if not value or value.casefold() in ('unknown', 'null', 'none', 'n/a', 'undefined'):
        return None
    return value


def _norm(value):
    return ' '.join(unicodedata.normalize('NFC', value).casefold().split())


def _observations(raw, tags):
    return [{'source': tag, 'value': raw[tag], 'status': 'recorded_unverified'}
            for tag in tags if _text(raw.get(tag)) is not None]


def _positive_int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else None


def _inspect(raw, scope, width=None, height=None):
    fields, findings = {}, []
    for field, tags in CAMERA_TAGS.items():
        obs = _observations(raw, tags)
        distinct = {_norm(_text(o['value'])) for o in obs}
        conflict = len(distinct) > 1
        fields[field] = {
            'value': obs[0]['value'] if obs and not conflict else None,
            'source': obs[0]['source'] if obs and not conflict else None,
            'status': ('conflicting_metadata' if conflict else
                       'recorded_unverified' if obs else 'not_available'),
            'observations': obs,
        }
        if conflict:
            findings.append({'type': 'device_metadata_disagreement', 'scope': scope,
                             'field': field, 'observations': obs,
                             'status': 'observed_metadata_difference'})
    software = [dict(o, role=SOFTWARE_TAGS[o['source']])
                for o in _observations(raw, SOFTWARE_TAGS)]
    # Compare dimensions only to explicitly recorded EXIF/XMP pixel dimensions,
    # not thumbnail dimensions. Resizing and rotation can legitimately explain differences.
    actual_w, actual_h = _positive_int(width), _positive_int(height)
    if not (actual_w and actual_h):
        actual_w = _positive_int(raw.get('File:ImageWidth'))
        actual_h = _positive_int(raw.get('File:ImageHeight'))
    dimensions = []
    for x, y in [('ExifIFD:ExifImageWidth', 'ExifIFD:ExifImageHeight'),
                 ('XMP-exif:ExifImageWidth', 'XMP-exif:ExifImageHeight')]:
        w, h = _positive_int(raw.get(x)), _positive_int(raw.get(y))
        if w and h:
            dimensions.append({'sources': [x, y], 'width': w, 'height': h})
            if actual_w and actual_h and sorted((w, h)) != sorted((actual_w, actual_h)):
                findings.append({'type': 'recorded_dimension_difference', 'scope': scope,
                                 'sources': [x, y], 'recorded_dimensions': [w, h],
                                 'file_dimensions': [actual_w, actual_h],
                                 'status': 'observed_metadata_difference'})
    # A pair must be recorded together in the same metadata namespace.
    labels = []
    for make_tag, model_tag in [('IFD0:Make', 'IFD0:Model'), ('XMP-tiff:Make', 'XMP-tiff:Model')]:
        make, model = _text(raw.get(make_tag)), _text(raw.get(model_tag))
        if make and model:
            labels.append({'manufacturer': make, 'device_model': model,
                           'sources': [make_tag, model_tag]})
    return {'scope': scope, **fields, 'software_observations': software,
            'recorded_camera_pairs': labels,
            'dimensions': {'file_width': actual_w, 'file_height': actual_h,
                           'recorded_pixel_dimensions': dimensions},
            'findings': findings,
            'physical_device_identity': 'unknown'}


def analyze_device(analysis):
    raw = analysis.get('raw_metadata') or {}
    info = analysis.get('file_information') or {}
    root = _inspect(raw, 'uploaded_file', info.get('width'), info.get('height'))
    embedded, groups, findings = [], {}, list(root['findings'])
    extraction = analysis.get('embedded_image_analysis') or {}
    images = extraction.get('images', []) if extraction.get('available') else []
    for image in images[:MAX_IMAGES]:
        if image.get('status') != 'extracted':
            continue
        xref = image.get('xref')
        meta = image.get('image_metadata') or {}
        item = _inspect(meta.get('raw_metadata') or {}, f'embedded_image_xref_{xref}',
                        image.get('width'), image.get('height'))
        item.update(xref=xref, referenced_pages=image.get('referenced_pages', []),
                    extracted_sha256=image.get('extracted_sha256'))
        embedded.append(item)
        findings.extend(item['findings'])
        # Do not group ambiguous camera labels or infer a unique device count.
        if any(item[k]['status'] == 'conflicting_metadata' for k in ('manufacturer', 'device_model')):
            continue
        for pair in item['recorded_camera_pairs']:
            key = (_norm(pair['manufacturer']), _norm(pair['device_model']))
            group = groups.setdefault(key, {'manufacturer': pair['manufacturer'],
                'device_model': pair['device_model'], 'image_xrefs': [],
                'status': 'matching_recorded_model_labels_only'})
            if xref not in group['image_xrefs']:
                group['image_xrefs'].append(xref)
    software_history = []
    history = analysis.get('pdf_history') or {}
    revisions = history.get('revisions', []) if history.get('available') else []
    for old, new in zip(revisions, revisions[1:]):
        before, after = old.get('metadata') or {}, new.get('metadata') or {}
        changes = {k: {'before': before.get(k), 'after': after.get(k)}
                   for k in ('creator', 'producer') if before.get(k) != after.get(k)}
        if changes:
            software_history.append({'from_revision': old.get('revision'),
                'to_revision': new.get('revision'), 'recorded_field_changes': changes,
                'status': 'parser_recovered_revision'})
    return {'available': True, 'schema_version': '1.0', 'uploaded_file': root,
            'embedded_images': embedded, 'embedded_model_groups': list(groups.values()),
            'pdf_software_history': software_history, 'findings': findings,
            'embedded_scan_limited': bool(extraction.get('scan_limited') or len(images) > MAX_IMAGES),
            'physical_device_count': None,
            'limitations': ['Camera model labels and software fields are editable, not verified device identities.',
                'Software roles differ; different software labels do not prove editing or conflict.',
                'Embedded image evidence is not attributed to the containing PDF.',
                'Dimensions may differ legitimately after resizing or rotation.',
                'Selected tags only; no sensor fingerprinting, serial-number correlation or transfer history.']}


def annotate_provenance_device(provenance, device_analysis):
    """Keep raw observations; avoid exposing a preferred value when sources disagree."""
    result = deepcopy(provenance)
    origin = result.setdefault('origin_information', {})
    uploaded = device_analysis.get('uploaded_file', {})
    for field in ('manufacturer', 'device_model'):
        record = uploaded.get(field, {})
        if record.get('status') in ('conflicting_metadata', 'recorded_unverified'):
            origin[field] = {k: record.get(k) for k in ('value', 'source', 'status')}
        elif record.get('status') == 'not_available':
            # Previous selection can contain a tag outside our selected list.
            # Leave it intact rather than claiming it was checked.
            pass
    result['device_evidence_summary'] = {
        'physical_device_identity': 'unknown', 'physical_device_count': None,
        'embedded_model_group_count': len(device_analysis.get('embedded_model_groups', [])),
        'software_history_change_count': len(device_analysis.get('pdf_software_history', [])),
        'findings': deepcopy(device_analysis.get('findings', [])),
    }
    return result
