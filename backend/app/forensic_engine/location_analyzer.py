"""Offline, scope-aware GPS metadata analysis for TraceLens."""
import csv
import math
from itertools import combinations

DISAGREEMENT_METRES = 100.0
MAX_EMBEDDED_IMAGES = 20


def _number(value):
    if isinstance(value, bool):
        raise ValueError('boolean is not a coordinate')
    result = float(value)
    if not math.isfinite(result):
        raise ValueError('non-finite coordinate')
    return result


def _coordinate(value, ref, axis, require_ref=False):
    n = _number(value)
    limit = 90 if axis == 'lat' else 180
    if abs(n) > limit:
        raise ValueError('coordinate outside valid range')
    if ref is None or ref == '':
        if require_ref:
            raise ValueError('missing EXIF hemisphere reference')
        return n
    directions = {'N': 1, 'NORTH': 1, 'S': -1, 'SOUTH': -1} if axis == 'lat' else {
        'E': 1, 'EAST': 1, 'W': -1, 'WEST': -1}
    direction = directions.get(str(ref).strip().upper())
    if direction is None:
        raise ValueError('invalid hemisphere reference')
    if n < 0 and direction > 0:
        raise ValueError('negative coordinate conflicts with hemisphere')
    return abs(n) * direction


def distance_metres(lat1, lon1, lat2, lon2):
    lat1, lat2 = map(math.radians, (lat1, lat2))
    dlat = lat2 - lat1
    dlon = math.radians(lon2 - lon1)
    a = math.sin(dlat / 2)**2 + math.cos(lat1)*math.cos(lat2)*math.sin(dlon / 2)**2
    return 6371008.8 * 2 * math.asin(math.sqrt(min(1.0, max(0.0, a))))


def _pair(raw, group, scope):
    lk, ok = group + ':GPSLatitude', group + ':GPSLongitude'
    if lk not in raw and ok not in raw:
        return None
    lr, or_ = group + ':GPSLatitudeRef', group + ':GPSLongitudeRef'
    out = {'scope': scope, 'source': group, 'source_tags': [lk, ok],
           'raw_latitude': raw.get(lk), 'raw_longitude': raw.get(ok),
           'latitude': None, 'longitude': None, 'status': 'invalid_coordinates'}
    if group == 'GPS':
        out.update(raw_latitude_ref=raw.get(lr), raw_longitude_ref=raw.get(or_))
        out['source_tags'] += [lr, or_]
    if raw.get(lk) is None or raw.get(ok) is None:
        out['status'] = 'incomplete_coordinates'
        return out
    try:
        lat = _coordinate(raw[lk], raw.get(lr) if group == 'GPS' else None, 'lat', group == 'GPS')
        lon = _coordinate(raw[ok], raw.get(or_) if group == 'GPS' else None, 'lon', group == 'GPS')
    except (ValueError, TypeError, OverflowError) as exc:
        out['reason'] = str(exc)
        return out
    out.update(latitude=lat, longitude=lon, status='recorded_unverified')
    return out


def _scope(raw, fallback, scope):
    raw = raw if isinstance(raw, dict) else {}
    fallback = fallback if isinstance(fallback, dict) else {}
    observations = [p for group in ('GPS', 'XMP-exif', 'Composite')
                    if (p := _pair(raw, group, scope)) is not None]
    # Composite is derived by ExifTool; do not count it as independent evidence.
    for p in observations:
        p['derived'] = p['source'] == 'Composite'
    if not observations and (fallback.get('latitude') is not None or fallback.get('longitude') is not None):
        p = _pair({'summary:GPSLatitude': fallback.get('latitude'),
                   'summary:GPSLongitude': fallback.get('longitude')}, 'summary', scope)
        p['derived'] = True
        observations.append(p)
    direct = [p for p in observations if not p['derived']]
    valid = [p for p in (direct or observations) if p['status'] == 'recorded_unverified']
    findings = []
    for p in observations:
        if p['status'] != 'recorded_unverified':
            findings.append({'type': p['status'], 'scope': scope, 'source': p['source']})
    for a, b in combinations(valid, 2):
        distance = distance_metres(a['latitude'], a['longitude'], b['latitude'], b['longitude'])
        if distance > DISAGREEMENT_METRES:
            findings.append({'type': 'coordinate_source_disagreement', 'scope': scope,
                             'sources': [a['source'], b['source']], 'distance_metres': round(distance, 2),
                             'status': 'observed_metadata_difference'})
    conflict = any(f['type'] == 'coordinate_source_disagreement' for f in findings)
    primary = valid[0] if valid and not conflict else None
    if conflict:
        status = 'conflicting_coordinates'
    elif primary:
        status = 'recorded_unverified'
    elif observations:
        status = 'invalid_or_incomplete_coordinates'
    else:
        status = 'not_available'
    # These are labels from the file, not reverse-geocoded or verified places.
    labels = {k: raw[k] for k in ('IPTC:City', 'IPTC:Province-State', 'IPTC:Country-PrimaryLocationName',
                                  'XMP-photoshop:City', 'XMP-photoshop:State', 'XMP-photoshop:Country',
                                  'XMP-iptcCore:Location') if raw.get(k) not in (None, '')}
    return {'scope': scope, 'status': status, 'gps_available': bool(valid),
            'latitude': primary['latitude'] if primary else None,
            'longitude': primary['longitude'] if primary else None,
            'selected_source': primary['source'] if primary else None,
            'coordinate_observations': observations, 'recorded_place_labels': labels,
            'place_name': None, 'findings': findings}


def analyze_location(analysis):
    uploaded = _scope(analysis.get('raw_metadata'), analysis.get('location_information'), 'uploaded_file')
    images = []
    embedded = analysis.get('embedded_image_analysis') or {}
    candidates = embedded.get('images', []) or []
    for i, image in enumerate(candidates[:MAX_EMBEDDED_IMAGES], 1):
        md = image.get('image_metadata') or {}
        item = _scope(md.get('raw_metadata'), md.get('location'), f'embedded_image_{i}')
        if not md and image.get('status') != 'extracted':
            item['status'] = 'not_analyzed'
        item.update(xref=image.get('xref'), referenced_pages=image.get('referenced_pages', []))
        images.append(item)
    return {'available': True, 'schema_version': '1.0', 'uploaded_file': uploaded,
            'embedded_images': images, 'findings': uploaded['findings'] + [f for x in images for f in x['findings']],
            'distance_threshold_metres': DISAGREEMENT_METRES,
            'embedded_scan_limited': len(candidates) > MAX_EMBEDDED_IMAGES or bool(embedded.get('scan_limited')),
            'reverse_geocoding': {'status': 'not_requested', 'network_used': False},
            'limitations': ['GPS metadata is unverified; it does not establish actual physical location.',
                            'Only selected numeric metadata tags are inspected. Composite values are derived.',
                            'Distances assume WGS84-like coordinates and use a spherical Earth approximation.',
                            'Embedded image coordinates are not attributed to the containing PDF.',
                            'No location or address is inferred from missing metadata.']}


def annotate_provenance_location(provenance, location_analysis):
    """Keep previous schema, avoid showing a selected point when sources conflict."""
    result = dict(provenance)
    origin = dict(result.get('origin_information') or {})
    location = dict(origin.get('location') or {})
    item = location_analysis['uploaded_file']
    location.update(latitude=item['latitude'], longitude=item['longitude'], place_name=None,
                    status=item['status'], selected_source=item['selected_source'],
                    note='Recorded metadata only; no verified physical location or reverse geocoding.')
    origin['location'] = location
    result['origin_information'] = origin
    by_xref = {row['xref']: row for row in location_analysis['embedded_images']}
    image_evidence = []
    for old in result.get('embedded_image_evidence', []):
        row = dict(old)
        current = by_xref.get(row.get('xref'))
        if current is not None:
            row['location'] = {**(row.get('location') or {}), 'latitude': current['latitude'],
                               'longitude': current['longitude'], 'place_name': None,
                               'status': current['status'], 'selected_source': current['selected_source']}
        image_evidence.append(row)
    result['embedded_image_evidence'] = image_evidence
    result['findings'] = list(result.get('findings', [])) + [
        {**f, 'status': f.get('status', 'observed_metadata_issue'),
         'message': f"Location metadata finding in {f['scope']}: {f['type']}."}
        for f in location_analysis['findings']]
    return result


def nearest_reference_place(latitude, longitude, csv_path, max_distance_km=25):
    """Optional offline lookup of nearest point in a user-supplied CSV, not an address lookup."""
    lat = _coordinate(latitude, None, 'lat')
    lon = _coordinate(longitude, None, 'lon')
    limit = _number(max_distance_km)
    if limit < 0:
        raise ValueError('distance limit must be non-negative')
    best = None
    with open(csv_path, encoding='utf-8-sig', newline='') as handle:
        for row in csv.DictReader(handle):
            try:
                a = _coordinate(row['latitude'], None, 'lat')
                b = _coordinate(row['longitude'], None, 'lon')
                name = row['name'].strip()
                if not name:
                    continue
            except (KeyError, AttributeError, ValueError, TypeError, OverflowError):
                continue
            distance = distance_metres(lat, lon, a, b)
            if best is None or distance < best[0]:
                best = (distance, name, row.get('country', ''))
    if best is None or best[0] > limit * 1000:
        return {'status': 'no_reference_within_limit', 'network_used': False}
    return {'status': 'nearest_reference_only', 'name': best[1], 'country_label': best[2],
            'distance_metres': round(best[0], 2), 'network_used': False,
            'note': 'Nearest supplied reference point, not verified city membership or street address.'}
