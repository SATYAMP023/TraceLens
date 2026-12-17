from app.forensic_engine.timeline_analyzer import (
    parse_time, build_advanced_timeline, annotate_origin_dates,
)


def test_null_placeholder_invalid():
    assert parse_time('null0101000000')['time_status'] == 'invalid_timestamp'


def test_pdf_exif_iso_same_instant():
    values = ["D:20261213195328+05'30'", '2026:12:13 19:53:28+05:30', '2026-12-13T14:23:28Z']
    assert {parse_time(v)['utc_time'] for v in values} == {'2026-12-13T14:23:28+00:00'}


def test_partial_and_invalid_calendar():
    assert parse_time('D:202612')['utc_time'] is None
    assert parse_time('2026-02-30T12:00:00Z')['time_status'] == 'invalid_timestamp'
    assert parse_time('2026-12-13T14:00:00+05:99')['utc_time'] is None


def test_offset_applies_only_to_correct_tag():
    result = build_advanced_timeline({'raw_metadata': {
        'ExifIFD:DateTimeOriginal': '2026:01:15 10:30:00',
        'ExifIFD:OffsetTimeOriginal': '+05:30',
        'ExifIFD:CreateDate': '2026:01:15 10:30:00'}})
    assert result['utc_ordered_events'][0]['utc_time'] == '2026-01-15T05:00:00+00:00'
    assert result['unresolved_time_events'][0]['event'] == 'creation'


def test_conflicting_offsets():
    assert parse_time('2026-12-13T19:53:28+05:30', '+00:00')['time_status'] == 'conflicting_timezone_offsets'


def test_compare_sources_not_scopes():
    result = build_advanced_timeline({'raw_metadata': {
        'ExifIFD:DateTimeOriginal': '2026:01:15 10:30:00+05:30',
        'XMP-exif:DateTimeOriginal': '2026-01-15T06:00:00Z'},
        'embedded_image_analysis': {'available': True, 'images': [{'xref': 5, 'status': 'extracted',
            'image_metadata': {'raw_metadata': {'ExifIFD:DateTimeOriginal': '2026:01:16 10:30:00+05:30'}}}]}})
    conflicts = [x for x in result['findings'] if x['type'] == 'timestamp_source_disagreement']
    assert len(conflicts) == 1 and conflicts[0]['scope'] == 'uploaded_file'


def test_revision_order_and_software_changes():
    result = build_advanced_timeline({'pdf_history': {'available': True, 'revisions': [
        {'revision': 1, 'metadata': {'author': 'A'}},
        {'revision': 2, 'metadata': {'author': 'B', 'creator': 'Editor', 'modDate': "D:20261213195328+05'30'"}}]}})
    assert result['revision_field_changes'][0]['recorded_field_changes']['author']['after'] == 'B'
    assert result['utc_ordered_events'][0]['scope'] == 'pdf_revision_2'


def test_origin_invalid_status_and_raw_value_preserved():
    record = {'value': 'null0101000000', 'source': 'PDF:CreateDate', 'status': 'recorded_unverified'}
    analysis = {'date_information': {'creation_date': record.copy()}, 'raw_metadata': {'PDF:CreateDate': record['value']}}
    p = {'origin_information': {'creation_date': record.copy()}}
    annotate_origin_dates(p, build_advanced_timeline(analysis))
    assert p['origin_information']['creation_date']['status'] == 'invalid_timestamp'
    assert analysis['date_information']['creation_date']['status'] == 'recorded_unverified'
    assert p['origin_information']['creation_date']['value'] == record['value']


def test_no_invented_events():
    result = build_advanced_timeline({})
    assert result['event_count'] == 0
    assert result['findings'] == []


def test_fractional_second_order():
    result = build_advanced_timeline({'raw_metadata': {
        'PDF:CreateDate': '2026-12-13T14:23:28Z',
        'PDF:ModifyDate': '2026-12-13T14:23:28.1Z'}})
    assert result['findings'] == []
    assert result['utc_ordered_events'][0]['event'] == 'creation'
