import math
import pytest
try:
    from app.forensic_engine.location_analyzer import analyze_location, annotate_provenance_location, distance_metres, nearest_reference_place
except ModuleNotFoundError:
    from location_analyzer import analyze_location, annotate_provenance_location, distance_metres, nearest_reference_place


def exif(lat=28.6, lon=77.2, lr='N', or_='E'):
    return {'GPS:GPSLatitude': lat, 'GPS:GPSLongitude': lon, 'GPS:GPSLatitudeRef': lr, 'GPS:GPSLongitudeRef': or_}


def test_missing():
    assert analyze_location({})['uploaded_file']['status'] == 'not_available'


def test_south_west():
    r = analyze_location({'raw_metadata': exif(33, 70, 'S', 'W')})['uploaded_file']
    assert (r['latitude'], r['longitude']) == (-33, -70)


def test_zero():
    r = analyze_location({'raw_metadata': exif(0, 0)})['uploaded_file']
    assert r['gps_available'] and r['latitude'] == r['longitude'] == 0


@pytest.mark.parametrize('lat,lon', [(91,0),(0,181),(math.nan,0),(0,math.inf),(True,0)])
def test_invalid(lat,lon):
    assert analyze_location({'raw_metadata': exif(lat,lon)})['uploaded_file']['status'] == 'invalid_or_incomplete_coordinates'


def test_missing_ref_and_composite_not_override():
    raw = exif(lr=None) | {'Composite:GPSLatitude':28.6,'Composite:GPSLongitude':77.2}
    assert analyze_location({'raw_metadata': raw})['uploaded_file']['latitude'] is None


def test_conflict_and_annotation():
    raw = exif() | {'XMP-exif:GPSLatitude': 19.07, 'XMP-exif:GPSLongitude':72.87,
                    'Composite:GPSLatitude':28.6,'Composite:GPSLongitude':77.2}
    r = analyze_location({'raw_metadata':raw})
    assert r['uploaded_file']['status'] == 'conflicting_coordinates'
    assert len(r['findings']) == 1 and r['findings'][0]['distance_metres'] > 1000000
    p = annotate_provenance_location({'origin_information':{'location':{'latitude':28.6}}},r)
    assert p['origin_information']['location']['latitude'] is None


def test_same_sources():
    raw = exif() | {'XMP-exif:GPSLatitude':28.6,'XMP-exif:GPSLongitude':77.2}
    assert not analyze_location({'raw_metadata':raw})['findings']


def test_incomplete():
    r=analyze_location({'raw_metadata': {'GPS:GPSLatitude':1}})
    assert r['findings'][0]['type']=='incomplete_coordinates'


def test_embedded_scope():
    r=analyze_location({'embedded_image_analysis':{'images':[{'xref':5,'referenced_pages':[1,2],'image_metadata':{'raw_metadata':exif()}}]}})
    assert r['uploaded_file']['latitude'] is None and r['embedded_images'][0]['latitude']==28.6


def test_antimeridian():
    assert 22000 < distance_metres(0,179.9,0,-179.9) < 22500


def test_offline_reference(tmp_path):
    p=tmp_path/'places.csv'; p.write_text('name,country,latitude,longitude\nA,Test,28.6,77.2\nB,Test,19.07,72.87\n')
    assert nearest_reference_place(28.6,77.2,p)['name']=='A'
    assert nearest_reference_place(0,0,p)['status']=='no_reference_within_limit'


def test_embedded_annotation_and_findings():
    raw = exif() | {'XMP-exif:GPSLatitude':19.07,'XMP-exif:GPSLongitude':72.87}
    report = analyze_location({'embedded_image_analysis':{'images':[{'xref':5,'status':'extracted','image_metadata':{'raw_metadata':raw}}]}})
    p = annotate_provenance_location({'embedded_image_evidence':[{'xref':5,'location':{'latitude':28.6}}]},report)
    assert p['embedded_image_evidence'][0]['location']['latitude'] is None
    assert p['findings'][0]['type']=='coordinate_source_disagreement'
