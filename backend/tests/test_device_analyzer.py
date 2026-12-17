try:
    from app.forensic_engine.device_analyzer import analyze_device, annotate_provenance_device
except ModuleNotFoundError:
    from device_analyzer import analyze_device, annotate_provenance_device


def image(xref, raw):
    return {'xref': xref, 'status': 'extracted', 'width': 800, 'height': 500,
            'referenced_pages': [1], 'image_metadata': {'raw_metadata': raw}}


def test_missing():
    r = analyze_device({})
    assert r['uploaded_file']['device_model']['status'] == 'not_available'
    assert r['physical_device_count'] is None


def test_exact_tags():
    r = analyze_device({'raw_metadata': {'IFD0:Make':'Test', 'IFD0:Model':'X1',
        'ExifIFD:LensModel':'Lens 1', 'IFD0:Software':'Firmware A'}})['uploaded_file']
    assert r['manufacturer']['value'] == 'Test'
    assert r['lens_model']['value'] == 'Lens 1'
    assert r['software_observations'][0]['role'] == 'image_software_or_firmware'


def test_conflict():
    r = analyze_device({'raw_metadata': {'IFD0:Make':'A', 'XMP-tiff:Make':'B',
        'IFD0:Model':'X1', 'XMP-tiff:Model':'X2'}})
    assert r['uploaded_file']['device_model']['value'] is None
    assert len(r['findings']) == 2


def test_case_spacing():
    r = analyze_device({'raw_metadata': {'IFD0:Make':'Test  Brand', 'XMP-tiff:Make':'test brand'}})
    assert r['uploaded_file']['manufacturer']['status'] == 'recorded_unverified'
    assert not r['findings']


def test_placeholder():
    r = analyze_device({'raw_metadata': {'IFD0:Make':'unknown', 'IFD0:Model':123}})
    assert r['uploaded_file']['manufacturer']['status'] == 'not_available'
    assert r['uploaded_file']['device_model']['status'] == 'not_available'


def test_software_roles():
    r = analyze_device({'raw_metadata': {'PDF:Creator':'Writer', 'PDF:Producer':'PDF engine'}})
    assert len(r['uploaded_file']['software_observations']) == 2
    assert not r['findings']


def test_pdf_history():
    r = analyze_device({'pdf_history': {'available': True, 'revisions': [
        {'revision':1,'metadata':{'producer':None}},
        {'revision':2,'metadata':{'producer':'pyHanko 0.37.0'}},
        {'revision':3,'metadata':{'producer':'pyHanko 0.37.0'}}]}})
    assert len(r['pdf_software_history']) == 1
    assert r['pdf_software_history'][0]['to_revision'] == 2


def test_embedded_isolation_and_groups():
    a = {'IFD0:Make':'A','IFD0:Model':'X1'}
    b = {'IFD0:Make':'A','IFD0:Model':'X2'}
    r = analyze_device({'embedded_image_analysis': {'available':True,'images':
        [image(5,a),image(6,a),image(7,b)]}})
    assert r['uploaded_file']['device_model']['value'] is None
    assert len(r['embedded_model_groups']) == 2
    assert r['embedded_model_groups'][0]['image_xrefs'] == [5,6]
    assert r['physical_device_count'] is None


def test_no_cross_namespace_pair():
    r = analyze_device({'raw_metadata': {'IFD0:Make':'A','XMP-tiff:Model':'X1'}})
    assert r['uploaded_file']['recorded_camera_pairs'] == []


def test_ambiguous_embedded_not_grouped():
    r = analyze_device({'embedded_image_analysis': {'available':True,'images': [image(5,
        {'IFD0:Make':'A','IFD0:Model':'X1','XMP-tiff:Model':'X2'})]}})
    assert r['embedded_model_groups'] == []


def test_dimensions_and_rotation():
    raw = {'ExifIFD:ExifImageWidth':500,'ExifIFD:ExifImageHeight':800}
    r = analyze_device({'raw_metadata':raw,'file_information':{'width':800,'height':500}})
    assert not r['findings']
    r = analyze_device({'raw_metadata':raw,'file_information':{'width':400,'height':250}})
    assert r['findings'][0]['type'] == 'recorded_dimension_difference'


def test_annotation_does_not_mutate():
    p = {'origin_information':{'device_model':{'value':'X1'}}}
    r = analyze_device({'raw_metadata':{'IFD0:Model':'X1','XMP-tiff:Model':'X2'}})
    updated = annotate_provenance_device(p,r)
    assert updated['origin_information']['device_model']['value'] is None
    assert p['origin_information']['device_model']['value'] == 'X1'
