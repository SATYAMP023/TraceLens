"""TraceLens Phase 4.1 unit tests. Save under backend/tests/ and run pytest."""
from app.forensic_engine.provenance_engine import build_provenance, parse_timestamp


def record(value, source):
    return {"value": value, "source": source, "status": "recorded_unverified"}


def test_missing_metadata_stays_unknown():
    result = build_provenance({"file_information": {"file_type": "JPEG"}})
    assert result["origin_information"]["device_model"]["value"] is None
    assert result["origin_information"]["location"]["status"] == "not_available"
    assert result["sharing_history"]["number_of_devices"] is None
    assert result["timeline"]["utc_ordered_events"] == []


def test_timezone_only_applied_to_capture():
    result = build_provenance({"date_information": {
        "capture_date": record("2026:01:15 10:30:00", "ExifIFD:DateTimeOriginal"),
        "creation_date": record("2026:01:15 10:31:00", "ExifIFD:CreateDate"),
        "timezone_offset": record("+05:30", "ExifIFD:OffsetTimeOriginal"),
    }})
    timeline = result["timeline"]
    assert timeline["utc_ordered_events"][0]["utc_time"] == "2026-01-15T05:00:00+00:00"
    assert timeline["unresolved_time_events"][0]["event"] == "creation"


def test_pdf_history_and_image_origin_remain_separate():
    result = build_provenance({
        "file_information": {"file_type": "PDF"},
        "pdf_history": {"available": True, "revisions": [
            {"revision": 1, "metadata": {"author": "A"}},
            {"revision": 2, "metadata": {"author": "B"}},
        ]},
        "embedded_image_analysis": {"available": True, "images": [{
            "xref": 5, "status": "extracted", "referenced_pages": [1, 2],
            "image_metadata": {"device_model": record("Synthetic Camera X1", "IFD0:Model"),
                               "capture_date": record("2026:01:15 10:30:00", "ExifIFD:DateTimeOriginal")},
        }]},
    })
    assert result["origin_information"]["device_model"]["value"] is None
    assert result["embedded_image_evidence"][0]["device_model"]["value"] == "Synthetic Camera X1"
    assert [r["recorded_author"] for r in result["timeline"]["pdf_revision_sequence"]] == ["A", "B"]
    assert result["timeline"]["unresolved_time_events"][0]["scope"] == "embedded_image_xref_5"
    assert result["sharing_history"]["number_of_devices"] is None


def test_digest_failure_is_not_hidden_by_valid_signature():
    result = build_provenance({"signature_analysis": {"available": True, "signatures": [{
        "field_name": "Test", "verification_status": "evaluated", "signed_digest_intact": False,
        "cryptographic_signature_valid": True, "certificate_trusted": False,
        "docmdp_ok": True,
    }]}})
    types = {f["type"] for f in result["findings"]}
    assert "signature_integrity_failure" in types
    assert "signature_integrity" not in types
    assert "certificate_trust" in types


def test_later_revision_and_policy_failure_remain_visible():
    result = build_provenance({"signature_analysis": {"available": True, "signatures": [{
        "field_name": "Test", "verification_status": "evaluated", "signed_digest_intact": True,
        "cryptographic_signature_valid": True, "certificate_trusted": False,
        "coverage": "ENTIRE_REVISION", "later_revision_present": True, "docmdp_ok": False,
    }]}})
    types = {f["type"] for f in result["findings"]}
    assert {"signature_integrity", "post_signature_revision", "signature_modification_policy", "certificate_trust"} <= types


def test_timestamp_formats_and_invalid_gps():
    assert parse_timestamp("D:20260115103000+05'30'")[0].isoformat() == "2026-01-15T05:00:00+00:00"
    assert parse_timestamp("2026-01-15")[0] is None
    assert parse_timestamp("2026:99:15 10:30:00")[0] is None
    assert build_provenance({"location_information": {"latitude": 999, "longitude": 77}})["origin_information"]["location"]["status"] == "invalid_or_incomplete"


def test_timestamp_inconsistency_requires_comparable_times():
    result = build_provenance({"date_information": {
        "creation_date": record("2026-01-16T10:30:00+00:00", "PDF:CreateDate"),
        "modification_date": record("2026-01-15T10:30:00+00:00", "PDF:ModifyDate"),
    }})
    assert any(f["type"] == "timestamp_inconsistency" for f in result["findings"])
