"""TraceLens Phase 4.1: summarize evidence without inventing provenance.

Consumes the existing analyze_file() result; no file I/O or network access.
"""
from datetime import datetime, timezone, timedelta
import math
import re


EXIF_DATE = re.compile(
    r"^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(.*)$"
)
PDF_DATE = re.compile(
    r"^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(Z|[+-]\d{2}'?\d{2}'?)?$"
)
OFFSET = re.compile(r"^(Z|[+-]\d{2}:?\d{2})$")


def field(record):
    """Only copy recorded values; never label them authenticated."""
    if not isinstance(record, dict):
        record = {"value": record}
    value = record.get("value")
    return {
        "value": value,
        "source": record.get("source"),
        "status": "recorded_unverified" if value is not None and value != "" else "not_available",
    }


def parse_timestamp(value, separate_offset=None):
    """Return (datetime, parse status); partial dates are not guessed."""
    if not isinstance(value, str) or not value.strip():
        return None, "not_available"
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return None, "date_only_not_ordered"
    match = PDF_DATE.fullmatch(text)
    if match:
        y, m, d, h, minute, s, offset = match.groups()
        offset = (offset or "").replace("'", "")
        text = f"{y}-{m}-{d}T{h}:{minute}:{s}{offset}"
    else:
        match = EXIF_DATE.fullmatch(text)
        if match:
            y, m, d, h, minute, s, suffix = match.groups()
            text = f"{y}-{m}-{d}T{h}:{minute}:{s}{suffix}"
    try:
        if not re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", text):
            return None, "unsupported_or_partial_timestamp"
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None and separate_offset is not None:
            if not isinstance(separate_offset, str) or not OFFSET.fullmatch(separate_offset):
                return dt, "timezone_unknown"
            if separate_offset == "Z":
                tz = timezone.utc
            else:
                sign = -1 if separate_offset[0] == "-" else 1
                digits = separate_offset[1:].replace(":", "")
                hours, minutes = int(digits[:2]), int(digits[2:])
                if hours >= 24 or minutes >= 60:
                    return dt, "timezone_unknown"
                tz = timezone(sign * timedelta(hours=hours, minutes=minutes))
            dt = dt.replace(tzinfo=tz)
        if dt.tzinfo is None:
            return dt, "timezone_unknown"
        return dt.astimezone(timezone.utc), "normalized_utc"
    except (ValueError, OverflowError):
        return None, "unsupported_or_invalid_timestamp"


def location(record):
    lat, lon = record.get("latitude"), record.get("longitude")
    valid = (
        isinstance(lat, (int, float)) and not isinstance(lat, bool)
        and isinstance(lon, (int, float)) and not isinstance(lon, bool)
        and math.isfinite(lat) and math.isfinite(lon)
        and -90 <= lat <= 90 and -180 <= lon <= 180
    )
    return {
        "latitude": lat if valid else None,
        "longitude": lon if valid else None,
        "place_name": None,
        "status": "recorded_unverified" if valid else (
            "invalid_or_incomplete" if lat is not None or lon is not None else "not_available"
        ),
        "note": "Coordinates are file metadata, not proof of physical location. No reverse geocoding performed.",
    }


def build_provenance(analysis):
    info = analysis.get("file_information", {})
    devices = analysis.get("device_information", {})
    dates = analysis.get("date_information", {})
    document = analysis.get("document_information", {})
    gps = analysis.get("location_information", {})
    history = analysis.get("pdf_history", {})
    embedded = analysis.get("embedded_image_analysis", {})
    signatures = analysis.get("signature_analysis", {})
    duplicate = analysis.get("copy_move_analysis", {})

    origin = {
        "manufacturer": field(devices.get("manufacturer")),
        "device_model": field(devices.get("device_model")),
        "capture_date": field(dates.get("capture_date")),
        "creation_date": field(dates.get("creation_date")),
        "modification_date": field(dates.get("modification_date")),
        "recorded_software": field(devices.get("software")),
        "document_author": field(document.get("author")),
        "location": location(gps),
    }
    events, undated, findings, revisions, image_evidence = [], [], [], [], []

    def add_event(kind, scope, record, source_path, offset=None):
        record = field(record)
        if record["status"] == "not_available":
            return None
        dt, status = parse_timestamp(record["value"], offset)
        event = {
            "event": kind, "scope": scope,
            "recorded_time": record["value"],
            "source": record["source"] or source_path,
            "source_path": source_path,
            "evidence_status": "recorded_unverified",
            "time_status": status,
            "utc_time": dt.isoformat() if status == "normalized_utc" else None,
        }
        (events if status == "normalized_utc" else undated).append(event)
        return dt if status == "normalized_utc" else None

    # OffsetTimeOriginal belongs to DateTimeOriginal, not all timestamps.
    offset = field(dates.get("timezone_offset"))
    capture = origin["capture_date"]
    capture_offset = offset["value"] if (
        offset["source"] == "ExifIFD:OffsetTimeOriginal"
        and capture["source"] == "ExifIFD:DateTimeOriginal"
    ) else None
    add_event("capture", "uploaded_file", capture, "date_information.capture_date", capture_offset)
    created = add_event("creation", "uploaded_file", origin["creation_date"], "date_information.creation_date")
    modified = add_event("modification", "uploaded_file", origin["modification_date"], "date_information.modification_date")
    if created is not None and modified is not None and modified < created:
        findings.append({"type": "timestamp_inconsistency", "status": "observed_metadata_inconsistency",
                         "message": "Recorded modification time precedes recorded creation time in UTC. Metadata may be inaccurate."})

    for revision in history.get("revisions", []) if history.get("available") else []:
        number = revision.get("revision")
        meta = revision.get("metadata", {})
        revisions.append({
            "revision": number, "recorded_author": meta.get("author"),
            "recorded_creation_date": meta.get("creationDate"),
            "recorded_modification_date": meta.get("modDate"),
            "prefix_sha256": revision.get("prefix_sha256"),
            "page_count": revision.get("page_count"),
            "evidence_status": "parser_recovered_revision",
        })
    if len(revisions) > 1:
        findings.append({"type": "pdf_history", "status": "parser_reported",
                         "message": f"{len(revisions)} retained PDF revisions recovered; revision order does not establish dates or devices."})

    for image in embedded.get("images", []) if embedded.get("available") else []:
        if image.get("status") != "extracted":
            continue
        meta = image.get("image_metadata", {})
        xref = image.get("xref")
        item = {
            "xref": xref, "referenced_pages": image.get("referenced_pages", []),
            "manufacturer": field(meta.get("manufacturer")),
            "device_model": field(meta.get("device_model")),
            "capture_date": field(meta.get("capture_date")),
            "location": location(meta.get("location", {})),
            "extracted_sha256": image.get("extracted_sha256"),
            "scope": "embedded_image_only",
        }
        image_evidence.append(item)
        embedded_offset = field(meta.get("timezone_offset"))
        capture_offset = embedded_offset["value"] if (
            embedded_offset["source"] == "ExifIFD:OffsetTimeOriginal"
            and item["capture_date"]["source"] == "ExifIFD:DateTimeOriginal"
        ) else None
        add_event("capture", f"embedded_image_xref_{xref}", item["capture_date"],
                  f"embedded_image_analysis.images[xref={xref}].image_metadata.capture_date", capture_offset)

    sig_evidence = []
    for signature in signatures.get("signatures", []) if signatures.get("available") else []:
        raw_name = signature.get("field_name")

        name = (
            str(raw_name)
            if raw_name is not None
            else None
        )
        evaluated = signature.get("verification_status") == "evaluated"
        item = {"field_name": name, "verification_status": signature.get("verification_status")}
        for key in ("signed_digest_intact", "cryptographic_signature_valid", "certificate_trusted",
                    "coverage", "later_revision_present", "docmdp_ok", "assessment"):
            item[key] = signature.get(key) if evaluated else None
        sig_evidence.append(item)
        if not evaluated:
            continue
        add_event("signer_reported_signing_time", f"signature:{name}", signature.get("signer_reported_time"),
                  "signature_analysis.signatures.signer_reported_time")
        if item["signed_digest_intact"] is False or item["cryptographic_signature_valid"] is False:
            findings.append({"type": "signature_integrity_failure", "status": "cryptographic_check_failed",
                             "message": f"Signature {name}: signed digest or cryptographic signature check failed."})
        elif item["signed_digest_intact"] is True and item["cryptographic_signature_valid"] is True:
            findings.append({"type": "signature_integrity", "status": "cryptographic_check_passed",
                             "message": f"Signature {name}: digest and signature checks passed for covered content only."})
        if item["certificate_trusted"] is False:
            findings.append({"type": "certificate_trust", "status": "trust_not_established",
                             "message": f"Signature {name}: certificate trust not established under configured policy."})
        if item["later_revision_present"] is True:
            findings.append({"type": "post_signature_revision", "status": "parser_reported",
                             "message": f"Signature {name}: later document revision present."})
        if item["docmdp_ok"] is False:
            findings.append({"type": "signature_modification_policy", "status": "policy_check_failed",
                             "message": f"Signature {name}: document modification policy check failed."})

    if duplicate.get("assessment") == "possible_duplicate_regions":
        findings.append({"type": "possible_duplicate_regions", "status": "experimental_indicator",
                         "message": "Spatially consistent image feature matches found; natural repetition can also cause matches."})

    events.sort(key=lambda event: event["utc_time"])
    sha256 = analysis.get("digital_fingerprint", {}).get("sha256")
    return {
        "available": True,
        "schema_version": "1.0",
        "file_type": info.get("file_type"),
        "origin_information": origin,
        "file_integrity": {"sha256": sha256, "status": "computed_fingerprint" if sha256 else "not_available",
                           "note": "A fingerprint alone does not authenticate the source."},
        "timeline": {"utc_ordered_events": events, "unresolved_time_events": undated,
                     "pdf_revision_sequence": revisions,
                     "note": "Recorded timestamps are unverified; revision order is structural, not a dated transfer history."},
        "embedded_image_evidence": image_evidence,
        "signature_evidence": sig_evidence,
        "findings": findings,
        "sharing_history": {"status": "unknown", "number_of_devices": None, "previous_devices": [],
                            "sharing_platform": None, "note": "File evidence alone does not establish a complete transfer history."},
        "limitations": ["No missing origin metadata is guessed.",
                        "Embedded image origin is not attributed to the containing PDF.",
                        "No C2PA verification or external transfer logs are included in this phase.",
                        "No general authenticity or tampering verdict is issued."],
    }
