"""TraceLens Phase 4.2: read-only timestamp evidence and revision comparisons."""
from datetime import datetime, timezone, timedelta
from itertools import combinations
import re

# Only compare tags with the same intended meaning, within the same scope.
TAGS = {
    "capture": ("ExifIFD:DateTimeOriginal", "XMP-exif:DateTimeOriginal"),
    "creation": ("ExifIFD:CreateDate", "XMP-xmp:CreateDate", "PDF:CreateDate"),
    "modification": ("IFD0:ModifyDate", "XMP-xmp:ModifyDate", "PDF:ModifyDate"),
}
OFFSETS = {
    "ExifIFD:DateTimeOriginal": "ExifIFD:OffsetTimeOriginal",
    "ExifIFD:CreateDate": "ExifIFD:OffsetTimeDigitized",
    "IFD0:ModifyDate": "ExifIFD:OffsetTime",
}
FIELDS = {"capture": "capture_date", "creation": "creation_date", "modification": "modification_date"}
FULL = re.compile(r"(\d{4})([-:])(\d{2})\2(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d{1,6})?(Z|[+-]\d{2}:?\d{2})?")
PDF = re.compile(r"D:(\d{14})(Z|[+-]\d{2}'\d{2}'?|[+-]\d{2}:?\d{2})?")


def offset_timezone(value):
    if value == "Z":
        return timezone.utc
    if not isinstance(value, str) or not re.fullmatch(r"[+-]\d{2}:?\d{2}", value):
        raise ValueError("Unsupported offset")
    digits = value[1:].replace(":", "")
    h, m = int(digits[:2]), int(digits[2:])
    if h >= 24 or m >= 60:
        raise ValueError("Invalid offset")
    return timezone((1 if value[0] == "+" else -1) * timedelta(hours=h, minutes=m))


def parse_time(value, separate_offset=None):
    result = {"time_status": "invalid_or_unsupported_timestamp", "utc_time": None,
              "local_time": None, "timezone_issue": None}
    if value is None or value == "":
        result["time_status"] = "not_available"
        return result
    if not isinstance(value, str):
        return result
    text = value.strip()
    if not text:
        result["time_status"] = "not_available"
        return result
    if re.fullmatch(r"(?i)null\d*", text) or text in {"0000:00:00 00:00:00", "0000-00-00T00:00:00"}:
        result["time_status"] = "invalid_timestamp"
        return result
    try:
        pdf = PDF.fullmatch(text)
        full = FULL.fullmatch(text)
        if pdf:
            digits, zone = pdf.groups()
            dt = datetime.strptime(digits, "%Y%m%d%H%M%S")
            zone = zone.replace("'", "") if zone else None
        elif full:
            y, _, mo, d, h, mi, s, fraction, zone = full.groups()
            dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s),
                          int((fraction[1:] if fraction else "").ljust(6, "0")))
        else:
            if re.fullmatch(r"D:\d{4}(?:\d{2}){0,4}", text) or re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
                result["time_status"] = "partial_timestamp_not_ordered"
            return result
        result["local_time"] = dt.isoformat()
        embedded = offset_timezone(zone) if zone else None
        separate = None
        if separate_offset is not None:
            try:
                separate = offset_timezone(separate_offset)
            except ValueError:
                result["timezone_issue"] = "invalid_separate_offset"
        if embedded is not None and separate is not None and embedded != separate:
            result["time_status"] = "conflicting_timezone_offsets"
            result["timezone_issue"] = "embedded_and_separate_offsets_disagree"
            return result
        tz = embedded if embedded is not None else separate
        if tz is None:
            result["time_status"] = "timezone_unknown"
        else:
            result["utc_time"] = dt.replace(tzinfo=tz).astimezone(timezone.utc).isoformat()
            result["time_status"] = "normalized_utc"
    except (ValueError, OverflowError):
        result["time_status"] = "invalid_timestamp"
    return result


def build_advanced_timeline(analysis):
    events, findings, revision_changes = [], [], []
    seen = set()

    def add(scope, kind, source, value, offset=None, offset_source=None):
        if value is None or value == "":
            return
        key = (scope, kind, source, str(value))
        if key in seen:
            return
        seen.add(key)
        parsed = parse_time(value, offset)
        event = {"scope": scope, "event": kind, "source": source,
                 "recorded_time": value, "offset_source": offset_source,
                 "recorded_offset": offset, "evidence_status": "recorded_unverified", **parsed}
        events.append(event)
        if parsed["time_status"] in {"invalid_timestamp", "invalid_or_unsupported_timestamp"}:
            findings.append({"type": "invalid_or_unsupported_timestamp", "scope": scope,
                             "source": source, "recorded_time": value})
        if parsed["timezone_issue"]:
            findings.append({"type": parsed["timezone_issue"], "scope": scope, "source": source})

    def collect(scope, raw, fields):
        for kind, sources in TAGS.items():
            for source in sources:
                if source not in raw:
                    continue
                tag = OFFSETS.get(source)
                offset = raw.get(tag) if tag else None
                add(scope, kind, source, raw[source], offset, tag if offset is not None else None)
            record = fields.get(FIELDS[kind]) or {}
            if isinstance(record, dict):
                source = record.get("source") or FIELDS[kind]
                if source in raw:
                    continue
                tag = OFFSETS.get(source)
                offset = raw.get(tag) if tag else None
                if tag == "ExifIFD:OffsetTimeOriginal" and offset is None:
                    fallback = fields.get("timezone_offset") or {}
                    if fallback.get("source") == tag:
                        offset = fallback.get("value")
                add(scope, kind, source, record.get("value"), offset, tag if offset is not None else None)

    collect("uploaded_file", analysis.get("raw_metadata", {}), analysis.get("date_information", {}))
    embedded = analysis.get("embedded_image_analysis", {})
    if embedded.get("available"):
        for image in embedded.get("images", []):
            if image.get("status") == "extracted":
                meta = image.get("image_metadata", {})
                collect(f"embedded_image_xref_{image.get('xref')}", meta.get("raw_metadata", {}), meta)
    history = analysis.get("pdf_history", {})
    previous = None
    if history.get("available"):
        for revision in history.get("revisions", []):
            number = revision.get("revision")
            meta = revision.get("metadata", {})
            scope = f"pdf_revision_{number}"
            for kind, tag in (("creation", "creationDate"), ("modification", "modDate")):
                add(scope, kind, f"pdf_history.metadata.{tag}", meta.get(tag))
            if previous is not None:
                before = previous.get("metadata", {})
                changes = {key: {"before": before.get(key), "after": meta.get(key)}
                           for key in ("author", "creator", "producer", "creationDate", "modDate")
                           if before.get(key) != meta.get(key)}
                revision_changes.append({"from_revision": previous.get("revision"),
                                         "to_revision": number, "recorded_field_changes": changes,
                                         "status": "parser_recovered_revision"})
            previous = revision
    signatures = analysis.get("signature_analysis", {})
    if signatures.get("available"):
        for sig in signatures.get("signatures", []):
            if sig.get("verification_status") == "evaluated":
                add(f"signature:{sig.get('field_name')}", "signer_reported_signing_time",
                    "signature_analysis.signer_reported_time", sig.get("signer_reported_time"))

    groups = {}
    for event in events:
        if event["utc_time"] is not None:
            groups.setdefault((event["scope"], event["event"]), []).append(event)
    for (scope, kind), group in groups.items():
        for a, b in combinations(group, 2):
            # Creation dates from EXIF (digitization) and PDF (document creation)
            # have different semantics. Avoid treating them as conflicting.
            if kind == "creation" and ((a["source"].startswith("PDF:")) != (b["source"].startswith("PDF:"))):
                continue
            if a["utc_time"] != b["utc_time"]:
                findings.append({"type": "timestamp_source_disagreement", "scope": scope,
                                 "event": kind, "sources": [a["source"], b["source"]],
                                 "utc_values": [a["utc_time"], b["utc_time"]],
                                 "status": "observed_metadata_difference"})
    for scope in {e["scope"] for e in events}:
        for created in groups.get((scope, "creation"), []):
            for modified in groups.get((scope, "modification"), []):
                if datetime.fromisoformat(modified["utc_time"]) < datetime.fromisoformat(created["utc_time"]):
                    findings.append({"type": "modification_precedes_creation", "scope": scope,
                                     "sources": [created["source"], modified["source"]],
                                     "status": "observed_metadata_difference"})
    ordered = sorted((e for e in events if e["utc_time"] is not None),
                     key=lambda e: datetime.fromisoformat(e["utc_time"]))
    unresolved = [e for e in events if e["utc_time"] is None]
    return {"available": True, "schema_version": "1.0", "utc_ordered_events": ordered,
            "unresolved_time_events": unresolved, "revision_field_changes": revision_changes,
            "findings": findings, "event_count": len(events),
            "limitations": ["Recorded times are not verified event times.",
                            "Missing timezones are not guessed; equal timestamps do not establish order.",
                            "Revision sequence does not establish transfer dates or devices.",
                            "Embedded image and signature scopes are distinct from the uploaded file.",
                            "Differences between recorded dates can be legitimate; no tampering verdict.",
                            "Only selected metadata sources and already recovered revisions are inspected."]}


def annotate_origin_dates(provenance, timeline):
    """Correct display status without discarding the raw metadata or claiming authenticity."""
    origin = provenance.get("origin_information", {})
    for event in timeline.get("unresolved_time_events", []):
        if event["scope"] != "uploaded_file":
            continue
        field = origin.get(FIELDS.get(event["event"], ""), {})
        if field.get("source") != event["source"] or field.get("value") != event["recorded_time"]:
            continue
        if event["time_status"] in {"invalid_timestamp", "invalid_or_unsupported_timestamp"}:
            field["status"] = event["time_status"]
    return provenance
