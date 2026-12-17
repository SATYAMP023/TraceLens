"""TraceLens: bounded, read-only embedded image inspection for local development."""
import hashlib
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

import pymupdf

MAX_PAGES = 100
MAX_OBJECTS = 20
MAX_PIXELS = 12_000_000
MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 30 * 1024 * 1024
MAX_FILE_BYTES = 20 * 1024 * 1024
TIME_BUDGET = 30  # checked between objects; not a hard parser timeout


def _field(metadata, *keys):
    for key in keys:
        value = metadata.get(key)
        if value is not None and value != "":
            return {"value": value, "source": key,
                    "status": "recorded_unverified"}
    return {"value": None, "source": None, "status": "not_available"}


def _summarize(metadata):
    lat = metadata.get("Composite:GPSLatitude")
    lon = metadata.get("Composite:GPSLongitude")
    valid = (isinstance(lat, (int, float)) and isinstance(lon, (int, float))
             and -90 <= lat <= 90 and -180 <= lon <= 180)
    return {
        "manufacturer": _field(metadata, "IFD0:Make", "XMP-tiff:Make"),
        "device_model": _field(metadata, "IFD0:Model", "XMP-tiff:Model"),
        "capture_date": _field(metadata, "ExifIFD:DateTimeOriginal", "XMP-exif:DateTimeOriginal"),
        "creation_date": _field(metadata, "ExifIFD:CreateDate", "XMP-xmp:CreateDate"),
        "modification_date": _field(metadata, "IFD0:ModifyDate", "XMP-xmp:ModifyDate"),
        "software": _field(metadata, "IFD0:Software", "XMP-xmp:CreatorTool"),
        "timezone_offset": _field(metadata, "ExifIFD:OffsetTimeOriginal"),
        "location": {"latitude": lat if valid else None,
                     "longitude": lon if valid else None,
                     "gps_available": valid,
                     "status": "recorded_unverified" if valid else "not_available"},
        "chroma_subsampling": metadata.get("File:YCbCrSubSampling"),
        "raw_metadata": {k: v for k, v in metadata.items()
                         if k != "SourceFile" and not k.startswith("System:")},
    }


def analyze_pdf_embedded_images(file_path, metadata_extractor):
    """Pass the existing metadata.extract_metadata function as metadata_extractor."""
    started = monotonic()
    try:
        if Path(file_path).stat().st_size > MAX_FILE_BYTES:
            return {"available": False, "reason": "PDF exceeds size limit."}
        with pymupdf.open(file_path) as doc:
            if not doc.is_pdf or doc.needs_pass or doc.is_encrypted:
                return {"available": False, "reason": "Unsupported or locked PDF."}
            if doc.is_repaired or doc.xref_get_key(-1, "Encrypt")[0] != "null":
                return {"available": False, "reason": "Repaired or encrypted PDF not inspected."}
            objects = {}
            masks = set()
            limited = False
            pages_scanned = 0
            for index in range(min(doc.page_count, MAX_PAGES)):
                if monotonic() - started >= TIME_BUDGET:
                    limited = True
                    break
                for item in doc[index].get_images(full=True):
                    xref, mask, width, height = item[:4]
                    if mask > 0:
                        masks.add(mask)
                    if xref <= 0:
                        continue
                    if xref not in objects:
                        if len(objects) >= MAX_OBJECTS:
                            limited = True
                            continue
                        objects[xref] = {"xref": xref, "width": width,
                                         "height": height, "referenced_pages": [],
                                         "soft_mask_xref": mask or None}
                    pages = objects[xref]["referenced_pages"]
                    if not pages or pages[-1] != index + 1:
                        pages.append(index + 1)
                pages_scanned += 1
            results = []
            total_bytes = 0
            with TemporaryDirectory(prefix="tracelens_pdf_images_") as temp:
                for xref, info in objects.items():
                    if xref in masks or doc.xref_get_key(xref, "ImageMask")[1] == "true":
                        results.append({**info, "status": "skipped_mask"})
                        continue
                    if monotonic() - started >= TIME_BUDGET:
                        limited = True
                        break
                    if not 0 < info["width"] * info["height"] <= MAX_PIXELS:
                        results.append({**info, "status": "skipped_pixel_limit"})
                        continue
                    try:
                        filter_name = doc.xref_get_key(xref, "Filter")[1]
                        length_kind, length_value = doc.xref_get_key(xref, "Length")
                        if length_kind == "int" and int(length_value) > MAX_IMAGE_BYTES:
                            results.append({**info, "status": "skipped_byte_limit"})
                            continue
                        payload = None
                        method = "parser_extracted_image"
                        ext = None
                        if filter_name == "/DCTDecode" or filter_name.replace(" ", "") == "[/DCTDecode]":
                            raw = doc.xref_stream_raw(xref)
                            if raw and raw.startswith(b"\xff\xd8\xff"):
                                payload, ext = raw, "jpg"
                                method = "raw_jpeg_stream"
                        if payload is None:
                            extracted = doc.extract_image(xref)
                            if extracted:
                                payload = extracted.get("image")
                                ext = extracted.get("ext", "").lower()
                        if not payload or ext not in {"jpg", "jpeg", "png", "webp", "tif", "tiff", "jp2", "bmp", "jpx"}:
                            results.append({**info, "status": "unsupported_extraction"})
                            continue
                        if len(payload) > MAX_IMAGE_BYTES or total_bytes + len(payload) > MAX_TOTAL_BYTES:
                            results.append({**info, "status": "skipped_byte_limit"})
                            limited = True
                            continue
                        total_bytes += len(payload)
                        row = {**info, "status": "extracted", "pdf_filter": filter_name,
                               "extraction_method": method, "format": ext,
                               "extracted_size_bytes": len(payload),
                               "extracted_sha256": hashlib.sha256(payload).hexdigest()}
                        path = Path(temp) / f"image_{xref}.{ext}"
                        try:
                            path.write_bytes(payload)
                            metadata = metadata_extractor(str(path))
                            row["metadata_status"] = "extracted_unverified"
                            row["image_metadata"] = _summarize(metadata)
                        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                            row["metadata_status"] = "extraction_failed"
                            row["image_metadata"] = None
                        finally:
                            path.unlink(missing_ok=True)
                        results.append(row)
                    except (RuntimeError, ValueError, OSError):
                        results.append({**info, "status": "extraction_failed"})
            return {
                "available": True, "pages_scanned": pages_scanned,
                "page_count": doc.page_count,
                "unique_image_objects_listed": len(objects),
                "images_extracted": sum(r["status"] == "extracted" for r in results),
                "metadata_success_count": sum(r.get("metadata_status") == "extracted_unverified" for r in results),
                "scan_limited": limited or pages_scanned < doc.page_count or any(r["status"].startswith("skipped_") and r["status"] != "skipped_mask" for r in results),
                "images": results,
                "limitations": [
                    "Current page resource references only; unused resources may appear and inline images may be missed.",
                    "Raw JPEG stream hashes describe embedded bytes, not necessarily the original camera file.",
                    "Parser-extracted images may be reconstructed and may not retain original metadata.",
                    "Embedded metadata is unverified and does not establish PDF author, location, device or sharing history.",
                    "Resource limits are best effort; production requires process isolation and hard time/memory limits."
                ]}
    except (RuntimeError, ValueError, OSError):
        return {"available": False, "reason": "Unable to inspect PDF embedded images."}
