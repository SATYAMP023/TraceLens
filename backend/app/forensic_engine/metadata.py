
import subprocess
import json
import hashlib
import shutil
from pathlib import Path
from app.forensic_engine.image_similarity import generate_image_hashes
from app.forensic_engine.pdf_analyzer import analyze_pdf
from app.forensic_engine.compression_analyzer import (
    analyze_compression
)
from app.forensic_engine.tamper_detector import (
    analyze_tampering
)
from app.forensic_engine.copy_move_detector import (
    analyze_copy_move
)
from app.forensic_engine.pdf_history import (
    analyze_pdf_history
)
from app.forensic_engine.pdf_embedded_images import (
    analyze_pdf_embedded_images
)
from app.forensic_engine.pdf_signatures import (
    analyze_pdf_signatures
)
from app.forensic_engine.provenance_engine import (
    build_provenance
)
from app.forensic_engine.timeline_analyzer import (
    build_advanced_timeline,
    annotate_origin_dates
)
from app.forensic_engine.location_analyzer import (
    analyze_location,
    annotate_provenance_location
)
from app.forensic_engine.device_analyzer import (
    analyze_device,
    annotate_provenance_device
)
from app.forensic_engine.c2pa_analyzer import (
    analyze_c2pa
)

def generate_hashes(file_path):
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    md5 = hashlib.md5(usedforsecurity=False)

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(8192), b""):
            sha256.update(chunk)
            sha512.update(chunk)
            md5.update(chunk)

    return {
        "sha256": sha256.hexdigest(),
        "sha512": sha512.hexdigest(),
        "md5": md5.hexdigest()
    }


def extract_metadata(file_path):
    executable = shutil.which("exiftool")

    if not executable:
        fallback = Path(r"D:\ExifTool\exiftool.exe")
        if fallback.is_file():
            executable = str(fallback)
        else:
            raise RuntimeError("ExifTool is not installed.")

    result = subprocess.run(
        [
            executable,
            "-json",
            "-G1",
            "-n",
            str(Path(file_path).resolve())
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False
    )

    if not result.stdout:
        raise ValueError("Metadata extraction failed.")

    records = json.loads(result.stdout)

    if not records:
        raise ValueError("No metadata found.")

    metadata = records[0]

    if result.returncode != 0 or metadata.get("ExifTool:Error"):
        raise ValueError("ExifTool could not parse the file.")

    # Remove temporary server filesystem information.
    metadata = {
        key: value
        for key, value in metadata.items()
        if key != "SourceFile"
        and not key.startswith("System:")
    }

    return metadata


def select_metadata(metadata, *keys):
    for key in keys:
        value = metadata.get(key)

        if value is not None and value != "":
            return {
                "value": value,
                "source": key,
                "status": "recorded_unverified"
            }

    return {
        "value": None,
        "source": None,
        "status": "not_available"
    }


def analyze_file(file_path):
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError("File does not exist.")

    metadata = extract_metadata(file_path)

    if metadata.get("File:FileType") == "PDF":

        signature_analysis = analyze_pdf_signatures(
            file_path
        )

    else:

        signature_analysis = {
            "available": False,
            "reason": "Not a PDF document."
        }

    if metadata.get("File:FileType") == "PDF":

        embedded_image_analysis = (
            analyze_pdf_embedded_images(
                file_path,
                extract_metadata
            )
        )

    else:

        embedded_image_analysis = {
            "available": False,
            "reason": "Not a PDF document."
        }

    if metadata.get("File:FileType") == "PDF":

        pdf_history = analyze_pdf_history(
            file_path
        )

    else:

        pdf_history = {
            "available": False,
            "reason": "Not a PDF document."
        }

    if metadata.get("File:FileType") == "PDF":

        pdf_analysis = analyze_pdf(file_path)

    else:

        pdf_analysis = {
            "available": False,
            "reason": "Not a PDF document."
        }

    if metadata.get("File:FileType") in {
        "JPEG", "PNG", "WEBP"
    }:

        copy_move_analysis = analyze_copy_move(
            file_path
        )

    else:

        copy_move_analysis = {
            "available": False,
            "reason": "Not a supported image."
        }

    if metadata.get("File:FileType") == "JPEG":

        tamper_analysis = analyze_tampering(
            file_path,
            metadata
        )

    else:

        tamper_analysis = {
            "available": False,
            "reason": (
                "ELA is currently supported "
                "for JPEG images only."
            )
        }

    if metadata.get("File:FileType") == "JPEG":

        compression_analysis = analyze_compression(
            file_path
        )

    else:

        compression_analysis = {
            "available": False,
            "reason": "Not a JPEG image."
        }

    file_type = metadata.get("File:FileType")

    if file_type in {"JPEG", "PNG", "WEBP"}:
        perceptual_hashes = generate_image_hashes(file_path)
    else:
        perceptual_hashes = {
            "available": False,
            "reason": "Not a supported image file."
        }

    latitude = metadata.get("Composite:GPSLatitude")
    longitude = metadata.get("Composite:GPSLongitude")

    gps_available = (
        latitude is not None and longitude is not None
    )

    analysis_result = {
        "file_information": {
            "filename": path.name,
            "file_size_bytes": path.stat().st_size,
            "file_type": metadata.get("File:FileType"),
            "mime_type": metadata.get("File:MIMEType"),
            "image_width": metadata.get("File:ImageWidth")
                or metadata.get("PNG:ImageWidth")
                or metadata.get("RIFF:ImageWidth"),
            "image_height": metadata.get("File:ImageHeight")
                or metadata.get("PNG:ImageHeight")
                or metadata.get("RIFF:ImageHeight"),
            "page_count": metadata.get("PDF:PageCount")
        },

        "device_information": {
            "manufacturer": select_metadata(
                metadata,
                "IFD0:Make",
                "XMP-tiff:Make"
            ),
            "device_model": select_metadata(
                metadata,
                "IFD0:Model",
                "XMP-tiff:Model"
            ),
            "software": select_metadata(
                metadata,
                "IFD0:Software",
                "XMP-xmp:CreatorTool",
                "PDF:Creator"
            ),
            "lens_model": select_metadata(
                metadata,
                "ExifIFD:LensModel"
            )
        },

        "date_information": {
            "capture_date": select_metadata(
                metadata,
                "ExifIFD:DateTimeOriginal",
                "XMP-exif:DateTimeOriginal"
            ),
            "creation_date": select_metadata(
                metadata,
                "ExifIFD:CreateDate",
                "PDF:CreateDate",
                "XMP-xmp:CreateDate"
            ),
            "modification_date": select_metadata(
                metadata,
                "IFD0:ModifyDate",
                "PDF:ModifyDate",
                "XMP-xmp:ModifyDate"
            ),
            "timezone_offset": select_metadata(
                metadata,
                "ExifIFD:OffsetTimeOriginal"
            )
        },

        "location_information": {
            "latitude": latitude,
            "longitude": longitude,
            "altitude": metadata.get(
                "Composite:GPSAltitude"
            ),
            "gps_available": gps_available,
            "status": (
                "recorded_unverified"
                if gps_available
                else "not_available"
            )
        },

        "camera_information": {
            "iso": metadata.get("ExifIFD:ISO"),
            "aperture": metadata.get("ExifIFD:FNumber"),
            "exposure_time": metadata.get(
                "ExifIFD:ExposureTime"
            ),
            "focal_length": metadata.get(
                "ExifIFD:FocalLength"
            ),
            "flash": metadata.get("ExifIFD:Flash"),
            "orientation": metadata.get("IFD0:Orientation")
        },

        "document_information": {
            "author": select_metadata(
                metadata,
                "PDF:Author",
                "XMP-dc:Creator"
            ),
            "title": select_metadata(
                metadata,
                "PDF:Title",
                "XMP-dc:Title"
            ),
            "creator": metadata.get("PDF:Creator"),
            "producer": metadata.get("PDF:Producer"),
            "pdf_version": metadata.get("PDF:PDFVersion"),
            "subject": metadata.get("PDF:Subject"),
            "keywords": metadata.get("PDF:Keywords")
        },

        "digital_fingerprint": generate_hashes(file_path),
        "perceptual_hashes": perceptual_hashes,
        "compression_analysis": compression_analysis,
        "tamper_analysis": tamper_analysis,
        "copy_move_analysis": copy_move_analysis,
        "pdf_analysis": pdf_analysis,
        "pdf_history": pdf_history,
        "embedded_image_analysis": embedded_image_analysis,
        "signature_analysis": signature_analysis,

        "sharing_history": {
            "status": "unknown",
            "number_of_devices": None,
            "previous_devices": [],
            "message": (
                "Complete sharing history cannot be "
                "determined from metadata alone."
            )
        },

        "raw_metadata": metadata
    }
    analysis_result["provenance"] = build_provenance(
        analysis_result
    )

    advanced_timeline = build_advanced_timeline(
        analysis_result
    )

    analysis_result["advanced_timeline"] = (
        advanced_timeline
    )

    analysis_result["provenance"] = annotate_origin_dates(
        analysis_result["provenance"],
        advanced_timeline
    )

    location_analysis = analyze_location(
        analysis_result
    )

    analysis_result["location_analysis"] = (
        location_analysis
    )

    analysis_result["provenance"] = (
        annotate_provenance_location(
            analysis_result["provenance"],
            location_analysis
        )
    )

    device_analysis = analyze_device(
        analysis_result
    )

    analysis_result["device_analysis"] = (
        device_analysis
    )

    analysis_result["provenance"] = (
        annotate_provenance_device(
            analysis_result["provenance"],
            device_analysis
        )
    )

    c2pa_analysis = analyze_c2pa(
        file_path,
        analysis_result["file_information"]["file_type"]
    )

    analysis_result["c2pa_analysis"] = c2pa_analysis

    analysis_result["provenance"]["content_credentials"] = {
        "status": c2pa_analysis["status"],
        "manifest_present": c2pa_analysis["manifest_present"],
        "validation_state": c2pa_analysis["validation_state"],
        "active_manifest": c2pa_analysis["active_manifest"],
        "manifest_count": c2pa_analysis["manifest_count"]
    }

    return analysis_result