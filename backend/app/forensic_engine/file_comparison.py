from app.forensic_engine.compression_analyzer import (
    compare_compression
)

from app.forensic_engine.image_similarity import (
    compare_image_similarity
)

def compare_metadata(original_metadata, shared_metadata):

    original_keys = set(original_metadata.keys())
    shared_keys = set(shared_metadata.keys())

    removed_keys = sorted(original_keys - shared_keys)
    added_keys = sorted(shared_keys - original_keys)

    removed = {
        key: original_metadata[key]
        for key in removed_keys
    }

    added = {
        key: shared_metadata[key]
        for key in added_keys
    }

    modified = {}

    for key in sorted(original_keys & shared_keys):
        if original_metadata[key] != shared_metadata[key]:
            modified[key] = {
                "original": original_metadata[key],
                "shared": shared_metadata[key]
            }

    unchanged = [
        key
        for key in sorted(original_keys & shared_keys)
        if original_metadata[key] == shared_metadata[key]
    ]

    return {
        "original_metadata_count": len(original_keys),
        "shared_metadata_count": len(shared_keys),
        "removed_count": len(removed),
        "added_count": len(added),
        "modified_count": len(modified),
        "unchanged_count": len(unchanged),
        "removed_metadata": removed,
        "added_metadata": added,
        "modified_metadata": modified
    }


def summarize_tamper_analysis(analysis):

    if not analysis.get("available"):

        return {
            "available": False,
            "reason": analysis.get(
                "reason",
                "Analysis unavailable."
            )
        }

    ela = analysis.get("ela", {})

    return {

        "available": True,

        "mean_error": ela.get(
            "mean_error"
        ),

        "std_error": ela.get(
            "std_error"
        ),

        "max_error": ela.get(
            "max_error"
        ),

        "p95_error": ela.get(
            "p95_error"
        ),

        "block_artifacts": analysis.get(
            "block_artifacts"
        ),

        "metadata_consistency": analysis.get(
            "metadata_consistency"
        ),

        "assessment": analysis.get(
            "assessment"
        )
    }


def compare_pdf_structure(original, shared):

    if not (
        original.get("available")
        and shared.get("available")
    ):

        return {
            "available": False,
            "reason": (
                "Two analyzed PDF documents required."
            )
        }

    original_doc = original["document_information"]
    shared_doc = shared["document_information"]

    changed_fields = {}

    for key in original_doc:

        if original_doc[key] != shared_doc.get(key):

            changed_fields[key] = {

                "original": original_doc[key],

                "shared": shared_doc.get(key)
            }

    return {

        "available": True,

        "original_page_count":
            original_doc["page_count"],

        "shared_page_count":
            shared_doc["page_count"],

        "page_count_changed": (
            original_doc["page_count"]
            != shared_doc["page_count"]
        ),

        "changed_document_fields":
            changed_fields,

        "original_revision_analysis":
            original["revision_analysis"],

        "shared_revision_analysis":
            shared["revision_analysis"],

        "original_structure":
            original["structure"],

        "shared_structure":
            shared["structure"],

        "original_signatures":
            original["signatures"],

        "shared_signatures":
            shared["signatures"],

        "original_attachments":
            original["attachments"],

        "shared_attachments":
            shared["attachments"],

        "limitations": (
            "Structural differences do not prove "
            "malicious editing or common document origin."
        )
    }


def compare_embedded_images(original, shared):

    if not (
        original.get("available")
        and shared.get("available")
    ):
        return {
            "available": False,
            "reason": "Two analyzed PDFs required."
        }

    original_images = {
        image["extracted_sha256"]
        for image in original.get("images", [])
        if image.get("extracted_sha256")
    }

    shared_images = {
        image["extracted_sha256"]
        for image in shared.get("images", [])
        if image.get("extracted_sha256")
    }

    matched = original_images & shared_images

    original_only = original_images - shared_images

    shared_only = shared_images - original_images

    return {

        "available": True,

        "original_images_extracted":
            original.get("images_extracted", 0),

        "shared_images_extracted":
            shared.get("images_extracted", 0),

        "matching_fingerprint_count":
            len(matched),

        "original_only_fingerprint_count":
            len(original_only),

        "shared_only_fingerprint_count":
            len(shared_only),

        "matching_fingerprints":
            sorted(matched),

        "original_only_fingerprints":
            sorted(original_only),

        "shared_only_fingerprints":
            sorted(shared_only),

        "scan_limited": bool(
            original.get("scan_limited")
            or shared.get("scan_limited")
        ),

        "limitations": (
            "Different extracted fingerprints may "
            "result from replacement, reconstruction "
            "or re-encoding. Unmatched fingerprints "
            "do not prove that images were removed "
            "or added."
        )
    }


def compare_files(original, shared):

    original_info = original["file_information"]
    shared_info = shared["file_information"]

    original_hash = original[
        "digital_fingerprint"
    ]["sha256"]

    shared_hash = shared[
        "digital_fingerprint"
    ]["sha256"]

    identical = original_hash == shared_hash

    original_size = original_info["file_size_bytes"]
    shared_size = shared_info["file_size_bytes"]

    size_difference = shared_size - original_size

    size_reduction = (
        round(
            (original_size - shared_size)
            / original_size * 100,
            2
        )
        if original_size > 0
        else None
    )

    original_metadata = {
        key: value
        for key, value in original["raw_metadata"].items()
        if not key.startswith(
            ("ExifTool:", "System:")
        )
    }

    shared_metadata = {
        key: value
        for key, value in shared["raw_metadata"].items()
        if not key.startswith(
            ("ExifTool:", "System:")
        )
    }

    metadata_result = compare_metadata(
        original_metadata,
        shared_metadata
    )

    original_gps = original[
        "location_information"
    ]["gps_available"]

    shared_gps = shared[
        "location_information"
    ]["gps_available"]

    original_device = original[
        "device_information"
    ]["device_model"]["value"]

    shared_device = shared[
        "device_information"
    ]["device_model"]["value"]

    original_date = original[
        "date_information"
    ]["capture_date"]["value"]

    shared_date = shared[
        "date_information"
    ]["capture_date"]["value"]

    original_resolution = [
        original_info["image_width"],
        original_info["image_height"]
    ]

    shared_resolution = [
        shared_info["image_width"],
        shared_info["image_height"]
    ]

    resolution_changed = None

    if (
        all(v is not None for v in original_resolution)
        and all(v is not None for v in shared_resolution)
    ):
        resolution_changed = (
            original_resolution != shared_resolution
        )

    findings = []

    signature_comparison = {

        "original": original.get(
            "signature_analysis", {}
        ),

        "shared": shared.get(
            "signature_analysis", {}
        )
    }

    for label, analysis in signature_comparison.items():

        if not analysis.get("available"):
            continue

        for signature in analysis.get("signatures", []):

            if (
                signature.get("verification_status")
                != "evaluated"
            ):
                continue

            if (
                signature.get("signed_digest_intact")
                is False
            ):

                findings.append({

                    "type": "signature_integrity",

                    "file": label,

                    "message": (
                        "Signed document digest "
                        "verification failed."
                    )
                })

            if (
                signature.get("cryptographic_signature_valid")
                is False
            ):

                findings.append({

                    "type": "signature_validation",

                    "file": label,

                    "message": (
                        "Cryptographic signature "
                        "validation failed."
                    )
                })

            if signature.get("later_revision_present"):

                findings.append({

                    "type": "post_signature_revision",

                    "file": label,

                    "message": (
                        "Document contains a revision "
                        "after the signed revision."
                    )
                })


    embedded_image_comparison = (
        compare_embedded_images(
            original.get("embedded_image_analysis", {}),
            shared.get("embedded_image_analysis", {})
        )
    )


    pdf_history_comparison = {

        "original": original.get(
            "pdf_history", {}
        ),

        "shared": shared.get(
            "pdf_history", {}
        )
    }

    for label, history in pdf_history_comparison.items():

        if history.get("available"):

            versions = history.get(
                "versions_recovered", 0
            )

            if versions > 1:

                findings.append({

                    "type": "pdf_revision_history",

                    "file": label,

                    "message": (
                        f"{versions} retained PDF "
                        "versions were recovered."
                    )
                })


    pdf_comparison = compare_pdf_structure(
        original.get("pdf_analysis", {}),
        shared.get("pdf_analysis", {})
    )

    if pdf_comparison.get("available"):

        if pdf_comparison["page_count_changed"]:

            findings.append({
                "type": "pdf_structure",
                "message": "PDF page count has changed."
            })

        if pdf_comparison["changed_document_fields"]:

            findings.append({
                "type": "pdf_metadata",
                "message": (
                    "PDF document properties have changed."
                )
            })

    copy_move_comparison = {

        "original": original.get(
            "copy_move_analysis", {}
        ),

        "shared": shared.get(
            "copy_move_analysis", {}
        )
    }

    for label, analysis in copy_move_comparison.items():

        if (
            analysis.get("assessment")
            == "possible_duplicate_regions"
        ):

            findings.append({
                "type": "copy_move_indicator",
                "file": label,
                "message": (
                    "Spatially consistent matching "
                    "features found in separate "
                    "image regions."
                )
            })

    tamper_comparison = {

       "original": summarize_tamper_analysis(
            original.get("tamper_analysis", {})
        ),

        "shared": summarize_tamper_analysis(
            shared.get("tamper_analysis", {})
        ),

        "limitations": (
            "ELA statistics from images with different "
            "resolutions and compression settings "
            "cannot be directly interpreted as "
            "relative tampering likelihood."
        )
    }

    compression_comparison = compare_compression(
        original.get("compression_analysis", {}),
        shared.get("compression_analysis", {})
    )

    if compression_comparison.get("available"):

        findings.extend(
            compression_comparison.get(
                "reencoding_indicators",
                []
            )
        )

    visual_similarity = compare_image_similarity(
        original.get("perceptual_hashes", {}),
        shared.get("perceptual_hashes", {})
    )

    if visual_similarity.get("available"):

        score = visual_similarity[
            "overall_similarity_percentage"
        ]

        findings.append({
            "type": "visual_similarity",
            "message": (
                f"Average perceptual hash similarity "
                f"is {score}%."
            )
        })

    if identical:
        findings.append({
            "type": "integrity",
            "message": "SHA-256 fingerprints match."
        })

    else:
        findings.append({
            "type": "integrity",
            "message": (
                "Files have different SHA-256 fingerprints."
            )
        })

    if original_gps and not shared_gps:
        findings.append({
            "type": "location",
            "message": (
                "GPS information is missing from "
                "the shared copy."
            )
        })

    if original_device and not shared_device:
        findings.append({
            "type": "device",
            "message": (
                "Device model information is missing "
                "from the shared copy."
            )
        })

    if original_date and not shared_date:
        findings.append({
            "type": "timestamp",
            "message": (
                "Original capture timestamp is missing "
                "from the shared copy."
            )
        })

    if resolution_changed:
        findings.append({
            "type": "resolution",
            "message": "Image resolution has changed."
        })

    if shared_size < original_size:
        findings.append({
            "type": "file_size",
            "message": (
                "The shared copy has a smaller file size. "
                "This may result from compression, resizing, "
                "metadata removal or other changes."
            )
        })

    if metadata_result["removed_count"] > 0:
        findings.append({
            "type": "metadata",
            "message": (
                f"{metadata_result['removed_count']} "
                "metadata fields are absent in the shared copy."
            )
        })

    return {
        "original_filename": original_info["filename"],
        "shared_filename": shared_info["filename"],

        "integrity_analysis": {
            "identical_files": identical,
            "original_sha256": original_hash,
            "shared_sha256": shared_hash,
            "status": (
                "identical"
                if identical
                else "different"
            )
        },

        "file_size_analysis": {
            "original_size_bytes": original_size,
            "shared_size_bytes": shared_size,
            "size_difference_bytes": size_difference,
            "size_reduction_percentage": size_reduction
        },

        "resolution_analysis": {
            "original_resolution": original_resolution,
            "shared_resolution": shared_resolution,
            "resolution_changed": resolution_changed
        },

        "device_analysis": {
            "original_device": original_device,
            "shared_device": shared_device,
            "device_information_lost": bool(
                original_device and not shared_device
            )
        },

        "date_analysis": {
            "original_capture_date": original_date,
            "shared_capture_date": shared_date,
            "capture_date_lost": bool(
                original_date and not shared_date
            )
        },

        "location_analysis": {
            "original_gps_available": original_gps,
            "shared_gps_available": shared_gps,
            "gps_information_lost": (
                original_gps and not shared_gps
            )
        },

        "metadata_analysis": metadata_result,
        "visual_similarity": visual_similarity,
        "compression_comparison": compression_comparison,
        "tamper_comparison": tamper_comparison,
        "copy_move_comparison": copy_move_comparison,
        "pdf_comparison": pdf_comparison,
        "pdf_history_comparison": pdf_history_comparison,
        "embedded_image_comparison": embedded_image_comparison,
        "signature_comparison": signature_comparison,

        "forensic_findings": findings,

        "sharing_history": {
            "sharing_platform": None,
            "number_of_devices": None,
            "status": "unknown",
            "message": (
                "Differences can be observed, but the exact "
                "sharing platform and device history cannot "
                "be established from these differences alone."
            )
        }
    }
