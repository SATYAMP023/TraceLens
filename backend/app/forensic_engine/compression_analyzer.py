
import hashlib
import json
import warnings

from pathlib import Path
from io import BytesIO
from functools import lru_cache
from statistics import mean

from PIL import Image, JpegImagePlugin


MAX_IMAGE_PIXELS = 40_000_000


SAMPLING_TYPES = {
    0: "4:4:4",
    1: "4:2:2",
    2: "4:2:0"
}


def normalize_tables(tables):

    return {
        str(key): [int(value) for value in table]
        for key, table in sorted(tables.items())
    }


@lru_cache(maxsize=1)
def generate_reference_tables():

    references = {}

    for mode in ["RGB", "L"]:

        references[mode] = {}

        for quality in range(1, 101):

            buffer = BytesIO()

            with Image.new(mode, (16, 16)) as image:

                image.save(
                    buffer,
                    format="JPEG",
                    quality=quality
                )

            buffer.seek(0)

            with Image.open(buffer) as encoded:

                references[mode][quality] = (
                    normalize_tables(
                        encoded.quantization
                    )
                )

    return references


def estimate_jpeg_quality(tables, mode):

    references = generate_reference_tables()

    if mode not in references or not tables:

        return {
            "estimated_quality": None,
            "status": "not_available",
            "matching_quality_values": []
        }

    matches = []

    for quality, reference in references[mode].items():

        if tables == reference:
            matches.append(quality)

    return {
        "estimated_quality": (
            matches[0]
            if len(matches) == 1
            else None
        ),

        "matching_quality_values": matches,

        "status": (
            "reference_table_match"
            if len(matches) == 1
            else "ambiguous"
            if matches
            else "no_reference_match"
        ),

        "method": (
            "Comparison against Pillow-generated "
            "JPEG quantization tables."
        ),

        "note": (
            "A matching quality setting is an "
            "encoding estimate, not proof of the "
            "original image quality or encoder."
        )
    }


def generate_quantization_fingerprint(tables):

    if not tables:
        return None

    serialized = json.dumps(
        tables,
        sort_keys=True,
        separators=(",", ":")
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def analyze_compression(file_path):

    try:

        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                Image.DecompressionBombWarning
            )

            with Image.open(file_path) as image:

                if image.format != "JPEG":

                    return {
                        "available": False,
                        "reason": (
                            "JPEG compression analysis "
                            "requires a JPEG image."
                        )
                    }

                width, height = image.size
                total_pixels = width * height

                if (
                    total_pixels == 0
                    or total_pixels > MAX_IMAGE_PIXELS
                ):

                    return {
                        "available": False,
                        "reason": "Unsupported image dimensions."
                    }

                file_size = Path(file_path).stat().st_size

                channels = len(image.getbands())

                estimated_raw_size = (
                    total_pixels * channels
                )

                bits_per_pixel = round(
                    file_size * 8 / total_pixels,
                    4
                )

                compression_ratio = (
                    round(
                        estimated_raw_size / file_size,
                        2
                    )
                    if file_size > 0
                    else None
                )

                sampling_code = (
                    JpegImagePlugin.get_sampling(image)
                )

                if image.mode == "L":
                    subsampling = "grayscale"

                else:
                    subsampling = SAMPLING_TYPES.get(
                        sampling_code,
                        "unknown"
                    )

                tables = normalize_tables(
                    getattr(image, "quantization", {})
                )

                table_statistics = {}

                for key, values in tables.items():

                    if not values:
                        continue

                    table_statistics[key] = {
                        "coefficient_count": len(values),
                        "minimum": min(values),
                        "maximum": max(values),
                        "mean": round(mean(values), 2)
                    }

                quality = estimate_jpeg_quality(
                    tables,
                    image.mode
                )

                return {

                    "available": True,

                    "format": image.format,

                    "color_mode": image.mode,

                    "width": width,

                    "height": height,

                    "total_pixels": total_pixels,

                    "megapixels": round(
                        total_pixels / 1_000_000,
                        4
                    ),

                    "file_size_bytes": file_size,

                    "estimated_raw_size_bytes":
                        estimated_raw_size,

                    "bits_per_pixel": bits_per_pixel,

                    "estimated_compression_ratio":
                        compression_ratio,

                    "chroma_subsampling": subsampling,

                    "progressive_encoding": bool(
                        image.info.get("progressive")
                        or image.info.get("progression")
                    ),

                    "jpeg_quality": quality,

                    "quantization_table_count":
                        len(tables),

                    "quantization_tables": tables,

                    "quantization_statistics":
                        table_statistics,

                    "quantization_fingerprint":
                        generate_quantization_fingerprint(
                            tables
                        ),

                    "icc_profile_present": bool(
                        image.info.get("icc_profile")
                    ),

                    "exif_present": bool(
                        image.info.get("exif")
                    ),

                    "assessment_type":
                        "jpeg_encoding_analysis"
                }

    except (
        OSError,
        ValueError,
        Image.DecompressionBombWarning,
        Image.DecompressionBombError
    ):

        return {
            "available": False,
            "reason": (
                "Unable to inspect JPEG compression safely."
            )
        }


def compare_compression(original, shared):

    if not (
        original.get("available")
        and shared.get("available")
    ):

        return {
            "available": False,
            "message": (
                "Compression comparison requires "
                "two supported JPEG images."
            )
        }

    findings = []

    original_fingerprint = original.get(
        "quantization_fingerprint"
    )

    shared_fingerprint = shared.get(
        "quantization_fingerprint"
    )

    quantization_changed = None

    if original_fingerprint and shared_fingerprint:

        quantization_changed = (
            original_fingerprint
            != shared_fingerprint
        )

    original_sampling = original.get(
        "chroma_subsampling"
    )

    shared_sampling = shared.get(
        "chroma_subsampling"
    )

    subsampling_changed = None

    if (
        original_sampling != "unknown"
        and shared_sampling != "unknown"
    ):

        subsampling_changed = (
            original_sampling != shared_sampling
        )

    original_quality = original[
        "jpeg_quality"
    ]["estimated_quality"]

    shared_quality = shared[
        "jpeg_quality"
    ]["estimated_quality"]

    quality_difference = None

    if (
        original_quality is not None
        and shared_quality is not None
    ):

        quality_difference = (
            shared_quality - original_quality
        )

    if quantization_changed:

        findings.append({
            "type": "quantization",
            "message": (
                "JPEG quantization tables differ."
            )
        })

    if subsampling_changed:

        findings.append({
            "type": "subsampling",
            "message": (
                f"Chroma subsampling changed from "
                f"{original_sampling} "
                f"to {shared_sampling}."
            )
        })

    if (
        quality_difference is not None
        and quality_difference < 0
    ):

        findings.append({
            "type": "quality",
            "message": (
                "The shared image matches a lower "
                "reference JPEG quality setting."
            )
        })

    if (
        original["progressive_encoding"]
        != shared["progressive_encoding"]
    ):

        findings.append({
            "type": "encoding",
            "message": (
                "Progressive encoding status changed."
            )
        })

    if (
        original["bits_per_pixel"]
        > shared["bits_per_pixel"]
    ):

        findings.append({
            "type": "compression",
            "message": (
                "Encoded bits per pixel decreased."
            )
        })

    return {

        "available": True,

        "quality_comparison": {

            "original_quality_estimate":
                original_quality,

            "shared_quality_estimate":
                shared_quality,

            "quality_difference":
                quality_difference
        },

        "subsampling_comparison": {

            "original": original_sampling,

            "shared": shared_sampling,

            "changed": subsampling_changed
        },

        "quantization_comparison": {

            "tables_changed":
                quantization_changed,

            "original_fingerprint":
                original_fingerprint,

            "shared_fingerprint":
                shared_fingerprint
        },

        "bits_per_pixel_comparison": {

            "original":
                original["bits_per_pixel"],

            "shared":
                shared["bits_per_pixel"],

            "difference": round(
                shared["bits_per_pixel"]
                - original["bits_per_pixel"],
                4
            )
        },

        "compression_ratio_comparison": {

            "original":
                original[
                    "estimated_compression_ratio"
                ],

            "shared":
                shared[
                    "estimated_compression_ratio"
                ]
        },

        "encoding_comparison": {

            "original_progressive":
                original["progressive_encoding"],

            "shared_progressive":
                shared["progressive_encoding"]
        },

        "reencoding_indicators": findings,

        "assessment": (
            "Encoding differences observed."
            if findings
            else "No assessed encoding differences found."
        ),

        "limitations": (
            "Encoding differences alone cannot prove "
            "tampering, identify the sharing application "
            "or determine the number of encoding events."
        )
    }
