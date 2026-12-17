
import base64
import warnings

from io import BytesIO

import numpy as np

from PIL import Image, ImageChops, JpegImagePlugin


MAX_PIXELS = 12_000_000
ELA_QUALITY = 90
PREVIEW_GAIN = 8


def block_artifacts(image):

    gray = np.asarray(
        image.convert("L"),
        dtype=np.int16
    )

    if min(gray.shape) < 16:
        return {
            "available": False,
            "reason": "Image too small."
        }

    dx = np.abs(np.diff(gray, axis=1))
    dy = np.abs(np.diff(gray, axis=0))

    # Pixel differences across JPEG 8x8 block boundaries.
    bx = dx[:, 7::8]
    by = dy[7::8, :]

    boundary_sum = int(bx.sum()) + int(by.sum())

    boundary_count = bx.size + by.size

    total_sum = int(dx.sum()) + int(dy.sum())

    interior_count = (
        dx.size + dy.size - boundary_count
    )

    boundary_mean = (
        boundary_sum / boundary_count
    )

    interior_mean = (
        total_sum - boundary_sum
    ) / interior_count

    return {
        "available": True,

        "boundary_mean": round(
            boundary_mean, 4
        ),

        "interior_mean": round(
            interior_mean, 4
        ),

        "boundary_ratio": (
            round(
                boundary_mean / interior_mean,
                4
            )
            if interior_mean > 0
            else None
        )
    }


def metadata_checks(metadata, width, height):

    findings = []

    exif_width = metadata.get(
        "ExifIFD:ExifImageWidth"
    )

    exif_height = metadata.get(
        "ExifIFD:ExifImageHeight"
    )

    if (
        exif_width is not None
        and exif_height is not None
        and (exif_width, exif_height)
        != (width, height)
    ):

        findings.append({
            "type": "dimension_mismatch",
            "message": (
                "Recorded EXIF dimensions differ "
                "from stored JPEG dimensions."
            )
        })

    latitude = metadata.get(
        "Composite:GPSLatitude"
    )

    longitude = metadata.get(
        "Composite:GPSLongitude"
    )

    if (
        (latitude is None)
        != (longitude is None)
    ):

        findings.append({
            "type": "incomplete_gps",
            "message": (
                "Only one GPS coordinate is present."
            )
        })

    software = (
        metadata.get("IFD0:Software")
        or metadata.get("XMP-xmp:CreatorTool")
    )

    return {
        "recorded_software": software,
        "findings": findings
    }


def analyze_tampering(file_path, metadata):

    try:

        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                Image.DecompressionBombWarning
            )

            with Image.open(file_path) as source:

                if source.format != "JPEG":

                    return {
                        "available": False,
                        "reason": (
                            "JPEG required for this module."
                        )
                    }

                width, height = source.size

                if width * height > MAX_PIXELS:

                    return {
                        "available": False,
                        "reason": (
                            "Image exceeds 12 megapixel "
                            "analysis limit."
                        )
                    }

                sampling = (
                    JpegImagePlugin.get_sampling(
                        source
                    )
                )

                image = source.convert("RGB")

            # Recompress the image in memory.
            buffer = BytesIO()

            options = {
                "quality": ELA_QUALITY
            }

            # Preserve recognized chroma subsampling.
            if sampling in (0, 1, 2):
                options["subsampling"] = sampling

            image.save(
                buffer,
                format="JPEG",
                **options
            )

            buffer.seek(0)

            # Calculate absolute pixel differences.
            with Image.open(buffer) as recompressed:

                difference = ImageChops.difference(
                    image,
                    recompressed.convert("RGB")
                ).convert("L")

            residual = np.asarray(difference)

            # Calculate ELA statistics.
            ela = {

                "quality": ELA_QUALITY,

                "mean_error": round(
                    float(residual.mean()), 4
                ),

                "std_error": round(
                    float(residual.std()), 4
                ),

                "max_error": int(
                    residual.max()
                ),

                "p95_error": round(
                    float(
                        np.percentile(residual, 95)
                    ),
                    4
                ),

                "preview_gain": PREVIEW_GAIN,

                "sampling_code_used": options.get(
                    "subsampling"
                )
            }

            # Amplify residuals for visualization.
            preview = difference.point(
                lambda x: min(
                    255,
                    x * PREVIEW_GAIN
                )
            )

            # Limit preview size.
            preview.thumbnail((1024, 1024))

            output = BytesIO()

            preview.save(
                output,
                format="PNG"
            )

            ela["preview_base64"] = (
                base64.b64encode(
                    output.getvalue()
                ).decode("ascii")
            )

            return {

                "available": True,

                "assessment": "inconclusive",

                "ela": ela,

                "block_artifacts": block_artifacts(
                    image
                ),

                "metadata_consistency":
                    metadata_checks(
                        metadata,
                        width,
                        height
                    ),

                "limitations": (
                    "Residuals and block boundaries "
                    "are affected by ordinary image "
                    "content and compression. "
                    "No tampering verdict can be inferred."
                )
            }

    except (
        OSError,
        ValueError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning
    ):

        return {
            "available": False,
            "reason": (
                "Unable to decode or analyze JPEG safely."
            )
        }
