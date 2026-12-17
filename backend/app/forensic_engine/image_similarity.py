
import warnings

from PIL import Image, ImageOps
import imagehash


HASH_SIZE = 8
MAX_IMAGE_PIXELS = 40_000_000

SUPPORTED_FORMATS = {
    "JPEG",
    "PNG",
    "WEBP"
}


def generate_image_hashes(file_path):

    try:
        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                Image.DecompressionBombWarning
            )

            with Image.open(file_path) as source:

                if source.format not in SUPPORTED_FORMATS:
                    return {
                        "available": False,
                        "reason": "Unsupported image format."
                    }

                if (
                    source.width * source.height
                    > MAX_IMAGE_PIXELS
                ):
                    return {
                        "available": False,
                        "reason": "Image dimensions exceed limit."
                    }

                if getattr(source, "n_frames", 1) > 1:
                    return {
                        "available": False,
                        "reason": "Animated images are not supported."
                    }

                image = ImageOps.exif_transpose(source)

                # Normalize transparency against white.
                rgba = image.convert("RGBA")

                background = Image.new(
                    "RGBA",
                    rgba.size,
                    "white"
                )

                image = Image.alpha_composite(
                    background,
                    rgba
                ).convert("RGB")

                return {
                    "available": True,

                    "hash_size": HASH_SIZE,
                    "hash_bits": HASH_SIZE ** 2,

                    "algorithm_version": "1.0",

                    "phash": str(
                        imagehash.phash(
                            image,
                            hash_size=HASH_SIZE
                        )
                    ),

                    "dhash": str(
                        imagehash.dhash(
                            image,
                            hash_size=HASH_SIZE
                        )
                    ),

                    "ahash": str(
                        imagehash.average_hash(
                            image,
                            hash_size=HASH_SIZE
                        )
                    ),

                    "whash": str(
                        imagehash.whash(
                            image,
                            hash_size=HASH_SIZE
                        )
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
            "reason": "Unable to process image safely."
        }


def compare_hashes(first_hash, second_hash):

    first = imagehash.hex_to_hash(first_hash)
    second = imagehash.hex_to_hash(second_hash)

    distance = int(first - second)

    total_bits = int(first.hash.size)

    similarity = round(
        (1 - distance / total_bits) * 100,
        2
    )

    return {
        "hamming_distance": distance,
        "total_bits": total_bits,
        "hash_similarity_percentage": similarity
    }


def compare_image_similarity(original, shared):

    if not (
        original.get("available")
        and shared.get("available")
    ):
        return {
            "available": False,
            "message": (
                "Visual comparison requires "
                "two supported images."
            )
        }

    if (
        original.get("hash_size")
        != shared.get("hash_size")
        or original.get("algorithm_version")
        != shared.get("algorithm_version")
    ):
        return {
            "available": False,
            "message": "Incompatible image hashes."
        }

    results = {}

    for algorithm in [
        "phash",
        "dhash",
        "ahash",
        "whash"
    ]:

        results[algorithm] = compare_hashes(
            original[algorithm],
            shared[algorithm]
        )

    overall_similarity = round(
        sum(
            item["hash_similarity_percentage"]
            for item in results.values()
        ) / len(results),
        2
    )

    if overall_similarity >= 95:
        classification = "very_high_similarity"

    elif overall_similarity >= 85:
        classification = "high_similarity"

    elif overall_similarity >= 70:
        classification = "moderate_similarity"

    else:
        classification = "low_similarity"

    return {
        "available": True,

        "overall_similarity_percentage":
            overall_similarity,

        "classification": classification,

        "algorithm_results": results,

        "assessment_type": "experimental_heuristic",

        "message": (
            "Hash similarity measures visual "
            "characteristics, not the probability "
            "that two images share the same origin."
        )
    }
