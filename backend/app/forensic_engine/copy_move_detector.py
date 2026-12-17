
import warnings

import cv2
import numpy as np

from PIL import Image, ImageOps
from scipy.spatial import cKDTree


MAX_PIXELS = 40_000_000
MAX_SIDE = 1600
MAX_FEATURES = 2500

MIN_SEPARATION = 24
MIN_MATCHES = 8
SHIFT_TOLERANCE = 6


def region_box(points, sx, sy):

    low = points.min(axis=0)
    high = points.max(axis=0)

    return {
        "x_min": int(np.floor(low[0] / sx)),
        "y_min": int(np.floor(low[1] / sy)),
        "x_max": int(np.ceil(high[0] / sx)),
        "y_max": int(np.ceil(high[1] / sy))
    }


def analyze_copy_move(file_path):

    try:

        with warnings.catch_warnings():

            warnings.simplefilter(
                "error",
                Image.DecompressionBombWarning
            )

            with Image.open(file_path) as source:

                if source.format not in {
                    "JPEG", "PNG", "WEBP"
                }:

                    return {
                        "available": False,
                        "reason": "Unsupported image format."
                    }

                if (
                    source.width * source.height
                    > MAX_PIXELS
                    or getattr(source, "n_frames", 1) > 1
                ):

                    return {
                        "available": False,
                        "reason": (
                            "Image exceeds limits "
                            "or is animated."
                        )
                    }

                image = ImageOps.exif_transpose(
                    source
                )

                width, height = image.size

                image.thumbnail(
                    (MAX_SIDE, MAX_SIDE),
                    Image.Resampling.LANCZOS
                )

                rgba = image.convert("RGBA")

                white = Image.new(
                    "RGBA",
                    rgba.size,
                    "white"
                )

                gray = np.asarray(
                    Image.alpha_composite(
                        white,
                        rgba
                    ).convert("L")
                )

        sx = gray.shape[1] / width
        sy = gray.shape[0] / height

        # Extract SIFT keypoints and descriptors.

        sift = cv2.SIFT_create(
            nfeatures=MAX_FEATURES
        )

        keypoints, descriptors = (
            sift.detectAndCompute(gray, None)
        )

        count = len(keypoints)

        result = {

            "available": True,

            "method":
                "sift_self_matching_translation",

            "keypoint_count": count,

            "analysis_dimensions": [
                gray.shape[1],
                gray.shape[0]
            ],

            "display_dimensions": [
                width,
                height
            ],

            "candidate_match_count": 0,

            "cluster_match_count": 0,

            "regions": [],

            "assessment": "no_candidate_detected",

            "limitations": (
                "Repeated patterns can cause false "
                "positives. Small, smooth, rotated "
                "or scaled copies can be missed. "
                "Regions are not a forgery verdict."
            )
        }

        if (
            descriptors is None
            or count < MIN_MATCHES * 2
        ):

            result["assessment"] = (
                "insufficient_features"
            )

            return result

        points = np.array(
            [kp.pt for kp in keypoints],
            dtype=np.float32
        )

        # Match descriptors against the same image.

        matcher = cv2.BFMatcher(
            cv2.NORM_L2
        )

        matches = matcher.knnMatch(
            descriptors,
            descriptors,
            k=min(12, count)
        )

        chosen = {}

        for i, neighbors in enumerate(matches):

            # Exclude self-matches and nearby points.

            valid = [

                m for m in neighbors

                if m.trainIdx != i

                and np.linalg.norm(
                    points[m.trainIdx] - points[i]
                ) >= MIN_SEPARATION
            ]

            # Reject ambiguous descriptor matches.

            if (
                len(valid) >= 2

                and valid[0].distance
                < 0.75 * valid[1].distance
            ):

                chosen[i] = valid[0].trainIdx

        pairs = []
        seen = set()

        for i, j in chosen.items():

            # Keep reciprocal matches only.
            # Avoid counting the same pair twice.

            if i >= j or chosen.get(j) != i:
                continue

            a, b = points[i], points[j]

            shift = b - a

            axis = int(
                np.argmax(np.abs(shift))
            )

            # Normalize displacement direction.

            if shift[axis] < 0:
                a, b = b, a

            # Remove near-identical feature pairs.

            cell = tuple(
                np.floor(
                    np.r_[a, b] / 4
                ).astype(int)
            )

            if cell in seen:
                continue

            seen.add(cell)

            pairs.append([a, b])

        result["candidate_match_count"] = (
            len(pairs)
        )

        if len(pairs) < MIN_MATCHES:
            return result

        pairs = np.asarray(pairs)

        # Calculate displacement between matches.

        shifts = pairs[:, 1] - pairs[:, 0]

        # Group matches with consistent displacement.

        tree = cKDTree(shifts)

        groups = tree.query_ball_point(
            shifts,
            r=SHIFT_TOLERANCE
        )

        for group in sorted(
            groups,
            key=len,
            reverse=True
        ):

            if len(group) < MIN_MATCHES:
                break

            a = pairs[group, 0]
            b = pairs[group, 1]

            # Require spatially distributed features.

            if (
                min(np.ptp(a, axis=0)) < 18
                or min(np.ptp(b, axis=0)) < 18
            ):

                continue

            result["cluster_match_count"] = (
                len(group)
            )

            result["regions"] = [

                region_box(a, sx, sy),

                region_box(b, sx, sy)
            ]

            result["assessment"] = (
                "possible_duplicate_regions"
            )

            break

        return result

    except (
        OSError,
        ValueError,
        cv2.error,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning
    ):

        return {
            "available": False,
            "reason": (
                "Unable to analyze image safely."
            )
        }
