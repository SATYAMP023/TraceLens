
import sys

from pathlib import Path
from PIL import Image, ImageOps, ImageDraw


BACKEND_DIR = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(BACKEND_DIR))

from app.forensic_engine.copy_move_detector import (
    analyze_copy_move
)


PROJECT_DIR = BACKEND_DIR.parent

REPORT_DIR = PROJECT_DIR / "reports"

REPORT_DIR.mkdir(
    parents=True,
    exist_ok=True
)


def visualize(file_path):

    result = analyze_copy_move(file_path)

    if not result.get("available"):

        print(result)
        return

    with Image.open(file_path) as source:

        image = ImageOps.exif_transpose(
            source
        ).convert("RGB")

    draw = ImageDraw.Draw(image)

    colors = [
        "red",
        "yellow"
    ]

    regions = result.get("regions", [])

    for index, region in enumerate(regions):

        box = (

            region["x_min"],

            region["y_min"],

            region["x_max"],

            region["y_max"]
        )

        color = colors[index % len(colors)]

        draw.rectangle(
            box,
            outline=color,
            width=max(3, image.width // 250)
        )

        draw.text(
            (box[0] + 5, box[1] + 5),
            f"Region {index + 1}",
            fill=color
        )

    output_path = (
        REPORT_DIR
        / f"{Path(file_path).stem}_copy_move.png"
    )

    image.thumbnail((2000, 2000))

    image.save(output_path)

    print("Assessment:", result["assessment"])

    print(
        "Cluster matches:",
        result["cluster_match_count"]
    )

    print("Report saved:", output_path)


if __name__ == "__main__":

    if len(sys.argv) < 2:

        print(
            "Usage: python tests/visualize_copy_move.py "
            "<image_path>"
        )

        sys.exit(1)

    visualize(sys.argv[1])
