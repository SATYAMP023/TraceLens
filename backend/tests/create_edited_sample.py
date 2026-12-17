
from pathlib import Path
from PIL import Image


sample_dir = (
    Path(__file__).resolve().parents[2]
    / "sample_files"
)

original_path = sample_dir / "original.jpg"
edited_path = sample_dir / "edited.jpg"


with Image.open(original_path) as source:

    image = source.convert("RGB")

    width, height = image.size

    patch_width = width // 4
    patch_height = height // 4

    region = image.crop((
        0,
        0,
        patch_width,
        patch_height
    ))

    image.paste(
        region,
        (
            width // 2,
            height // 2
        )
    )

    image.save(
        edited_path,
        quality=92
    )

print(f"Edited sample saved: {edited_path}")
