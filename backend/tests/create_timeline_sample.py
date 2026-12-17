
import subprocess
import shutil

from pathlib import Path
from PIL import Image, ImageDraw


PROJECT_DIR = Path(__file__).resolve().parents[2]

SAMPLE_DIR = PROJECT_DIR / "sample_files"

SAMPLE_DIR.mkdir(
    parents=True,
    exist_ok=True
)

output = SAMPLE_DIR / "timeline_test.jpg"

image = Image.new(
    "RGB",
    (800, 500),
    color="white"
)

draw = ImageDraw.Draw(image)

draw.text(
    (50, 50),
    "TraceLens Timestamp Experiment",
    fill="black"
)

image.save(output, quality=92)

executable = (
    shutil.which("exiftool")
    or r"D:\ExifTool\exiftool.exe"
)

subprocess.run(
    [
        executable,
        "-overwrite_original",

        "-EXIF:Make=TraceLens Test",
        "-EXIF:Model=Synthetic Camera X2",

        "-EXIF:DateTimeOriginal=2026:01:15 10:30:00",
        "-EXIF:OffsetTimeOriginal=+05:30",

        "-EXIF:CreateDate=2026:01:15 10:30:00",
        "-EXIF:OffsetTimeDigitized=+05:30",

        "-EXIF:ModifyDate=2026:01:14 09:00:00",
        "-EXIF:OffsetTime=+05:30",

        "-XMP-exif:DateTimeOriginal=2026:01:15 12:30:00+05:30",

        str(output)
    ],
    check=True
)

print("Test image created:", output)
