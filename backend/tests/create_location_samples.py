"""Create synthetic GPS samples only; never edits existing user photos."""
from pathlib import Path
import shutil
import subprocess
from PIL import Image, ImageDraw
import pymupdf


def main():
    sample = Path(__file__).resolve().parents[2] / 'sample_files'
    sample.mkdir(parents=True, exist_ok=True)
    tool = shutil.which('exiftool') or r'D:\ExifTool\exiftool.exe'
    base = sample / 'location_test.jpg'
    conflict = sample / 'location_conflict_test.jpg'
    pdf = sample / 'location_embedded_test.pdf'
    image = Image.new('RGB', (800, 500), 'white')
    ImageDraw.Draw(image).text((50, 50), 'TraceLens synthetic GPS test', fill='black')
    image.save(base, quality=92)
    # Deliberately chosen public, approximate city coordinates, not a real capture.
    subprocess.run([tool, '-overwrite_original', '-GPS:GPSLatitude=28.6', '-GPS:GPSLatitudeRef=N',
                    '-GPS:GPSLongitude=77.2', '-GPS:GPSLongitudeRef=E', str(base)], check=True, timeout=30)
    shutil.copyfile(base, conflict)
    subprocess.run([tool, '-overwrite_original', '-XMP-exif:GPSLatitude=19.07',
                    '-XMP-exif:GPSLongitude=72.87', str(conflict)], check=True, timeout=30)
    with pymupdf.open() as doc:
        page = doc.new_page()
        page.insert_image(pymupdf.Rect(50, 80, 550, 392.5), stream=base.read_bytes())
        doc.save(str(pdf))
    for p in (base, conflict, pdf):
        print('Created:', p)


if __name__ == '__main__':
    main()
