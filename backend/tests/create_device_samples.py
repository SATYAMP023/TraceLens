"""Generate fictional camera-label test files. No real device attribution."""
from pathlib import Path
import shutil
import subprocess
from PIL import Image, ImageDraw
import pymupdf


def main():
    sample = Path(__file__).resolve().parents[2] / 'sample_files'
    sample.mkdir(parents=True, exist_ok=True)
    tool = shutil.which('exiftool') or r'D:\ExifTool\exiftool.exe'

    def create(name, model, label):
        path = sample / name
        im = Image.new('RGB', (800, 500), 'white')
        ImageDraw.Draw(im).text((50, 50), label, fill='black')
        im.save(path, quality=92)
        subprocess.run([tool, '-overwrite_original', '-EXIF:Make=TraceLens Synthetic',
                        f'-EXIF:Model={model}', '-EXIF:LensModel=Synthetic Lens 1',
                        '-EXIF:Software=TraceLens Fictional Firmware',
                        '-EXIF:ExifImageWidth=800', '-EXIF:ExifImageHeight=500',
                        str(path)], check=True, timeout=30)
        return path

    a = create('device_test.jpg', 'Camera X1', 'Synthetic image A')
    b = create('device_second_test.jpg', 'Camera X1', 'Synthetic image B')
    c = create('device_third_test.jpg', 'Camera X2', 'Synthetic image C')
    conflict = sample / 'device_conflict_test.jpg'
    shutil.copyfile(a, conflict)
    subprocess.run([tool, '-overwrite_original', '-XMP-tiff:Make=Other Synthetic',
                    '-XMP-tiff:Model=Camera Z9', str(conflict)], check=True, timeout=30)
    pdf = sample / 'device_embedded_test.pdf'
    with pymupdf.open() as doc:
        for path in (a, b, c):
            page = doc.new_page()
            page.insert_image(pymupdf.Rect(50, 80, 550, 392.5), stream=path.read_bytes())
        doc.set_metadata({'creator':'TraceLens Synthetic PDF Generator',
                          'producer':'TraceLens Fictional PDF Producer'})
        doc.save(str(pdf))
    for p in (a,b,c,conflict,pdf):
        print('Created:', p)


if __name__ == '__main__':
    main()
