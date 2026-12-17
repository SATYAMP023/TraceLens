"""Create a synthetic PDF with a JPEG carrying fictional EXIF tags."""
from io import BytesIO
from pathlib import Path
import hashlib
import pymupdf
from PIL import Image, ImageDraw

sample_dir = Path(__file__).resolve().parents[2] / "sample_files"
sample_dir.mkdir(parents=True, exist_ok=True)
image = Image.new("RGB", (800, 500), "#ddeeff")
draw = ImageDraw.Draw(image)
draw.rectangle((60, 60, 740, 440), outline="navy", width=5)
draw.text((100, 110), "TraceLens - synthetic EXIF sample", fill="navy")
exif = Image.Exif()
exif[271] = "TraceLens Test Manufacturer"
exif[272] = "Synthetic Camera X1"
exif[305] = "TraceLens Test Generator"
exif[34665] = {36867: "2026:01:15 10:30:00", 36868: "2026:01:15 10:30:00"}
buffer = BytesIO()
image.save(buffer, format="JPEG", quality=92, exif=exif)
jpeg = buffer.getvalue()
image_path = sample_dir / "embedded_test.jpg"
image_path.write_bytes(jpeg)
pdf_path = sample_dir / "embedded_image_test.pdf"
with pymupdf.open() as doc:
    page = doc.new_page()
    xref = page.insert_image(pymupdf.Rect(50, 80, 550, 392.5), stream=jpeg)
    page = doc.new_page()
    page.insert_image(pymupdf.Rect(50, 80, 550, 392.5), xref=xref)
    doc.set_metadata({"title": "TraceLens Synthetic Image Test", "author": "PDF Test Author"})
    doc.save(str(pdf_path))
print("Image:", image_path)
print("PDF:", pdf_path)
print("JPEG SHA-256:", hashlib.sha256(jpeg).hexdigest())
