
import shutil

from pathlib import Path

import pymupdf


PROJECT_DIR = Path(__file__).resolve().parents[2]

SAMPLE_DIR = PROJECT_DIR / "sample_files"

SAMPLE_DIR.mkdir(
    parents=True,
    exist_ok=True
)

original_path = SAMPLE_DIR / "original.pdf"

modified_path = SAMPLE_DIR / "modified.pdf"


# Create an original PDF.

with pymupdf.open() as doc:

    page = doc.new_page()

    page.insert_text(
        (72, 72),
        "TraceLens Original Test Document",
        fontsize=18
    )

    page.insert_text(
        (72, 120),
        "Document Status: Original",
        fontsize=12
    )

    doc.set_metadata({

        "title": "TraceLens PDF Test",

        "author": "TraceLens Test User",

        "creator": "TraceLens Test Generator",

        "subject": "Digital Forensics",

        "keywords": "PDF, Metadata, Forensics"
    })

    doc.save(str(original_path))


# Copy the original PDF.

shutil.copyfile(
    original_path,
    modified_path
)


# Modify the copy using an incremental save.

with pymupdf.open(str(modified_path)) as doc:

    page = doc[0]

    page.insert_text(
        (72, 180),
        "Additional content added during revision.",
        fontsize=12
    )

    metadata = doc.metadata

    metadata["author"] = "TraceLens Modified User"

    doc.set_metadata(metadata)

    doc.saveIncr()


print("Original PDF:", original_path)

print("Modified PDF:", modified_path)

print("PDF test files created successfully.")
