
from pathlib import Path
import pymupdf


sample_dir = (
    Path(__file__).resolve().parents[2]
    / "sample_files"
)

sample_dir.mkdir(
    parents=True,
    exist_ok=True
)

output = sample_dir / "multi_revision.pdf"


# Version 1

with pymupdf.open() as doc:

    page = doc.new_page()

    page.insert_text(
        (72, 72),
        "Version 1: Original document"
    )

    doc.set_metadata({

        "title": "TraceLens History Experiment",

        "author": "Test Author A",

        "creator": "TraceLens Test Generator"

    })

    doc.save(str(output))


# Versions 2, 3 and 4

for version in range(2, 5):

    with pymupdf.open(str(output)) as doc:

        page = doc[0]

        page.insert_text(

            (72, 72 + version * 40),

            f"Version {version}: Document updated"

        )

        metadata = doc.metadata

        metadata["author"] = (
            f"Test Author {chr(64 + version)}"
        )

        doc.set_metadata(metadata)

        doc.saveIncr()


print("PDF created successfully.")

print("File:", output)

with pymupdf.open(str(output)) as doc:

    print(
        "Retained versions:",
        doc.version_count
    )
