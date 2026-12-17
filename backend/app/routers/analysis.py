
from fastapi import APIRouter, UploadFile, File, HTTPException
from tempfile import TemporaryDirectory
from pathlib import Path
import subprocess
import uuid
from app.forensic_engine.file_comparison import compare_files

from app.forensic_engine.metadata import analyze_file


router = APIRouter()

MAX_FILE_SIZE = 20 * 1024 * 1024

SUPPORTED_TYPES = {
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".png": "PNG",
    ".webp": "WEBP",
    ".pdf": "PDF"
}


def valid_signature(header, extension):
    if extension in {".jpg", ".jpeg"}:
        return header.startswith(b"\xff\xd8\xff")

    if extension == ".png":
        return header.startswith(b"\x89PNG\r\n\x1a\n")

    if extension == ".pdf":
        return header.startswith(b"%PDF-")

    if extension == ".webp":
        return (
            header.startswith(b"RIFF")
            and header[8:12] == b"WEBP"
        )

    return False


@router.post("/analyze")
def analyze_uploaded_file(file: UploadFile = File(...)):
    try:
        filename = file.filename or "unknown"
        extension = Path(filename).suffix.lower()

        if extension not in SUPPORTED_TYPES:
            raise HTTPException(
                status_code=400,
                detail="Unsupported file format."
            )

        header = file.file.read(16)
        file.file.seek(0)

        if not valid_signature(header, extension):
            raise HTTPException(
                status_code=400,
                detail="Invalid file signature."
            )

        with TemporaryDirectory(
            prefix="tracelens_"
        ) as directory:

            file_path = (
                Path(directory)
                / f"{uuid.uuid4()}{extension}"
            )

            file_size = 0

            with open(file_path, "wb") as output:
                while chunk := file.file.read(1024 * 1024):
                    file_size += len(chunk)

                    if file_size > MAX_FILE_SIZE:
                        raise HTTPException(
                            status_code=413,
                            detail="Maximum file size is 20 MB."
                        )

                    output.write(chunk)

            result = analyze_file(str(file_path))

            detected_type = result[
                "file_information"
            ]["file_type"]

            if detected_type != SUPPORTED_TYPES[extension]:
                raise HTTPException(
                    status_code=400,
                    detail="File type does not match extension."
                )

            result["file_information"]["filename"] = filename

            return {
                "success": True,
                "message": "File analyzed successfully.",
                "analysis": result
            }

    except HTTPException:
        raise

    except subprocess.TimeoutExpired:
        raise HTTPException(
            status_code=504,
            detail="Analysis timed out."
        )

    except RuntimeError as error:
        raise HTTPException(
            status_code=503,
            detail=str(error)
        )

    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Unable to extract file metadata."
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Internal analysis error."
        )

    finally:
        file.file.close()


@router.post("/compare")
def compare_uploaded_files(
    original_file: UploadFile = File(...),
    shared_file: UploadFile = File(...)
):
    try:
        original_result = analyze_uploaded_file(
            original_file
        )

        shared_result = analyze_uploaded_file(
            shared_file
        )

        comparison = compare_files(
            original_result["analysis"],
            shared_result["analysis"]
        )

        return {
            "success": True,
            "message": "File comparison completed.",
            "comparison": comparison
        }

    finally:
        original_file.file.close()
        shared_file.file.close()
