
import pymupdf


MAX_PAGES = 100
MAX_IMAGE_OBJECTS = 500
MAX_ATTACHMENT_NAMES = 100


def analyze_pdf(file_path):

    try:

        with pymupdf.open(file_path) as doc:

            if not doc.is_pdf:
                return {
                    "available": False,
                    "reason": "Not a PDF."
                }

            if doc.needs_pass or doc.is_encrypted:
                return {
                    "available": False,
                    "password_required": True,
                    "reason": "Password-protected PDF."
                }

            repaired = bool(doc.is_repaired)

            versions = (
                None
                if repaired
                else doc.version_count
            )

            raw = doc.metadata or {}

            encrypted = (
                doc.xref_get_key(
                    -1, "Encrypt"
                )[0] != "null"
            )

            images = {}

            image_limit_reached = False

            signature_fields = 0

            annotation_count = 0

            pages_scanned = min(
                doc.page_count,
                MAX_PAGES
            )

            # Inspect page resources.

            for index in range(pages_scanned):

                page = doc[index]

                for item in page.get_images(full=True):

                    (
                        xref,
                        mask,
                        width,
                        height,
                        bpc,
                        colorspace,
                        _,
                        _,
                        filt,
                        _
                    ) = item

                    if xref not in images:

                        if len(images) >= MAX_IMAGE_OBJECTS:

                            image_limit_reached = True

                            continue

                        images[xref] = {

                            "xref": xref,

                            "width": width,

                            "height": height,

                            "bits_per_component": bpc,

                            "colorspace": colorspace,

                            "filter": filt,

                            "pages": []
                        }

                    pages = images[xref]["pages"]

                    if not pages or pages[-1] != index + 1:

                        pages.append(index + 1)

                # Inspect signature widgets.

                for widget in page.widgets():

                    if (
                        widget.field_type
                        == pymupdf.PDF_WIDGET_TYPE_SIGNATURE
                    ):

                        signature_fields += 1

                # Count regular annotations.

                annotation_count += sum(
                    1 for _ in page.annots()
                )

            # List embedded file names.
            # Do not extract or execute attachments.

            attachment_names = doc.embfile_names()

            return {

                "available": True,

                "document_information": {

                    "format": raw.get("format"),

                    "page_count": doc.page_count,

                    "title": raw.get("title") or None,

                    "author": raw.get("author") or None,

                    "creator": raw.get("creator") or None,

                    "producer": raw.get("producer") or None,

                    "creation_date":
                        raw.get("creationDate") or None,

                    "modification_date":
                        raw.get("modDate") or None,

                    "metadata_status":
                        "recorded_unverified"
                },

                "structure": {

                    "xref_entries":
                        doc.xref_length(),

                    "linearized":
                        bool(doc.is_fast_webaccess),

                    "parser_repaired":
                        repaired,

                    "encryption_dictionary_present":
                        encrypted,

                    "xmp_metadata_present":
                        bool(doc.xref_xml_metadata()),

                    "pages_scanned":
                        pages_scanned,

                    "page_scan_complete":
                        pages_scanned == doc.page_count
                },

                "revision_analysis": {

                    "versions_present": versions,

                    "incremental_updates": (
                        max(0, versions - 1)
                        if versions is not None
                        else None
                    ),

                    "status": (
                        "uncertain_repaired_pdf"
                        if repaired
                        else "parser_reported"
                    )
                },

                "embedded_images": {

                    "unique_objects_listed":
                        len(images),

                    "limit_reached":
                        image_limit_reached,

                    "objects":
                        list(images.values())
                },

                "attachments": {

                    "named_embedded_file_count":
                        len(attachment_names),

                    "names":
                        attachment_names[
                            :MAX_ATTACHMENT_NAMES
                        ]
                },

                "signatures": {

                    "signature_widget_count_scanned":
                        signature_fields,

                    "signature_flags":
                        doc.get_sigflags(),

                    "verification_status":
                        "not_verified"
                },

                "annotations": {

                    "count_scanned":
                        annotation_count
                },

                "limitations": [

                    "Metadata can be edited.",

                    "Only retained incremental revisions "
                    "are counted; full rewrites can erase history.",

                    "Image references may include unused "
                    "resources and omit inline images.",

                    "Signature fields are not proof "
                    "of a valid digital signature.",

                    "Counts from scanned pages may be partial."
                ]
            }

    except (
        RuntimeError,
        ValueError,
        OSError
    ):

        return {
            "available": False,
            "reason": "Unable to inspect PDF structure."
        }
