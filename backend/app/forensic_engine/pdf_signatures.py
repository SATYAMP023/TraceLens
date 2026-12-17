"""Offline PDF signature inspection for TraceLens (pyHanko 0.37 API)."""
import hashlib
import traceback
from pathlib import Path

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

MAX_BYTES = 20 * 1024 * 1024
MAX_SIGNATURES = 10


def iso(value):
    return value.isoformat() if value is not None else None


def enum_name(value):
    return getattr(value, "name", None)


def certificate_info(cert):
    if cert is None:
        return None
    validity = cert["tbs_certificate"]["validity"]
    return {
        "subject": cert.subject.human_friendly,
        "issuer": cert.issuer.human_friendly,
        "serial_number": str(cert.serial_number),
        "not_before": iso(validity["not_before"].native),
        "not_after": iso(validity["not_after"].native),
        "sha256": hashlib.sha256(cert.dump()).hexdigest(),
    }


def analyze_pdf_signatures(file_path, trust_roots=None):
    """Trust roots must be supplied by the operator, never from the upload."""
    roots = list(trust_roots or [])
    try:
        if Path(file_path).stat().st_size > MAX_BYTES:
            return {"available": False, "reason": "PDF exceeds size limit."}
        with open(file_path, "rb") as stream:
            reader = PdfFileReader(stream, strict=True)
            if reader.encrypted:
                return {"available": False, "reason": "Encrypted PDF not supported."}
            signatures = reader.embedded_regular_signatures
            timestamps = reader.embedded_timestamp_signatures
            results = []
            for signature in signatures[:MAX_SIGNATURES]:
                item = {
                    "field_name": (
                        str(signature.field_name)
                        if signature.field_name is not None
                        else None
                    )
                }
                try:
                    # Separate contexts; no online certificate or timestamp lookups.
                    def context():
                        return ValidationContext(
                            trust_roots=roots,
                            allow_fetching=False,
                            revocation_mode="soft-fail",
                        )
                    status = validate_pdf_signature(
                        signature,
                        signer_validation_context=context(),
                        ts_validation_context=context(),
                        skip_diff=False,
                    )
                    coverage = enum_name(status.coverage)
                    timestamp = status.timestamp_validity
                    intact = bool(status.intact)
                    valid = bool(status.valid)
                    trusted = bool(status.trusted)
                    item.update({
                        "verification_status": "evaluated",
                        "signed_digest_intact": intact,
                        "cryptographic_signature_valid": valid,
                        "certificate_trusted": trusted,
                        "coverage": coverage,
                        "later_revision_present": (
                            True if coverage == "ENTIRE_REVISION" else
                            False if coverage == "ENTIRE_FILE" else None
                        ),
                        "modification_level": enum_name(status.modification_level),
                        "docmdp_ok": status.docmdp_ok,
                        "signer_reported_time": iso(status.signer_reported_dt),
                        "signature_timestamp": None if timestamp is None else {
                            "time": iso(timestamp.timestamp),
                            "intact": bool(timestamp.intact),
                            "valid": bool(timestamp.valid),
                            "trusted": bool(timestamp.trusted),
                        },
                        "digest_algorithm": status.md_algorithm,
                        "signature_mechanism": status.pkcs7_signature_mechanism,
                        "certificate": certificate_info(status.signing_cert),
                        "assessment": (
                            "integrity_or_signature_check_failed"
                            if not (intact and valid)

                            else "coverage_requires_review"
                            if coverage not in (
                                "ENTIRE_FILE",
                                "ENTIRE_REVISION"
                            )

                            else "post_signature_modification_policy_failed"
                            if status.docmdp_ok is False

                            else "modification_policy_not_established"
                            if status.docmdp_ok is None

                            else "signed_revision_intact_with_later_changes"
                            if coverage == "ENTIRE_REVISION"

                            else "signature_intact_certificate_untrusted"
                            if not trusted

                            else "signed_revision_checks_passed"
                        ),
                    })
                except Exception as exc:
                    print("\n[TraceLens Signature Verification Error]")
                    traceback.print_exc()

                    item.update({
                        "verification_status": "inconclusive",
                        "error_type": type(exc).__name__
                    })
                results.append(item)
            return {
                "available": True,
                "regular_signature_count": len(signatures),
                "document_timestamp_count": len(timestamps),
                "signatures_evaluated": sum(s.get("verification_status") == "evaluated" for s in results),
                "scan_limited": len(signatures) > MAX_SIGNATURES,
                "trust_policy": "operator_configured_anchors" if roots else "no_trust_anchors_configured",
                "network_fetching": False,
                "document_timestamp_verification": "not_implemented",
                "signatures": results,
                "limitations": [
                    "Certificate trust is evaluated offline with operator-supplied roots only; no roots are configured by default.",
                    "No long-term validation or live revocation checks. Missing revocation evidence may prevent trust validation.",
                    "A signer-reported time is not an independently verified timestamp.",
                    "Later revisions can be legitimate; inspect coverage and modification policy results.",
                    "Only currently discoverable regular embedded signatures are evaluated; document timestamps are counted separately.",
                    "Signature validity does not establish the original camera, physical location or sharing devices.",
                ],
            }
    except Exception as exc:
        return {"available": False, "reason": "Unable to inspect PDF signatures.", "error_type": type(exc).__name__}
