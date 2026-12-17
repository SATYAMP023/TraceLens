"""TraceLens C2PA reader prototype. Only enable in a network-isolated test environment."""
import json
import os
import traceback
from pathlib import Path
from importlib.metadata import version, PackageNotFoundError

SDK_VERSION = "0.39.1"
MAX_ASSET_BYTES = 20 * 1024 * 1024
MAX_REPORT_CHARS = 4 * 1024 * 1024
MIME_TYPES = {"JPEG": "image/jpeg", "PNG": "image/png", "WEBP": "image/webp"}


def base(status, available=False, manifest_present=None):
    return {
        "available": available, "schema_version": "1.0", "status": status,
        "manifest_present": manifest_present, "validation_state": None,
        "active_manifest": None, "manifest_count": None,
        "active_manifest_claims": None, "validation_results": None,
        "validation_status": None, "sdk_version": SDK_VERSION,
        "trust_policy": "sdk_default_trust_configuration",
        "remote_manifest_fetch_enabled": False, "live_ocsp_fetch_enabled": False,
        "network_isolation_required": True,
        "limitations": [
            "SDK validation state is reported, not an independent authenticity verdict.",
            "Recorded actions and source types are claims; absence is not evidence of human creation.",
            "No external manifests are deliberately fetched. A missing readable manifest is not proof none exists.",
            "No live revocation lookup; trust is limited to the SDK configuration and available evidence.",
            "Run only in a network-isolated development environment; SDK host restrictions have documented exceptions.",
            "PDF, detached credentials, soft bindings and embedded-image credentials are outside this prototype."
        ]
    }


def summarize_store(store):
    if not isinstance(store, dict):
        raise ValueError("Unexpected SDK report")
    state = store.get("validation_state")
    manifests = store.get("manifests")
    label = store.get("active_manifest")
    if not isinstance(manifests, dict) or not isinstance(label, str) or not isinstance(manifests.get(label), dict):
        out = base("inconclusive_manifest_structure", True, True if manifests else None)
        out.update(validation_state=state, validation_results=store.get("validation_results"), validation_status=store.get("validation_status"))
        return out
    active = manifests[label]
    status = {"Trusted": "sdk_reports_trusted", "Valid": "sdk_reports_valid", "Invalid": "sdk_reports_invalid"}.get(state, "validation_inconclusive") if isinstance(state, str) else "validation_inconclusive"
    out = base(status, True, True)
    out.update(active_manifest=label, manifest_count=len(manifests), validation_state=state,
               validation_results=store.get("validation_results"), validation_status=store.get("validation_status"))
    # Keep the active manifest's declared claims, without following any URLs or extracting resources.
    actions = []
    for assertion in active.get("assertions") or []:
        if not isinstance(assertion, dict):
            continue
        tag = assertion.get("label")
        data = assertion.get("data")
        if isinstance(tag, str) and (tag == "c2pa.actions" or tag.startswith("c2pa.actions.")) and isinstance(data, dict):
            for action in data.get("actions") or []:
                if isinstance(action, dict):
                    actions.append({"assertion_label": tag, **{k: action[k] for k in ("action", "when", "softwareAgent", "digitalSourceType", "parameters") if k in action}})
    ingredients = [{k: x[k] for k in ("title", "format", "relationship", "active_manifest", "digital_source_type", "validation_results", "validation_status") if k in x} for x in (active.get("ingredients") or []) if isinstance(x, dict)]
    out["active_manifest_claims"] = {
        "evidence_status": "declared_claims_see_sdk_validation",
        "title": active.get("title"), "claim_generator": active.get("claim_generator"),
        "claim_generator_info": active.get("claim_generator_info"),
        "signature_info": active.get("signature_info"), "actions": actions,
        "ingredients": ingredients,
        "digital_source_type_declarations": [a["digitalSourceType"] for a in actions if isinstance(a.get("digitalSourceType"), str)],
        "ai_generation_verdict": "not_determined"
    }
    return out


def analyze_c2pa(file_path, file_type, *, enabled=None):
    """Read supported asset with SDK only after operator enables isolated local testing."""
    mime = MIME_TYPES.get(str(file_type).upper())
    if mime is None:
        return base("unsupported_file_type")
    if enabled is None:
        enabled = os.getenv("TRACELENS_ENABLE_C2PA") == "1"
    if not enabled:
        return base("disabled_by_operator")
    try:
        if Path(file_path).stat().st_size > MAX_ASSET_BYTES:
            return base("asset_size_limit")
        if version("c2pa-python") != SDK_VERSION:
            return base("sdk_version_mismatch")
        import c2pa
    except (PackageNotFoundError, ImportError):
        return base("sdk_not_available")
    except Exception as exc:
        out = base("reader_setup_error")
        out["error_type"] = type(exc).__name__
        return out
    try:
        settings = {"core": {"allowed_network_hosts": []}, "verify": {
            "verify_after_reading": True, "verify_trust": True,
            "verify_timestamp_trust": True, "remote_manifest_fetch": False,
            "ocsp_fetch": False, "ocsp_fetch_should_override": False}}
        with c2pa.Context.from_dict(settings) as ctx:
            with open(file_path, "rb") as stream:
                reader = c2pa.Reader.try_create(mime, stream, context=ctx)
                if reader is None:
                    return base("no_readable_manifest", True, None)
                with reader:
                    report = reader.json()
        if len(report) > MAX_REPORT_CHARS:
            return base("report_size_limit", True, True)
        return summarize_store(json.loads(report))
    except Exception as exc:

        error_message = str(exc)

        if (
            type(exc).__name__ == "C2paError"
            and error_message.startswith(
                "Remote: must fetch remote manifests from url"
            )
        ):
            out = base("remote_manifest_required")

            out["remote_manifest_reference_detected"] = True
            out["error_type"] = type(exc).__name__
            out["message"] = (
                "The asset references a remote C2PA manifest. "
                "Remote retrieval is disabled by policy."
            )

            return out

        traceback.print_exc()

        out = base("reader_error")
        out["error_type"] = type(exc).__name__

        return out
