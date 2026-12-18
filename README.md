# TraceLens

**Intelligent Digital File Forensics & Origin Analysis System**

TraceLens is a Python/FastAPI development prototype for examining digital images and PDF documents, comparing file versions, interpreting surviving provenance evidence, and recording future, consent-based custody events. It keeps observed evidence, declared metadata, cryptographic validation and unknown information distinct.

![Stage](https://img.shields.io/badge/stage-v0.4.7-blue) ![Backend](https://img.shields.io/badge/backend-FastAPI-009688) ![Tests](https://img.shields.io/badge/v0.4.6_tests-69_passed-green)

> Development only. Keep the server on localhost. Do not use TraceLens as a standalone authenticity verdict, expose the prototype to the internet, or analyze files without authorization.

## Features

| Capability | Current scope |
| --- | --- |
| Metadata and fingerprints | ExifTool metadata, recorded dates, software, device and location fields; SHA-256, SHA-512 and MD5 fingerprints |
| Image comparison | File size and dimensions, metadata changes, perceptual hashes and visual similarity |
| Image forensics | Compression indicators, JPEG error-level analysis and possible copy-move regions |
| PDF forensics | Document structure, retained incremental revisions, embedded images and digital signatures |
| Unified provenance | Evidence summaries with explicit uncertainty and separate file/embedded-image scopes |
| Timeline intelligence | Comparable UTC timestamps, unresolved times, conflicting sources and revision sequences |
| Location intelligence | Recorded GPS coordinates, conflicts and optional offline reference-place lookup |
| Device intelligence | Recorded camera and lens metadata, software roles, conflicts and model grouping |
| C2PA | Opt-in offline inspection of JPEG, PNG and WebP Content Credentials; validation state, assertions, actions and ingredients |
| Forensic reports | PDF evidence summaries, structured JSON snapshots and ZIP bundles with integrity digests; optional authorized custody inclusion |
| Custody tracking | Opt-in local device accounts, file registration, transfer offers, explicit receipt confirmation and hash-chained event history |

## Architecture

```mermaid
flowchart TD
    U[Authorized local client] --> A[FastAPI REST API]
    A --> M[Analyze / compare]
    M --> E[Metadata and forensic engines]
    E --> P[Provenance, timeline, location and device evidence]
    E --> C[Optional offline C2PA SDK]
    A --> R[PDF / JSON report export]
    R --> E
    R --> T[Optional custody API]
    T --> S[(Local SQLite ledger)]
```

The custody ledger is separate from ordinary forensic analysis. Uploading a file for analysis does not automatically register it for tracking.

## Repository structure

```text
TraceLens/
├── .gitignore
├── README.md
├── CHANGELOG.md
└── backend/
    ├── app/
    │   ├── main.py
    │   ├── routers/
    │   │   ├── analysis.py
    │   │   ├── custody_router.py
    │   │   └── report_router.py
    │   └── forensic_engine/
    │       ├── metadata.py
    │       ├── file_comparison.py
    │       ├── image_similarity.py
    │       ├── compression_analyzer.py
    │       ├── tamper_detector.py
    │       ├── copy_move_detector.py
    │       ├── pdf_analyzer.py
    │       ├── pdf_history.py
    │       ├── pdf_embedded_images.py
    │       ├── pdf_signatures.py
    │       ├── provenance_engine.py
    │       ├── timeline_analyzer.py
    │       ├── location_analyzer.py
    │       ├── device_analyzer.py
    │       ├── c2pa_analyzer.py
    │       ├── custody_store.py
    │       └── report_generator.py
    ├── data/
    │   └── location_reference_places.csv
    ├── tests/
    ├── requirements.txt
    ├── start_backend_c2pa.bat
    └── start_backend_custody.bat
```

Private `sample_files/`, virtual environments, generated reports, credentials and SQLite database files are local only and should not be committed. The reference CSV is an offline demonstration dataset, not a comprehensive geocoder.

## Technology stack

- Python, FastAPI, Uvicorn and Pydantic
- ExifTool, Pillow, NumPy, SciPy, OpenCV and ImageHash
- pypdf, PyMuPDF, pyHanko and cryptography
- C2PA Python SDK 0.39.1 for optional Content Credentials inspection
- SQLite (Python standard library), pytest and FastAPI TestClient
- ReportLab 4.4.9 (PDF generation)

React frontend, PostgreSQL, full user authentication and AI-assisted investigation are planned, not implemented in this milestone.

## Local installation (Windows CMD)

The development environment was tested on Windows with Python 3.14.5. Cross-platform installation and fresh-clone dependency reproducibility have not yet been verified. Install Git, Python and ExifTool first. The current local configuration uses `D:\ExifTool\exiftool.exe`; inspect the ExifTool configuration in `backend/app/forensic_engine/metadata.py` and the sample generators and adjust paths to your own machine if necessary.

```cmd
git clone https://github.com/SATYAMP023/TraceLens.git
cd TraceLens\backend
python -m venv venv
call venv\Scripts\activate.bat
python -m pip install -r requirements.txt
python -m pip check
```

Ensure the installed environment includes pytest and the dependencies required by the tests. For optional C2PA verification the current prototype expects exactly `c2pa-python==0.39.1`. Verify `requirements.txt` includes the needed dependencies before relying on a fresh installation.

### Start the normal analysis API

From `backend/` with the environment active:

```cmd
set OPENBLAS_NUM_THREADS=1
set OMP_NUM_THREADS=1
set MKL_NUM_THREADS=1
set NUMEXPR_NUM_THREADS=1
set GOTO_NUM_THREADS=1
set TRACELENS_ENABLE_C2PA=0
set TRACELENS_ENABLE_CUSTODY=0
python -m uvicorn app.main:app --host 127.0.0.1 --port 8002
```

Open [Swagger UI](http://127.0.0.1:8002/docs). If port 8002 is occupied, select an available local port and adjust the example URLs. The thread settings help mitigate memory pressure observed in the development environment; they do not enforce a memory cap.

## API reference

The current API prefix is `/api/v1`.

| Method | Endpoint | Input / purpose |
| --- | --- | --- |
| POST | `/analyze` | Multipart `file`; analyze an image or PDF |
| POST | `/compare` | Multipart `original_file` and `shared_file`; compare evidence |
| POST | `/reports/generate?format=pdf` | Multipart `file`; formats `pdf`, `json`, `bundle`; optional authorized `custody_file_id` and `expected_head` |
| POST | `/custody/files` | Multipart `file`, `consent`; register a fingerprint |
| POST | `/custody/files/{file_id}/offers` | JSON `recipient_device_id`, `consent` |
| GET | `/custody/files/{file_id}/pending` | Inspect authorized pending offer |
| POST | `/custody/files/{file_id}/offers/{offer_id}/confirm` | Multipart `file`, `consent`; verify receipt |
| POST | `/custody/files/{file_id}/offers/{offer_id}/decline` | JSON `consent`; decline offer |
| POST | `/custody/files/{file_id}/offers/{offer_id}/cancel` | JSON `consent`; cancel offer |
| GET | `/custody/files/{file_id}/history` | Authorized ledger history; optional `expected_head` query |

Example requests (replace paths with your own authorized local test files):

```cmd
curl.exe -s -X POST "http://127.0.0.1:8002/api/v1/analyze" -F "file=@D:/TraceLens/sample_files/original.jpg" | python -m json.tool
curl.exe -s -X POST "http://127.0.0.1:8002/api/v1/compare" -F "original_file=@D:/TraceLens/sample_files/original.jpg" -F "shared_file=@D:/TraceLens/sample_files/shared.jpg" | python -m json.tool
```

Supported analysis formats include JPEG, PNG, WebP and PDF. Module availability and analysis limits vary by format. The analysis router has a prototype 20 MB-class upload limit; that is not a complete ingress or parser resource-control policy.

## Optional C2PA verification

C2PA is disabled by default. Enable only in a network-isolated development environment using controlled fixtures. SDK network restrictions alone are not sufficient to enforce isolation. Stop the normal server, disconnect network access, set `TRACELENS_ENABLE_C2PA=1` in the server's CMD session and restart the local server. The supplied `start_backend_c2pa.bat` provides an offline-testing workflow; verify its port and settings. Stop that server before reconnecting to the internet.

Three native scenarios were exercised in the development environment: no readable manifest, remote manifest required (retrieval disabled), and an embedded manifest reported `Valid`. The embedded test's claim signature and data hash checks passed, but the signer certificate was untrusted. `Valid` must not be presented as `Trusted` or as proof of factual authenticity. Live revocation lookup is disabled.

## Optional consent-based custody tracking

Use synthetic accounts for development and obtain informed consent from all participants before logging actual custody events. Set `TRACELENS_ENABLE_CUSTODY=1` in the server CMD session, keep C2PA disabled for routine testing, and restart the local server. The supplied `start_backend_custody.bat` is a convenience script; inspect its port and configuration before use.

Enroll an account locally from `backend/`:

```cmd
python -m app.forensic_engine.custody_store enroll --label "Test Device A" --consent
```

Keep the returned bearer token private; it is not a GitHub token. Custody routes require an active bearer credential. Enter it in the client CMD session without quotation marks:

```cmd
set /p "TOKEN_A=Enter test device token: "
curl.exe -s -X POST "http://127.0.0.1:8002/api/v1/custody/files" -H "Authorization: Bearer %TOKEN_A%" -F "file=@D:/TraceLens/sample_files/original.jpg" -F "consent=true" | python -m json.tool
set "TOKEN_A="
```

The default ledger is `backend/data/custody.sqlite3`, created locally. Both the enrollment CLI and server must use the same database (optional `TRACELENS_CUSTODY_DB`). Only token hashes, file fingerprints and custody records are stored by this ledger; file contents are not retained by it. Revoke compromised or unused account credentials with `python -m app.forensic_engine.custody_store revoke DEVICE_ID`. Historical events are retained after credential revocation.

A transfer requires a sender's offer and the authorized recipient's confirmation with matching file bytes. The system does not send files itself or verify the network transport path. The original registering account and current custodian can access the history. Independently retain authorized ledger head checkpoints to detect later rewrites or truncation; an internally consistent hash chain alone cannot establish immutability.

## Forensic report export (Phase 4.7)

From `backend/`, start the local server on port 8002 with C2PA disabled for routine development. Export the PDF and JSON from a single fresh analysis to share a report ID and evidence digest:

```cmd
if not exist reports mkdir reports
curl.exe -fS -X POST "http://127.0.0.1:8002/api/v1/reports/generate?format=bundle" -F "file=@D:/TraceLens/sample_files/original.jpg" -o reports\investigation.zip
```

The archive contains `report.pdf`, `report.json` and `SHA256SUMS.txt`. PDF is a bounded summary; JSON retains the structured analyzer output (non-finite numbers are explicitly normalized to null). Each standalone request runs a new analysis and creates a new report ID. The canonical JSON payload SHA-256 is distinct from the source-file SHA-256 and the downloaded artifact SHA-256 in the `X-Report-SHA256` response header. Hashes are not signatures or independently trusted timestamps.

Optional custody evidence requires `TRACELENS_ENABLE_CUSTODY=1`, a valid bearer credential belonging to the registering account or current custodian, a `custody_file_id` multipart field, and matching uploaded file bytes. No automatic tracking or custody registration occurs. An optional `expected_head` independently retained checkpoint is compared and its result reported. C2PA remains disabled except for controlled offline testing. Reports are sensitive and must remain outside Git. Input limit: 20 MiB; structured JSON limit: 16 MiB. These are application-level limits, not parser isolation or pre-multipart request limits. PDF uses built-in portable fonts and displays non-ASCII as escape sequences. Comparison-report export is deferred; the existing compare API remains available.

## Testing

From `backend/` with the virtual environment active:

```cmd
python -m pytest tests -v
```

Latest user-supplied Windows test run at the v0.4.6 milestone: **69 passed, 1 warning in 7.35 seconds** (Python 3.14.5, pytest 9.2.0).

| Test suite | Passed |
| --- | ---: |
| Unified provenance | 7 |
| Timeline | 10 |
| Location | 16 |
| Device | 12 |
| C2PA | 11 |
| Custody | 13 |
| **Total** | **69** |

Phase 4.7 adds 14 report tests, which passed in the generation environment (Python 3.13, mocked analyzer with real FastAPI route and SQLite custody store). The expected combined Windows suite count is 83; the full local integration result must be verified before tagging v0.4.7.

The warning concerns Starlette TestClient/HTTPX deprecation. These are the six current automated suites, not a claim of exhaustive testing of every parser, algorithm or deployment configuration. C2PA unit tests use simulated SDK responses; controlled native and API tests were also performed. The custody suite includes authorization, consent, file mismatch, consecutive transfers, revocation, persistence and ledger integrity tests. Some manual sample generators require local fixtures and may use absolute Windows paths. Private evidence is intentionally excluded from the repository.

## Evidence limitations and security

- Metadata is editable. Recorded capture times, location and device names are not independently verified facts. Missing values remain unknown.
- Image similarity and tamper indicators are heuristic; they do not conclusively establish manipulation or authenticity.
- PDF revision recovery is limited to retained, parseable incremental history. A rewrite may remove prior revisions.
- Signature integrity, signer trust and permitted post-signature modifications are distinct findings.
- C2PA validates available signed claims under a configured policy; it cannot recover all omitted history or determine AI origin from absence of credentials.
- Custody records represent consenting logical accounts and server-recorded events, not verified physical hardware, exclusive possession or hidden historical transfers.
- This prototype needs parser isolation, enforced network restrictions, pre-parser upload limits, stronger authentication, HTTPS, protected audit checkpoints, retention controls and a production security review before deployment.
- Do not commit private evidence, access tokens, signing keys, local databases or generated investigation reports. Use controlled synthetic fixtures and revoke exposed credentials.

## Roadmap

| Milestone | Status |
| --- | --- |
| 1–3: Core metadata, image and PDF forensics | Implemented prototype |
| 4.1–4.4: Provenance, timeline, location and device intelligence | Implemented prototype |
| 4.5: C2PA verification | Implemented; controlled offline only |
| 4.6: Consent-based file custody tracking | Implemented; 13 custody tests passed |
| 4.7: Unified PDF and JSON forensic reports | Implementation provided; Windows integration verification required |
| 5: Frontend dashboard | Planned |
| 6: PostgreSQL, user authentication and evidence management | Planned |
| 7: Explainable AI-assisted forensic intelligence | Planned |
| 8: Security hardening, end-to-end testing, CI/CD and deployment | Planned |

## Development workflow

At the end of each stage: run automated tests and manual checks, update README and CHANGELOG, review staged files for secrets and private evidence, commit the verified changes, push to the intended GitHub branch, verify the remote and tag significant milestones. Do not mark planned functionality as implemented or publish unverified test results.

## Author and license

Maintained by Satyam Prasad ([SATYAMP023](https://github.com/SATYAMP023)).

No license has been selected for this milestone. Third-party dependencies retain their respective licenses. Confirm licensing and distribution rights before public release.
