# Changelog

All notable TraceLens development milestones are recorded here. Version numbers are project milestones; release tags are created after testing, review and successful GitHub publication.

## [Unreleased]

### Planned

- Phase 5: React frontend and interactive evidence visualization.
- Phase 6: PostgreSQL, user authentication, role-based access and secure investigation storage.
- Phase 7: Explainable AI-assisted investigation and anomaly analysis.
- Phase 8: Parser and network isolation, production security, end-to-end testing, CI/CD and deployment.

## [0.4.7] — Forensic report export (release candidate)

### Added

- Single-file report export endpoint with PDF, JSON and ZIP bundle formats.
- Shared report IDs and canonical evidence payload digests; separate source and artifact SHA-256 hashes.
- Bounded PDF summaries, structured analyzer evidence in JSON, UTC generation time and explicit evidence limitations.
- Optional authorized custody snapshots with fingerprint matching and checkpoint comparison.
- Input and structured evidence limits, temporary-file cleanup and no-store download responses.
- 14 automated tests for report integrity, output formats, upload validation, authorization, fingerprint mismatch and cleanup.

### Verification and limitations

- Report tests passed in the generation environment; analyzer calls were mocked, custody used a real temporary SQLite database. Full Windows integration and the combined regression count remain to be verified before publication.
- PDF is a summary, not a forensic certification. Report hashes are not signatures. Comparison export and production security hardening remain pending.

## [0.4.6] — Initial repository milestone

This entry consolidates development through Phase 4.6. The earlier phases below are development milestones, not separate previously published releases.

### Added

- Core file metadata extraction, SHA-256/SHA-512/MD5 fingerprints and file comparison.
- Image similarity, compression indicators, JPEG error-level analysis and copy-move candidate analysis.
- PDF structure analysis, retained revision recovery, embedded-image metadata and digital signature inspection.
- Unified provenance model with explicit unknown and unverified evidence states (4.1).
- Advanced timeline normalization, timestamp conflicts and revision sequences (4.2).
- Location intelligence, GPS conflict detection, embedded-image scope and offline reference lookup (4.3).
- Device and software intelligence, metadata conflicts, embedded-image model grouping and PDF software history (4.4).
- Optional C2PA SDK 0.39.1 integration for supported images, embedded manifest validation, recorded actions and source ingredients (4.5).
- Optional SQLite custody ledger: consent-based local account enrollment, hashed credentials, file registration, offers, recipient confirmation, cancellation, rejection and credential revocation (4.6).
- Hash-chained audit history, authorized history access and independent head-checkpoint comparison.
- Windows startup scripts for controlled C2PA and custody testing.
- Six automated test suites and controlled local sample generation scripts.

### Fixed

- Normalized PDF signature field names to plain strings to avoid retaining parser objects during provenance copying.
- Applied numerical-library thread limits in local startup workflows to mitigate observed OpenBLAS memory allocation failures.
- Distinguished remote C2PA manifest requirements from generic reader failures without enabling remote retrieval.
- Resolved local server activation and port conflicts by configuring the server process explicitly; custody API tested on localhost port 8002.

### Testing

- Latest supplied run: 69 passed, 1 warning in 7.35 seconds on Windows, Python 3.14.5, pytest 9.2.0.
- Suite counts: provenance 7, timeline 10, location 16, device 12, C2PA 11, custody 13.
- Native C2PA tests exercised missing readable credentials, remote manifest requirements and embedded credentials reported Valid; API integration verified.
- Custody file registration verified via API; two consecutive transfers and checkpoint behavior covered by automated tests. Manual transfer completion was reported by the developer.

### Security and known limitations

- C2PA must remain opt-in and network-isolated. Remote manifest and live OCSP retrieval are disabled. Valid is distinct from Trusted.
- Custody is an opt-in localhost prototype; account IDs are not verified physical devices, and the ledger does not provide file delivery or retrospective surveillance.
- A privileged ledger rewrite or truncation may require an independently protected checkpoint to detect.
- Keep private files, credentials, signing keys, local databases and generated reports out of Git.
- A Starlette TestClient/HTTPX deprecation warning remains; dependency compatibility and clean-install reproducibility need review.
- Dedicated regression coverage for the prior PDF reader-object copying error and the remote-manifest classification should be added; existing suite counts do not include separate tests for these corrections.
- Production isolation, access controls, retention policy, end-to-end testing and security review remain pending.
