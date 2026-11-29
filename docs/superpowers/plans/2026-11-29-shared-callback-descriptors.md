# Shared callback descriptors implementation plan

> Use the existing feature checkout and preserve unrelated local edits. The user authorized the shared-descriptor design in this chat; implement and verify it here.

**Goal:** Stop repeating callback descriptors in every tmpfs request while preserving request-specific evidence and offline replay.

**Architecture:** Immutable, SHA-256-addressed JSON descriptors live under `hook-coverage/callback-descriptors/`. Request v5 retains per-callback references and mutable request fields. Readers validate descriptor hashes and restore self-contained v4 payloads before validation, discovery, or saving evidence. Old artifacts remain supported. On descriptor publication failure the PHP producer retains the self-contained v4 payload. Campaign reset already removes the parent hook-coverage directory.

**Scope:** PHP producer, shared Python reader, Docker batch/individual transports, filesystem readers, focused regression tests and documentation. No plugin configs, unrelated discovery fixes, artifact deletion, or running campaigns.

**Approaches:** Repeating compressed snapshots saves space but repeats descriptors. A mutable registry risks changing historical evidence. Immutable shared descriptors implement the user's selected approach and preserve exact historical versions.

**Review focus:** concurrent atomic publication; request state isolation; missing/corrupt/path-traversal references; large JSON integers; self-contained archived evidence and legacy inputs.

- [x] Write failing tests for descriptor reuse and exact round trips, producer fallback, missing/corrupt descriptors and transport expansion.
- [x] Implement PHP externalization and validated Python loading; wire individual, batch and filesystem consumers.
- [x] Run focused and connected discovery/replay/scoring tests, PHP lint and concurrent publication checks.
- [x] Measure representative WPForms artifacts including shared-store overhead, review diff and document the new format and limits.

**Execution note:** Work directly on `feature/single-callback-baseline`, where the supplied runtime and local changes live. On 2026-11-30 the user requested committing and pushing this change; unrelated local edits and runtime output remain outside the commit.

**Verification ledger:** Initial reader/producer tests failed as expected, then passed. Added real PHP individual/batch transport checks, four concurrent publishers, PowerShell proof archival and production HookEnergyTracker regression tests. The independent review identified the latter two consumer gaps; both now pass regression tests. On 40 real recorded requests, all expanded payloads equal the originals; total JSON including descriptors fell 59.94% (52.57% including descriptor block allocation). No campaign was started and no existing runtime artifacts were removed.

**Final results:** 326 connected tests, zero failures/errors, one skip; PHP lint, PowerShell parsing and `git diff --check` passed. The wider 618-test run also exercised the coordinator; its only failures/errors were four historical methods requiring a missing Windows PHP CLI. New PHP producer/transport/concurrency tests use the existing web container's PHP with `-n`. Logs and JSON summaries are under `phuzz-main/code/fuzzer/output/diagnostics/shared-descriptor-*20261129*`. Independent reviewer rechecked the fixes with no further important findings. The existing web image was not rebuilt or restarted; the normal `phuzz.ps1` runner builds the changed instrumentation for the next campaign.

**V6 follow-up (2026-11-29):** The v5 split still repeated common request context and default callback state. V6 descriptors declare bindings to matching request-root fields and store present default values once; strict mismatches remain inline. Readers retain v5 compatibility and reject missing, duplicate or conflicting bindings. Regression tests cover exact values, types, key presence, PHP transports and PowerShell proof archival. On 40 real v5 requests, JSON fell from 8,254,550 to 5,673,474 bytes (31.27% additional reduction), plus 488,382 descriptor JSON bytes in 517 files. All expanded payloads exactly matched their v4 equivalents. Independent review found no actionable v6 issue. Live artifacts were read only; the existing web image remains unchanged until the next build.

**V6 verification:** 329 connected tests, zero failures/errors, one skip, using the existing web container for PHP producer and transport checks. PHP lint, both PowerShell script parsers and `git diff --check` passed. Evidence: `output/diagnostics/shared-descriptor-v6-final-tests-20261129.log` and `output/diagnostics/shared-descriptor-v6-size-20261129.json` under the fuzzer directory.

**Cleanup and runtime follow-up:** Removed five unreferenced instrumentation helpers, one repeated request-ID check and a stale comment. The cleanup passed 334 connected tests, zero failures/errors and one skip, plus PHP lint and diff checks. The subsequent WPForms campaign produced 2,929 valid v6 artifacts with no missing, corrupt or wrong-identity descriptor references; 40 sampled requests expanded successfully. Average retained fuzzer request size fell from 210,357 to 143,671 bytes (31.70% across different workloads). Tmpfs still filled because report files accumulated. A later 30-second bounded campaign confirmed a recreated web container remounted tmpfs empty, with 7.84 MiB retained after the test; it ended PARTIAL at the configured hard time cap. Full report reset and archival-before-reclamation remain outside this change.

**Pre-commit verification (2026-11-30):** Fast-forwarded the existing branch to remote commit `7023ae56`, retaining unrelated local edits. All 385 connected tests passed with zero failures/errors and two skips, including the updated discovery/config-export consumers. PHP lint, parsing of both staged PowerShell scripts and staged whitespace checks passed. Independent review found no important issue and confirmed unrelated ZIP-directory overrides were excluded. Test log: `phuzz-main/code/fuzzer/output/diagnostics/request-descriptor-precommit-tests-20261130.log`.
