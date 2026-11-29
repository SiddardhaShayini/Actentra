# Actentra Phase 2 POSIX Test Remediation Report

## Summary

The POSIX failures were primarily test-fixture/platform-assumption mismatches, not a defect in path canonicalization. Host-filesystem tests supplied Windows drive-letter paths, which the existing POSIX security contract correctly rejects. Separate Windows-only cases were also being executed on POSIX. Two additional issues were identified while validating the complete matrix: a POSIX `fs.list` snapshot/stat race and macOS reverse-DNS blocking during HTTP server startup.

The canonicalizer's rejection of Windows drive-letter paths on POSIX is unchanged. No release was published, no tag was created, and the Phase 2 PR remains unmerged.

## Root-cause classification

1. **Host-filesystem fixtures used foreign paths.** Tests intended to exercise workspace files, policies, receipts, budgets, warrants, MCP requests, and executor behavior used values such as `C:/work/a.txt` or `C:\work\notes.txt`. On POSIX these fail in `canonicalize` before reaching the behavior under test, propagating through envelope validation to a fail-closed HOLD. Filesystem fixtures now use `tmp_path` and native `pathlib.Path` values; path-only synthetic fixtures use the shared native-path helper.
2. **Windows-specific tests ran on POSIX.** Windows normalization, case/slash equivalence, drive containment, Windows red-team corpus, NTFS resource matching, and junction tests require Windows semantics. They are explicitly restricted to Windows instead of simulating a Windows filesystem on POSIX. The tests remain enabled on Windows.
3. **Cross-platform validation expectations were mixed with host behavior.** POSIX still rejects Windows drive-letter paths and traversal/UNC/out-of-workspace inputs. The developer usability test now treats `:` as a valid POSIX filename character and tests NTFS alternate data stream rejection only on Windows.
4. **Corpus and boundary fixtures were invalid at their source.** Benign replay corpus paths are rebased into a native temporary workspace, including backslash-spelled paths. Incident expectations retain Windows deny/ask outcomes and allow the expected fail-closed HOLD for foreign drive paths on POSIX. Policy, MCP, CLI/replay, and warrant fixtures now agree with their host workspace.
5. **POSIX directory listing had a real snapshot/stat race.** An entry can disappear between a directory snapshot and its metadata lookup. `fs.list` now skips only `FileNotFoundError` for that vanished entry; other errors and executor/policy checks remain intact. A deterministic regression test covers the race.
6. **macOS gateway startup blocked on reverse DNS.** The standard `HTTPServer.server_bind` performs `socket.getfqdn` on the bound address. The macOS runner delayed this lookup by about 35 seconds, causing both the startup budget test and the HTTP example to fail. The gateway now performs the same TCP bind without the unnecessary reverse lookup and retains the bound address as server metadata. A regression test asserts binding does not call reverse DNS.
7. **Repository test imports needed to be explicit.** Package initializers were added so an installed third-party `tests` package cannot shadow this repository's tests during imports.

## Files and tests changed

### Production and shared fixture changes

- `cli/actentra_cli/main.py` — default demo workspace, policy, and resources now use a temporary host-native workspace.
- `executors/actentra_executors/fs.py` — handles only the POSIX list-snapshot entry-disappeared race.
- `gateway/actentra_gateway/http_service.py` — avoids reverse DNS during server bind; socket binding/security checks are unchanged.
- `corpus/incidents/agent_incidents.jsonl` — records the expected POSIX fail-closed HOLD for foreign Windows paths without changing Windows expectations.
- `tests/path_helpers.py` — shared native absolute-path and corpus rebasing helpers, including backslash-form corpus entries.
- `tests/__init__.py`, `tests/chaos/__init__.py`, `tests/golden/__init__.py`, `tests/perf/__init__.py`, `tests/property/__init__.py`, `tests/replay/__init__.py`, `tests/unit/__init__.py` — make repository test packages explicit.

### Test files with host-native fixtures, platform-specific coverage, or related regression coverage

- `tests/chaos/test_chaos.py`
- `tests/golden/test_golden_sdk_cli.py`
- `tests/perf/test_resource_budget.py`
- `tests/property/test_properties.py`
- `tests/replay/test_replay_metrics.py`
- `tests/unit/test_adapters.py`
- `tests/unit/test_app_services.py`
- `tests/unit/test_budgets.py`
- `tests/unit/test_canary.py`
- `tests/unit/test_canonicalize.py`
- `tests/unit/test_causal_trace.py`
- `tests/unit/test_checkpoints.py`
- `tests/unit/test_coordination.py`
- `tests/unit/test_developer_usability.py`
- `tests/unit/test_dry_run_and_taint.py`
- `tests/unit/test_evidence.py`
- `tests/unit/test_fs_executor.py`
- `tests/unit/test_mcp_proxy.py`
- `tests/unit/test_observations.py`
- `tests/unit/test_phase5_execution_integrity.py`
- `tests/unit/test_phase5_production_trust_anchoring.py`
- `tests/unit/test_policy.py`
- `tests/unit/test_posix_fs_security.py`
- `tests/unit/test_receipt_archival.py`
- `tests/unit/test_receipts.py`
- `tests/unit/test_reporting.py`
- `tests/unit/test_security_finding_03_warrant_quotas.py`
- `tests/unit/test_security_finding_04_postconditions.py`
- `tests/unit/test_security_review_remediations.py`
- `tests/unit/test_warrants.py`

Focused regression and behavior coverage includes:

- `tests/unit/test_posix_canonicalize.py::test_posix_rejects_escapes_unc_and_windows_drive` — foreign Windows drive paths remain rejected on POSIX.
- `tests/unit/test_posix_fs_security.py::test_posix_list_skips_entry_removed_after_directory_snapshot` — deterministic vanished-entry race coverage.
- `tests/unit/test_app_services.py::test_gateway_bind_does_not_require_reverse_dns` — gateway binding does not invoke reverse DNS.
- `tests/unit/test_developer_usability.py::test_path_resource_canonicalizes_and_rejects_traversal` — native workspace traversal and host-specific colon filename behavior.
- `tests/unit/test_fs_executor.py::test_scoped_fs_blocks_windows_junction_escape_if_permitted` and Windows canonicalization/property cases — retained for Windows execution, not emulated on POSIX.
- Existing POSIX traversal, symlink escape, symlink-swap, race, nonblocking/FIFO, invalid-envelope fail-closed, MCP, and real-executor tests remain in the suite.

## Production-code changes and justification

Three production modules changed:

- `cli/actentra_cli/main.py`: corrects the default demo's host-filesystem fixture so it works on the actual host rather than embedding a Windows path on POSIX.
- `executors/actentra_executors/fs.py`: addresses a genuine POSIX listing race by skipping an entry that disappeared after enumeration. No broad exception handling or executor bypass was added.
- `gateway/actentra_gateway/http_service.py`: removes an unnecessary reverse-DNS call that caused macOS gateway startup to stall. The existing TCP bind, loopback/remote checks, authentication, TLS, and policy behavior remain unchanged.

`core/actentra_core/canonicalize.py` was not modified. Windows drive-letter paths remain rejected on POSIX. No changes were made to the real-agent demo notebook.

## Security invariants verified

- POSIX rejects Windows drive-letter paths; traversal, UNC, malformed, and out-of-workspace paths remain rejected.
- Windows-specific path normalization, containment, red-team, resource matching, and junction tests remain enabled on Windows.
- Symlink escape, swap/race, POSIX directory-fd, and nonblocking/FIFO protections remain covered; no meaningful tests were deleted.
- Invalid envelopes still fail closed before execution. MCP requests and real executor behavior are exercised with valid native fixtures.
- POSIX `fs.list` handles only a vanished snapshot entry; it does not swallow permission, policy, containment, or other executor errors.
- Gateway startup changes only avoid DNS resolution; they do not relax binding or transport security.

## Test counts

The suite gained two focused regression tests (POSIX listing race and reverse-DNS-free gateway binding), so totals differ from the baseline.

| Platform | Baseline (run 59) | Final (run 62, commit `94a60ac`) |
|---|---:|---:|
| Windows | 439 passed, 2 skipped | 440 passed, 3 skipped |
| Ubuntu | 66 failed, 374 passed, 1 skipped | 418 passed, 25 skipped |
| macOS | 67 failed, 373 passed, 1 skipped | 418 passed, 25 skipped |

The POSIX skips are the explicitly Windows-only cases. Windows' three CI skips are POSIX-only semantics. The local Windows environment also completed the full suite: **437 passed, 6 skipped**; local skips include OS/sandbox-dependent symlink privileges and POSIX-only cases.

## Local validation

- Full Windows suite: `437 passed, 6 skipped`.
- Ruff: passed (`uv run ruff check core executors gateway sdk cli tests setup.py`).
- Mypy: passed, no issues in 43 source files.
- Focused gateway startup, reverse-DNS regression, and HTTP example tests: `3 passed`.
- Focused replay, MCP, canonicalization, boundary, filesystem security, warrant, and other changed tests passed during local validation.

## GitHub Actions results

All three jobs on run 62 passed on commit `94a60ac4bb2730d14ec82f7d71541d242167e713`. Each job completed the full suite, Ruff, mypy, wheel/sdist build, and clean-venv CLI/SDK smoke tests.

- [Windows (`windows-latest`)](https://github.com/SiddardhaShayini/Actentra/actions/runs/46257543303/job/141329528486) — **success**, 440 passed, 3 skipped.
- [Ubuntu (`ubuntu-latest`)](https://github.com/SiddardhaShayini/Actentra/actions/runs/46257543303/job/141329528807) — **success**, 418 passed, 25 skipped.
- [macOS (`macos-latest`)](https://github.com/SiddardhaShayini/Actentra/actions/runs/46257543303/job/141329528633) — **success**, 418 passed, 25 skipped.

Baseline run: [Actions run 59](https://github.com/SiddardhaShayini/Actentra/actions/runs/46254308424).

## Remaining limitations

Windows behavior is verified on the actual Windows Actions runner; POSIX runners intentionally do not emulate Windows filesystem semantics. Local full-suite validation was on Windows, while Ubuntu and macOS results above are from their actual hosted runners. No release, tag, publication, merge, or Phase 3 work was performed.
