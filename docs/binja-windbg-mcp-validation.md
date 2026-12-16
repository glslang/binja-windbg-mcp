# Binary Ninja bridge validation

## Current acceptance status — 2026-09-12

Core HEVD/mountmgr bridge acceptance, Personal/external BinDiff comparison,
lifecycle checks and generic guarded ARM64 WinDbg handoff are complete. The current
surface has 22 tools. The dated sections below retain their original test counts
and capture scope; the latest preparation-race follow-up records 187 passing tests.
Native Ultimate remains tentative and does not gate Personal delivery. See the
[plan status](binja-windbg-mcp-plan.md#status--2026-09-12) for the remaining investigations
and deferred scope.

## Similarity implementation (2026-09-07)

The companion adds six optional similarity tools, bringing the full surface to 22.
The [similarity workflow](similarity.md) documents input requirements, provider
scores, cooperative cancellation, retained results, generation guards, and limits.
Implementation uses BN6's Python similarity API with no resolvers or apply calls.

Automated coverage exercises the job lifecycle, partial and unresolved results,
provider reference direction, separate build identities, disassembly alignment and
limits, stale-generation navigation, SDK tool calls and annotations, and capture
cleanup. The HTTP tool golden includes the six tools and optional navigation
generation. These tests use native-boundary doubles; they do not establish provider
accuracy or native Ultimate lifecycle behavior.

The full Python suite passed **125 tests, no skips**, including loopback HTTP,
the updated tool golden, and 31 similarity cases. Ruff lint/format checks and
documentation lint passed. Verification used Python 3.13 and the existing pinned
MCP SDK; no dependency versions changed.

A separate process inspected the installed BN6 Python API with user plugins disabled.
It reported version `6.0.10601 Personal` and cleanly returned unavailable similarity
capabilities. Personal's headless API restriction prevents a native comparison in
that process. No user binary or database was opened or edited by this probe.

`tools/similarity_capture.py` is the opt-in authenticated MCP capture runner. Native
Ultimate runs and captures, application quit with a native comparison active, and
the live similarity-to-debugger workflow were pending at this 2026-09-07 snapshot.
The later Personal lifecycle and handoff records below close the Personal gates;
Ultimate remains tentative due to cost and does not gate Personal delivery. Existing
HEVD/mountmgr results below remain evidence for the prior companion functionality;
they are not similarity acceptance results. No Rust source changed.

## Companion 0.2 refactor (2026-09-06)

The companion targets Binary Ninja 6.0.10601 Personal and Python 3.13. Its reduced surface
contains 16 tools; general inspection and editing use native MCP. The hash-pinned
`mcp==2.1.1` runtime lock was resolved for 3.13 and installed with hash checking in a fresh
CPython 3.13.15 environment. The installed application bundles 3.13.14.

- Python tests after dependency/UI/shutdown and pairing fixes: 78 passed, including original/fixed HEVD captures and a real typed-input replay; no skips.
- The official-SDK loopback test passed and checked the regenerated 16-tool golden.
- Regression tests cover binary selection independent of active view, cache invalidation,
  stale/mismatched evidence refusal, inactive-cursor pairing validation, and retired profile
  groups failing before listener startup with migration guidance.
- Ruff format/lint and documentation lint passed.
- Compact serialization of the tool-schema snapshot fell from 17,283 to 10,368 bytes. This
  compares the snapshots only; it excludes server instructions and protocol envelopes.

The [native MCP test drive](binja6-native-mcp-test-drive.md) exercised 32 of the installed
server's 75 tools. The companion has now also passed the limited UI smoke below. The completed UI
lifecycle and identified-driver acceptance results appear below.

## Pairing failure regression checks (2026-09-06)

Fault injection through the official SDK's in-memory client/server reproduced and fixed
HTTP 401/403 failures being retried when wrapped in exception groups. Direct and nested
failures now stop polling with `authentication_failed` and close the client.

Every polling-task exit resolves queued actions as unsent, including terminal session
errors, invalid structured contracts, authentication failure and explicit unpairing.
Cancelled callers are skipped. Unpairing during an active request now resolves that
request with an uncertain outcome while rejecting its queued successors; no mutation
is retried. Eight new regression cases failed before the fixes and pass afterward.

The complete Python suite passed: **78 tests, no skips**. Ruff formatting/lint and
Markdown lint passed. These are automated failure-path checks; they do not complete
the live reconnect and module-replacement acceptance gates below.

## Native dependency installation and companion UI smoke (2026-09-06)

A separate Binary Ninja **6.0.10601 Personal** GUI instance loaded the actual symlinked
checkout. Its bundled **Python 3.13.14** parsed all 28 `requirements.txt` pins, then the
plugin invoked `BNInstallScriptingProviderModules` through the registered Python provider.
The native installer populated the shared `python313/site-packages` directory. No custom
Python search path, external installer, or application-bundle modification was needed.

Binary Ninja bundles `idna==3.10`; the SDK's HTTP dependency requires at least 3.18. The
native installer successfully placed the tested 3.19 in the user package directory. The
plugin reported the required restart. After restarting the test instance, all pinned
packages were visible and the authenticated listener started successfully.

The official SDK client then verified:

- 16 tools, missing bearer credentials returning 401, and invalid Host/Origin returning 403.
- `list_binaries` returning the x64 PE fixture at base `0x0000000180000000`, timestamp
  `1788542977`, and `SizeOfImage` `12288`.
- Original-byte SHA-256 `d49bf95e9cbef15b832021dedd3827968186de3d17f9be30fad3c17e3dbc93f2`,
  matching the synthetic fixture from the native test drive.
- Explicit-binary `current_location` returning metadata with no cursor for the inactive view.
- `wait_for_analysis` completing immediately on the already idle view.
- `driver_surface` preserving import inventory success and unavailable dispatch/security/IOCTL
  sections. This synthetic PE does not provide a real-driver dispatch recovery fixture.

Live calls exposed and corrected three adapter assumptions: use `BinaryView.length`, use
its typed `analysis_state` property, and check for idle analysis after subscribing to future
completion events. Focused regression tests cover these and zipped bundled-package metadata,
shared-package conflicts, setup retries, and Stop during installation.

The dedicated test instance was closed after read-only verification. The fixture bytes
were unchanged. Existing Binary Ninja sessions were not restarted. At this stage, menu interaction,
evidence undo and close/rebase races had not yet been exercised. Active navigation and direct
WinDbg pairing subsequently passed the HEVD test below.

## Application quit verification (2026-09-06)

A temporary, environment-gated probe in a separate empty Binary Ninja 6.0.10601 Personal
instance exercised normal Qt application quit after an authenticated companion MCP call.
The process exited with code 0 in 0.327 seconds. At the quit signal, cleanup had marked
the plugin shutting down, stopped its listener thread, and left no local pairing. The
TCP port refused connections after exit. The probe was removed after the test; the
existing Binary Ninja instance was not restarted or closed.

The native command registry also confirmed the four controls with an empty binary-view
context: Start disabled while listening, Stop enabled, and Status/Connection Information
enabled. Automated regressions cover duplicate quit/exit hooks, late dependency setup,
cancelled analysis subscriptions and budgets, abandoned UI dispatch, polling-task cleanup,
and Stop arriving before the HTTP server is constructed. These checks do not establish
shutdown against a live paired WinDbg VM or force-quit cleanup.

## Live HEVD bridge test (2026-09-06)

Binary Ninja 6.0.10601 Personal and the updated Windows ARM64 WinDbg MCP service passed
an end-to-end run against the installed HEVD build with original SHA-256
`8cd7546a42fe11308e512e54282c0d8b60f8c8774ec8823c5550ba5e53ac706e`.
PE timestamp `1734099220`, SizeOfImage `585728`, and PDB GUID
`A75E3B9A77BD44C4A5C5E8F7F563A002`, age `1`, identify the fixture.

The run verified matching coordinates, three wrong-identity refusals, a complete equal
32-byte comparison, companion breakpoint installation and hit at RVA `0x87078`, stop
following, manual-navigation preservation, and run-to at the actual IL cursor `0x87098`.
A zero-access device open/close triggered the routine; no IOCTLs were sent. The test
removed its breakpoint, closed the pairing, ended the disposable session and released
the guest. This runtime access observation used SYSTEM, not an unprivileged user.

The test exposed and fixed loss of the selected cursor when macOS deactivates Binary
Ninja. The sole window's selected tab remains available; multiple inactive windows are
still refused as ambiguous. Real adapter output now covers 108 HEVD functions and is
replayed offline. Dispatch registration, import inventory and bounded traversal succeed;
the initial IOCTL input failure was subsequently fixed using the actual database layout.
The ordinary map now recovers all 29 cases for this build, with no unresolved entries,
verified against independent ARM64 branch evidence and through authenticated MCP.
The original partial capture is retained alongside the successful capture and a real
input-layout replay. Buffer sizes remain unproven; no IOCTLs were executed. Callbacks shared
with other major functions and missing layouts remain conservative. The companion repository
contains `docs/hevd-e2e.md`, selected structured results, both captures and the opt-in
`tools/hevd_e2e.py` runner.

## WinDbg verification (2026-09-05)

Verification used an isolated temporary checkout on the running Windows ARM64 debugger VM,
after rebasing the WinDbg changes onto upstream `2f9cce0` (2026-09-05).
The VM's working checkout, release executable, and live kernel sessions were left untouched.
The native-MCP refactor changes no Rust source; these WinDbg results remain the verification
record for the existing guarded coordinate/memory contracts.

| Check | Result |
|---|---|
| Rust formatting | `cargo fmt --all --check` passed |
| Windows cross-target lint | x64 and ARM64 `cargo clippy --all-targets` passed; expected missing PE-resource compiler warnings on macOS |
| Windows unit suite | 695 passed, zero failures |
| Windows protocol suite | 104 passed, 12 explicitly ignored manual tiers; both surface goldens regenerated and checked |
| Enabled debugger tier | `WINDBG_MCP_SMOKE_DUMP=1 cargo test --test mcp_smoke -- --nocapture`: 104 passed, 12 ignored, 149.74 seconds |
| Bridge debugger smoke | Mapped location, guarded memory bytes, and mismatched-identity breakpoint refusal passed |
| Result budgets | Current location: 284 B structured, 427 B wire; 32-byte memory result stayed below 400 B structured |
| Documentation | Repository Markdown lint passed |

The enabled debugger run still prints skips for separately gated TTD/live-kernel checks
and for the absent x86 worker. It does not establish those workflows. No `!analyze` extension
bundle was added to the isolated build. The new bridge assertions themselves ran against
the checked-in dump and did not skip.

## Binary Ninja compatibility evidence

Before the 0.2 refactor, core API and native UI type signatures were inspected locally
against **5.3.9757 Personal** with Python 3.10, including file/view enumeration,
main-thread scheduling, completion events, undo APIs, relocation ranges, and UI notifications.
The public API intentionally refuses `binaryninjaui` in a headless context. Signature
inspection is not a substitute for running the adapter inside the application.

## Mountmgr and remaining live acceptance (2026-09-06)

The complete ARM64 mountmgr 10.0.26100.1 fixture pins SHA-256
`734b4a45381ca6850d827f895e86e50ad03a882689483510402d96757fe15497`, PE/PDB identity,
explicit type prerequisites, 184 functions and independent instruction/table evidence.
All 93 code/site records match the adapter and authenticated MCP: 48 host/silo routes for
24 recognized codes and 45 explicit default-rejection table slots. Three jump tables and
real branch shapes are retained. Exact buffer sizes remain unproven. The ordinary map
succeeds; the composite retains partial security and bounded traversal results.

The companion's [mountmgr report](https://github.com/glslang/binja-windbg-mcp/blob/main/docs/mountmgr-e2e.md)
contains the full mapping, structured results and reproduction tools. It is separate from
the older abbreviated WinDbg walkthrough, which used a different build.

Live checks passed for equal bytes, breakpoint/hit at RVA `0x18eb4`, following, manual
navigation, run-to at `0x18ec4`, and successful completion of a read-only query. Independent
SYSTEM and standard-user tests confirmed mountmgr access restrictions, the live DACL and
namespace, and successful standard-user `QUERY_AUTO_MOUNT` on a zero-access handle.
HEVD standard-user opens also succeeded; no HEVD IOCTL was sent.

Real GUI acceptance covered evidence undo, cache invalidation after native symbol/type
edits, Start/Stop/restart and disabled menu states, busy-analysis cancellation/completion,
rebase, stale responses, close and reopen. A forwarding fault proxy verified reconnect
module validation, terminal authentication failure and an uncertain breakpoint timeout
with exactly one forwarded mutation. A disposable DLL loader replaced the paired image
at the same address; all guarded actions refused without changing breakpoints or IP.
Normal GUI quit while paired closed the listener/client and preserved the debugger
session, which was explicitly released afterward. Temporary users and loader files were
removed, and the test guest was resumed.

Live testing exposed and fixed generic goto/fallthrough/block case destinations, abandoned
analysis requests in the SDK's JSON-only response mode, and loss of HTTP 401/403 identity
through SDK error normalization. Regressions now use the actual HTTP transport. The final
Python suite passed **88 tests, no skips**; Ruff formatting/lint, independent routing replay
and Markdown lint passed. No Rust source changed in this acceptance pass.

A temporary probe crashed the owned BN instance by passing an invalid object to a native
UI binding. The fixture/database survived; the test restarted and completed using valid
registered UI actions. The probe is not part of the delivered plugin.

## Acceptance scope

The previously outstanding mountmgr and live lifecycle gates are completed for these
identified ARM64 HEVD/mountmgr builds in Binary Ninja 6.0.10601 Personal. These results do
not establish recovery for other builds, runtime execution of every static case, silo
runtime behavior, force-quit cleanup, or other Windows security configurations. Partial
security recovery and bounded sink traversal remain explicit supported outcomes.
Structured `reachable_from_dispatch` subsequently completed windbg-mcp item 60 on
2026-09-10; broader coverage import and report export remain deferred as specified
in the [plan](binja-windbg-mcp-plan.md).

## Personal similarity validation — 2026-09-08

An isolated BN 6.0.10601 Personal GUI loaded the ABI-187 export helper and compared
synthetic x86-64 PE fixtures with a locally built BinDiff 8 CLI. Identical and
relocated pairs each matched both functions. The changed pair matched two functions
and reported its additional function as unmatched. Textual differences and target
navigation passed; function names, types, comments, bytes, generations and identities
remained unchanged. All 172 tests passed, along with Ruff and helper build checks.
The reproducible probe is `tools/similarity_gui_smoke.py`; reviewed results are in
`tests/fixtures/similarity/personal.json`.

The helper compiled against SDK commit `2ddf304b3275aa184e95570404539cbc4beb64c6`
and its pinned BinExport submodule. Validation used the SDK's BinDiff fork commit
`a83d07f038463839533ee91f487fff701537a309`, with the one-line `MutexLock(&mutex)`
compatibility adjustment required by its pinned Abseil. This temporary CLI was not
installed or bundled. It does not establish compatibility with every BinDiff build.

Personal and native Ultimate capabilities are reported separately. Ultimate remains
unavailable on this installation. The live similarity-to-WinDbg operation subsequently passed on a disposable ARM64
fixture; see the handoff acceptance below.

## Personal lifecycle acceptance — 2026-09-11

Real GUI acceptance now covers cancellation during export/matching, active comparison
closure, comment-edit invalidation, rebase, actual target-tab closure, listener
restart, and application quit during export/matching. The
[lifecycle record](https://github.com/glslang/windbg-mcp/blob/main/docs/similarity-lifecycle-acceptance.md)
contains the observations and captures.

The final close-view test exposed BN's event ordering: `OnAfterCloseFile` fires
before the closing file disappears from the open-file registry. The callback now
invalidates that file's tracked sessions immediately. The corrected run stopped
the comparison as stale and refused navigation to the closed target. A regression
test reproduced the original failure; all 181 companion tests and Ruff pass.

Rebase changed the actual target base and refused old-generation navigation without
moving selection. Listener restart terminated/reaped an active BinDiff process,
closed the old port, served authenticated MCP requests on a new listener thread,
and ran another comparison. Each final GUI run exited normally after cleanup.
Disposable profiles suppressed the first-run wizard to avoid the independently
confirmed [BN startup-quit bug](https://github.com/Vector35/binaryninja-api/issues/8549).

The restarted securekernel comparison retained its known eight unresolved rows.
The subsequent exporter follow-up below resolved them without changing the import
guards. Guarded WinDbg handoff passed in the subsequent fixture capture below. Ultimate acceptance remains tentative and
does not gate Personal delivery.

## Personal WinDbg handoff acceptance — 2026-09-11

Two benign ARM64 builds passed real GUI export and external BinDiff with three
matches and complete coverage. Through authenticated MCP, navigation to a target
match fed the existing pairing and guarded debugger tools: all 16 runtime bytes
matched, run-to stopped at the chosen function, and a breakpoint hit a second
matched function. The reference build's identity was refused by read, breakpoint,
and run-to operations. ASLR changed the runtime base; target RVAs still resolved
correctly.

The owned process/session and SSH tunnel were closed, the session inventory was
restored, and BN exited normally with no listener thread left. No product changes
were required. The [handoff record and capture](https://github.com/glslang/windbg-mcp/blob/main/docs/similarity-windbg-acceptance.md)
include identities, tool responses, source hashes, and a corrected probe assertion.
This closes generic Personal handoff acceptance. It does not establish live
securekernel/CVE execution. The component's eight omitted rows were resolved
separately in the exporter follow-up below.

## Personal similarity on BN 6.0.10905 — 2026-12-16

A BN 6.0.10905 Personal GUI ran the companion at `aa2bcca`, the head of the merged
pull request #19. Its similarity, export and bootstrap code is identical to `main` at `0947537`;
only its dependency pins are older. The listener first refused to start, because
ten packages in BN's user `site-packages` were older than those pins. They were
installed from `requirements.lock` with hashes, using BN's bundled Python and the
same `--target` directory as BN's installer, and the superseded `dist-info` folders
were removed.

`similarity_status` reported the native backend unavailable, requiring Ultimate.
The export helper was available with export ABI 1 and core ABI 187. The external
executable was missing until a BinDiff 8 CLI was rebuilt as described in
[Personal setup](similarity.md#personal-setup) (SHA-256
`76fa94adf7e5a11e1baf7787e4adf3294ea6a46090d8643bc1a5bb5aa167a266`).

The external backend then compared three real Windows 11 24H2 x64 `mqqm.dll`
builds, 10.0.26100.8521, .8737 and .8875, for a CVE-2026-50447 patch comparison:

| Pair | Matches | Score below 1.0 | Unmatched reference / target |
|---|---|---|---|
| 8521 → 8875 | 5,633 | 6 | 0 / 51 |
| 8737 → 8875 | 5,633 | 6 | 0 / 51 |
| 8521 → 8737 | 5,633 | 0 | 0 / 0 |

Each run completed with full coverage, no unresolved results and no omitted
functions, in 1.5–2.1 seconds after analysis. Every input's generation, identity and
modified flag were unchanged, and every comparison was closed. Navigation to a
target match at RVA `0xd37e4` with its expected generation succeeded. Full paged
diffs were captured for the six changed matches; the one at `0xd37e4` shows an
inserted capacity check and reallocation.

The WinDbg side used windbg-mcp's guarded `read_memory`, not `pair_windbg`, on the
ARM64 debugger guest, which cannot host this x64 build in a process. It opened the
8875 file as an image target. A read at that match's coordinate equalled the file's
`.text` bytes. The same read with the 8521 coordinate was refused as a PE identity
mismatch. This exercises coordinate translation and the identity guard, not a live
read. Names, types, comments and analysis bytes were not compared before and after,
and no lifecycle checks ran. The Microsoft binaries and captures are not committed.
The skill-side record is
[windbg-mcp#575](https://github.com/glslang/windbg-mcp/pull/575).

## Securekernel ARM64 export coverage — 2026-09-11

The eight omitted functions per side were four-byte `CLRBHB` entries. BN 6.0.10601
Personal listed their basic blocks but could not decode their instructions, so the
upstream processor discarded their empty graphs. BinDiff matched address nodes;
the companion correctly retained those matches as unresolved.

The local processor now recognizes only the exact aligned AArch64 `CLRBHB` encoding
when BN rejects it, and exports its actual four bytes as a fallthrough instruction.
Wrong architectures, unaligned addresses, truncated input and other encodings do
not use the fallback. The graph-coverage and Python import guards are unchanged.

The full GUI recapture passed with 3,117 imported matches, zero omitted functions
and zero unresolved rows. Unmatched counts remained 3 reference / 26 target.
Names, types, comments, function inventory, mapped bytes, identities, hashes and
generations stayed unchanged; target navigation passed, and BN exited 0 normally.
The [follow-up record](https://github.com/glslang/windbg-mcp/blob/main/docs/securekernel-export-followup.md)
links the complete comparison and per-function diagnosis.

Coverage is complete for the captured BN inventory. This does not repair BN's own
decoder or extend its four-byte function boundaries: `similarity_diff` can still
return no instruction-text rows for those entries. It does not establish semantic
equivalence, CVE attribution, live securekernel execution, or native Ultimate support.

## Preparation-race review follow-up — 2026-09-12

View invalidation now also matches a comparison's reference/target binary IDs,
which exist before preparation publishes its view keys. Registry removal retains
that ID until invalidation completes. This stops a closing input even when a late
snapshot incorporates the close's generation change.

Six deterministic cases cover reference, target and unrelated view closure during
preparation, through both the UI notification and registry polling. Affected jobs
become stale, release preparation resources and never start the provider; unrelated
jobs still complete. Reverting the binary-ID check fails four cases; reverting the
registry-removal ordering fails the two affected polling cases. All 187 companion
tests and Ruff pass. These race tests are offline; the earlier GUI captures retain
their original source hashes and results.

## Documentation audit and test rerun — 2026-09-12

A post-rebase run passed **187 tests, no skips**, including the SDK HTTP/golden
tests. Its runtime/test sources and dependency manifests match merged baseline
[`6fc0e44`](https://github.com/glslang/binja-windbg-mcp/commit/6fc0e44beab8ac53a66fc4dd9f24d356a3bd397d).
It used a cached `uv` environment with Python
3.13.15, pytest 9.1.1 and MCP SDK 2.1.1. All 28 runtime package versions matched
`requirements.txt`. The repository `.venv` contained the runtime dependencies but
no pytest; that environment alone could not run the tests. The
[verification commands](../README.md#verification) now explicitly supply the
development tools with `uv`.

The first sandboxed run passed 181 tests; six HTTP tests failed because the sandbox
refused loopback socket binding. Allowing those sockets produced a complete pass.
After rebasing, one fake-BinDiff version probe timed out and cleanup raised a
permission error; that test passed in isolation, and the complete rerun passed
all 187 tests in 13.08 seconds. These runs verify the Python suite; they do not
replace or rerun the dated Binary Ninja GUI and Windows acceptance captures.
