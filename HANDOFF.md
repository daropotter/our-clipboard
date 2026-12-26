# Our Clipboard — development handoff

Snapshot: 2026-12-22, Europe/Warsaw. Repository content and PRs use English; conversation with Daro uses Polish.

## Start here

The next agent should first add the missing native macOS dictionary-parser regression tests from Corax's review of PR #56. This is a clear, independent increment and does not require waiting for more physical desktop testing. In parallel, prepare the remaining lock/suspend validation and investigate the runtime limitations below. Do not interpret pending hardware validation as a reason to stop all development.

Repository baseline verified before opening the handoff PR:

- Repository: <https://github.com/daropotter/our-clipboard>, public, MIT, Rust 2024.
- Local directory: `/home/daro/work/our-clipboard`.
- Local branch: `main`; local HEAD and fetched `origin/main`: `f0fb8b7f5b4fbd2a6dc653a4c7cfc6e48ecdc295`.
- No open PRs existed at that baseline. The working tree was clean before creating this file.
- Latest merge: [#56](https://github.com/daropotter/our-clipboard/pull/56), implementation `12f28f819adb6ed541eab5a5b04f134a759ae7f0`.
- #56 has 24 successful checks including post-merge retargeting. The earlier pre-merge report was 23/23. No tests were rerun merely to write this handoff.
- Corax's final #56 verdict was **no blockers, with a parser-test suggestion**, not an unconditional LGTM. See the first work item below.
- PR #57 on `docs/development-handoff` is a temporary context-transfer container only. **DO NOT MERGE this PR into `main`.** Including these files on this branch is not a decision to include them in the maintained repository documentation. Start implementation branches from the current `origin/main`, not this handoff branch; read or copy the context without merging the handoff files.

Refresh GitHub, branches and CI on resumption. Historical temporary directories, artifacts and Docker images are conveniences, not durable dependencies.

## Canonical context and working rules

Use the `second-brain` MCP server at session startup: `list_vaults_tool`, `get_vault_conventions_tool`, then read `_System/Agent Instructions/universal.md`. Search before history-dependent answers. The main project capture is `00 Inbox/Our Clipboard - repo and PR workflow.md`; it contains dated history, not a single timeless status. The physical-test reports recorded below supersede older capture entries that still describe those results as pending.

Write durable updates only to `00 Inbox/`, as `type: capture`, `status: inbox`, preserving `created` and updating Warsaw-local timestamps. Check duplicates; use fresh revisions for edits. Never access `99 Private/`. Do not use the known-broken frontmatter/tag mutation helpers; use text patches for metadata. If MCP is unavailable, state that explicitly rather than inventing remembered facts.

[ZALOZENIA.md](ZALOZENIA.md) is the original Polish working-requirements document, attached only for context transfer in the non-merging handoff PR. Daro clarified on 2026-12-22 that there is **no decision to publish either handoff file as maintained repository content or merge this PR into `main`**. The instruction to keep working assumptions out of implementation commits and `main` remains in force; this temporary handoff branch is a scoped exception for transfer only. Preserve its working status: distinguish established choices from recommendations and items marked for clarification. Attachment does not approve proposals or turn pending decisions into implemented behavior. Keep the Git ignore entry and Docker build-context exclusion.

Execution conventions:

- Work autonomously in small, working PRs. Every increment must function and pass relevant checks.
- Never merge or enable auto-merge; Daro merges. Stack dependent PRs on the preceding unmerged branch. Independent PRs can target the current base directly.
- The merged-PR workflow retargets children to the parent's actual merge target. Do not hardcode `main`. Inspect resulting bases; token-driven retargeting does not itself guarantee new Actions runs.
- Existing explicit authorization covers the ongoing repo/PR workflow; do not repeatedly ask to push ordinary implementation PRs.
- Triage review/conflicts/CI using the `autopilot` skill when appropriate. Read actual failed logs. Do not weaken assertions, hide failures with retries or claim approval before it exists.
- Defer unresolved product decisions while independent work remains; ask one batch of concrete questions only when dependent work is genuinely blocked.
- Both real desktop machines may initiate outgoing connections but **must not listen**. Do not enable incoming SSH, open workstation ports or relax firewalls. The old SSH pilot is not the path for Daro's machines.
- Run native clipboard/keyring integration and listener-based tests only in disposable containers/CI stores. Do not touch the user's host clipboard or keyring through agent tools. Daro performs the explicitly guided physical tests locally.
- Do not print or commit credentials, private keys, clipboard contents, provider errors or raw session dictionaries. Secret paths may be documented; secret values may not.
- Do not redeploy stage or change production as part of routine client development. The historic stage deployment was explicitly authorized, not a standing instruction to alter infrastructure.
- Prefer isolated worktrees when changing code. Do not delete unknown offer files or old worktrees. Earlier sessions shared build artifacts across worktrees; verify paths and never rebuild shared binaries with another feature set during an executing test.

## What is implemented

### Clipboard and observation

Plain-text validation, Unicode/multiline preservation, rejection of empty/NUL/invalid text, and a decimal 10,000,000-byte limit exist. Native clipboard adapters and notification/origin handling exist for X11, Wayland data-control, macOS and Windows. GNOME has a separate Shell extension/adapter path. Own-write markers suppress echo; startup contents are not automatically published; same-text new copy actions are distinct events.

Adapter availability is not equivalent to an end-to-end supported client. The supervised relay pilot targets X11/macOS, with an explicit experimental Wayland mode. Windows adapter tests do not establish a Windows relay pilot. GNOME adapter tests do not establish a GNOME relay pilot.

### Protocol and state

- Persistent Ed25519 device keys in native OS credential stores; public metadata/profile locks on disk. Explicit `identity init`/`show`; no silent key replacement or plaintext fallback.
- Canonical signed text events, replay/context checks, deterministic Lamport/device ordering and immutable original TTL.
- Suspend-aware boot clocks, signed calibration samples and conservative age/uncertainty checks. No unverified UTC fallback.
- Durable admission primitives using SQLite, reservation-before-signing/publication, fail-closed storage errors and restart rules. Their existence does not make the supervised pilot a persistent production daemon.
- Actual clipboard application is distinct from logical selection. Signed receiver application receipts and per-target progress exist; buffering or a send is not a successful application ACK.
- Bounded latest-event retry/Idle buffers; expiry releases pending data. Resume never renews TTL.

### Outbound-only pilot and transport

Both clients initiate WSS connections to a separate relay. Outer TLS verifies relay hostname/CA/access; independent pinned inner peer TLS protects clipboard traffic end to end. Relay/Caddy transport access does not confer peer trust or group membership.

Fresh public offers, independent full fingerprints and explicit `--replace-clipboard` consent are required. Stable signed offers use `--identity-profile`; `peer trust` creates immutable owner-signed named approvals; `--peer-name` selects an existing exact key pin. There is no implicit trust-on-first-contact enrollment. Fresh offer exchange is still manual on every new process/session.

`--reconnect` recovers only the same still-running application session, preserving peer identity, counters, original TTL and clock revalidation. A process restart, manual Pause or changed peer is not transparent session restoration.

### Operator-facing controls

- Strict launch JSON: `pilot --config FILE --replace-clipboard`.
- `pilot config-check --file FILE`: syntax/options only.
- `pilot preflight --file FILE`: existing local identity/trust/paths/credential format; no transport or native clipboard initialization, and no READY claim.
- `pilot pause --file FILE`: exclusively creates the configured empty Pause marker; never replaces existing entries.
- `pilot controls --file FILE`: marker metadata snapshot, not process acknowledgement.
- `--status-json` / `status_json:true`: versioned content-free JSONL. Drain stdout continuously; output errors stop the runtime. No clipboard payloads, names, addresses, hashes or credentials are emitted by the schema.
- `relay-check --relay URL`: outer WSS/TLS/access check only, no room/peer/delivery certification.
- `doctor --session`: point-in-time session diagnostic on X11/macOS, no clipboard data access.

Idle preserves the live session and at most the latest eligible remote event, suppressing local observation/application/publication. Resume rebaselines observers; copies made locally during Idle are not replayed. Pause ends the session and discards buffered text. Fresh processes/offers/quiet time are required afterward. An existing native ownership handle is not an OS-level privacy barrier.

### Experimental system gates

Linux/X11 `--logind-idle`: unique login1 owner/session binding, caller UID and local X11 fallback binding, strict property checks, 200 ms method timeouts, about 75 ms polls, 300 ms cache age. Consecutive fresh Active observations spanning at least 75 ms are required. Idle/Unknown gate immediately when observed. A service replacement cannot silently rebind/unlock. The property queries are not an atomic physical-lock snapshot.

macOS `--macos-session-idle`: CoreGraphics session snapshots surround the IOKit lock read. Required state includes caller UID, on-console/login completion, explicit `IOConsoleLocked=false` and matching snapshots. #56 additionally requires the CoreGraphics audit ID to match the process kernel audit ID before/after the observation, pins that binding, and permits absent console-set metadata. Available console-set data remains a typed, pinned additional check. Default/missing/foreign/changing audit IDs fail closed. Native calls are not cancellable; cache age remains bounded, not native execution time.

`IOConsoleLocked` and supplemental lock-hint fields are experimental registry schema, not a supported Apple lock-state contract. Neither gate certifies a zero-latency OS security boundary or recalls already executing native calls/queued frames.

Wayland relay mode requires explicit `--experimental-wayland` / `experimental_wayland:true`; it never falls back to XWayland/GNOME, including after Idle rebaseline. `--logind-idle` remains X11-only and cannot be combined with this mode. Sway 1.9 and KWin 6.3.6 have isolated WSS pilot coverage.

## Evidence: confirmed versus still pending

### Physical tests reported by Daro

1. Earlier supervised X11 ↔ macOS tests through stage were reported successful after deployment. The exact revision and scenario list were not supplied. Preserve this positive smoke-test result without promoting it to certification of later signed identity, saved-peer, reconnect, lock or suspend features.
2. At initial lock validation, Linux `doctor --session` was reported correct on the unlocked desktop. No physical X11 lock/unlock/suspend result was subsequently provided.
3. MacBook Air running reported macOS **27.2, build 26B123**, at `a7ee638`, returned Unknown despite being unlocked. Filtered diagnostics found a missing `kCGSSessionConsoleSetKey`; required UID/login/console booleans and IOKit lock boolean existed. Audit ID was numeric; the alternative session-ID field was absent. No raw identifiers were collected.
4. After pulling merge **`f0fb8b7`** and rebuilding, Mac `doctor --session` returned **Active**. This confirms the revised audit binding succeeds on that tested desktop.
5. Daro then reported one physical Mac cycle **Active → Idle → Active**. This confirms one lock/unlock cycle through repeated standalone diagnostics.
6. The last instruction asked for two more lock cycles and sleep/wake, including 20 seconds awake but still locked. **No result has been supplied for those steps.** Do not mark them passed or automatically repeat the whole initial diagnosis.

The diagnostic loop starts a new process/policy on every iteration. It does not validate continuous pinning, cache expiry or observer rebaseline in one long-lived pilot. A gap during sleep is expected; if execution resumes only after unlock, post-wake locked-state behavior is inconclusive.

### Automated evidence

CI covers Linux/macOS/Windows builds, default/headless lint and tests, native platform adapter/store tests, private X11/Sway/KWin/GNOME adapter fixtures, real WSS/two-X11 pilot, signed identity/approval/launch reload, Idle/TTL/Pause, reconnect and the shipped relay container. Consult `.github/workflows/ci.yml` for current commands, image prerequisites and feature variants.

#56's macOS job actually executed `native_self_audit_token_is_available_without_clipboard_access` and `absent_console_requires_a_matching_pinned_process_audit_session` successfully. Evidence: run `42883404188`, macOS job `130065332193`. Native execution on that runner is not physical validation on macOS 27.2. The tests still miss the native dictionary-parser regression described next.

No new physical results, stage reachability checks or fresh full test runs were obtained when writing this document.

## Immediate work queue and spikes

These are recommended next increments, not claims that unimplemented behavior already exists. Each spike should leave a reproducible test/fixture or a brief decision record with evidence and explicit limits. Implement the smallest working result in its own PR; stack only actual dependencies.

### P0 — Native dictionary-parser regression (independent, do first)

Corax's [#56 review](https://github.com/daropotter/our-clipboard/pull/56) points out that the pure policy test constructs `Observation` directly. The generic native-read test ignores its resulting state. Reintroducing the original required-console parser bug could therefore keep tests green.

Extract dictionary parsing from `session()` in `src/macos_session/native.rs`. Build synthetic native CF dictionaries and assert:

- Absent console-set parses as `console: None` with otherwise valid required fields.
- Present numeric console-set parses normally; present wrong-typed console-set is rejected.
- Missing/wrong-typed audit ID and other required fields are rejected.
- Existing exact CFBoolean/CFNumber rules and optional lock-hint semantics remain intact.

Acceptance: an assertion fails if console-set becomes required again; native macOS CI runs the tests. Do not assert that hosted CI has a GUI session. This can ship without Daro performing any additional tests.

### P1 — Continuous physical lock/suspend validation (needs desktop participation)

First request only the outstanding two Mac lock cycles and sleep/wake result. Do not claim Linux lock behavior from its unlocked diagnostic. Prepare the equivalent X11 procedure using the actual desktop/locker. Capture version/commit, transitions, approximate boundary times and inconclusive periods, never raw session dictionaries or clipboard text.

Then validate one **long-lived** observer/pilot: stable audit/login1 binding, startup while gated, lock/unlock, suspend/wake while still locked, and explicit handling of source/binding loss. A metadata-only bounded watch mode or test helper is a useful spike if current diagnostics cannot observe this without enabling clipboard work. Do not silently make periodic new processes stand in for continuity.

After the observer checks, run a separately supervised synthetic-text X11 ↔ Mac pair with both system gates enabled. Verify no application/ACK while gated, one eligible latest event after resume, no expired event after TTL, no replay of Idle-era local copies, and Pause termination. Fresh copies after resumption should synchronize normally. Use the existing stage only with provisioned credentials and explicit consent; keep all client connections outbound.

Acceptance is scoped to the tested machines/OS/locker and scenarios. Any persistent Active while physically locked is a failed result. Unknown is conservative gating, not proof of correct unlock detection. User inactivity/absence should not block P0/P2/P3 work.

### P2 — Investigate intermittent private credential-store failure (independent)

During #50 CI, identities initialized but later pilot `open_existing` calls reported store unavailable/locked before offers. It passed unchanged locally and on retry at the same SHA. A later 100-read concurrent stress attempt did not reproduce it. **Root cause is still unknown.**

#52 added `tests/identity/credential_probe.py`, fixture-only fixed-enum diagnostics for existing service/default collection/owner change. It requires the private marker and Unix-only bus address, never activates/unlocks/services items, omits backend output and preserves the original failing exit/exception. It is not a production retry/recovery fix.

Use repeated isolated signed-pilot/identity fixture runs to collect evidence at the original failure boundary. If a failure recurs, distinguish service disappearance, locked/missing collection, owner replacement and identity-open behavior without querying secrets. Add a deterministic fixture only after identifying the condition. Never replace keys, add speculative retries or weaken test assertions.

Historical failing run: `40799706788`, jobs `123204597029` (device-signed) and `123204597051` (logind). Old `/tmp/clipboard50-*.log` files may no longer exist; use GitHub retention if available.

### P3 — Session sample coherence and real clock/network behavior

The other #50 intermittent failure was unexpected Active during simulated non-active states (`System Idle wrote native clipboard`). #51 guards isolated Active pulses with fresh consecutive confirmation. The exact original cause remains unconfirmed. The fake login1 getters reread a mutable state file independently, and production session/manager reads are separate too. Do not label the hypothesis as established root cause or the guard as atomic sampling.

Spike a deterministic transition-controlled login1 fixture to expose mixed-generation observations and delayed/error responses. Preserve source/UID binding, immediate conservative gating, 300 ms freshness and no clipboard work while gated. Document what consecutive confirmation can and cannot guarantee.

Separately validate deployment clock assumptions around real suspend, Wi-Fi changes, VPN and outages. Current example assumptions include 1000 ppm relative drift, 1 ms granularity, RTT at most 100 ms and 20-second calibration lifetime. They are configured test assumptions, not measured hardware guarantees. Use synthetic data and separate pure/isolated timing tests; do not change the host clock. Reconnect must refresh calibration and retain original expiry. Transport loss, authentication rejection and clock uncertainty must remain distinct outcomes.

### P4 — Native I/O bounds before unattended operation

Reads on some native backends allocate before applying the 10 MB limit; native clipboard owners and session frameworks can block. DNS resolution can outlive setup cancellation. Existing loop/worker deadlines do not cancel every OS call. JSON status output is synchronous and must be drained.

Spike controlled oversized/stalled-owner fixtures and blocked diagnostic/transport paths. Establish measured allocation/liveness limits and ownership semantics before choosing bounded adapters, isolation or cancellation strategies. Acceptance must include retained clipboard ownership, no false ACKs, responsive Pause where feasible, and honest documentation of uncancellable operations. Do not promise hard real-time guarantees or exactly-once native effects after partial failure.

### P5 — Platform completion and persistent runtime design

- GNOME pilot: existing Shell/adapter tests are not integration. Evaluate permissions/extension lifecycle, own-origin markers, observer rebaseline and error recovery in a disposable GNOME session. Add a separate opt-in pilot only after the actual WSS/ACK/Idle/TTL flow works. Never silently route native data-control mode through GNOME or X11.
- Physical Wayland ↔ Mac: Sway/KWin ↔ Xvfb CI does not establish this pair. It is a later manual test lane, not a prerequisite for unrelated X11 fixes.
- Windows pilot: assess missing runtime/session-gate integration separately from already tested adapters and credential storage. Agree on the intended product platform scope before declaring support.
- Persistent runtime: map current memory-only live session, manual fresh offers, durable admission primitives and OS identity lifetime. Prototype explicit startup/recovery/stop boundaries without enabling background clipboard access by default. Keep recovery, membership and consent decisions explicit; a UI shell alone does not complete this design.

### P6 — Pairing, membership and routing prerequisites

The working assumptions describe six-digit pairing, groups/admin authority, membership changes and multi-hop delivery. These are not supplied by named peer approval, a public room ID, relay access tokens or signed ACK foundations.

Prepare small design spikes for: explicit pairing state/expiry/confirmation; authenticated membership snapshots and revocation behavior; three-node native delivery with unchanged signed event bytes, original TTL, deduplication and per-recipient receipts; discovery that never grants trust; and manually configured relay failover. Use established libraries/protocols rather than inventing cryptographic constructions. Do not turn recommendations in `ZALOZENIA.md` into shipping policy without confirmation.

Before production enrollment depends on them, batch questions about invitation authority, group merge/conflict policy, role/delegation/revocation, pairing retry/reset semantics, pre-join disclosure, and relay authorization/identity policy. Multi-hop receipt foundations are implemented; production routing and a tested three-node clipboard topology are not. Internet relay scanning or automatic use of a vendor relay is outside the agreed direction.

## Stage: historical deployment, not current health certification

Endpoint: `wss://clipboard.stage.daropotter.com/our-clipboard/v1`.

The separately hosted relay was explicitly deployed and tested earlier. Recorded image revision is `fe7d0e7`; pinned image is `sha256:bf079942676abe85db0c41e206b5fa209809629f29762538c93173a9b09d9298`. The existing Caddy ingress owns public 443 and verifies the upstream TLS certificate. The relay has no published host ports and runs as UID/GID 65532 with a read-only root and restricted capabilities/resources. No later client feature required an automatic stage update.

Read `deploy/stage/README.md` for topology, installed paths, renewal and rollback. Credentials are provisioned outside the repo; `OUR_CLIPBOARD_RELAY_TOKEN` is supplied in the environment. The documented server secret is `/etc/our-clipboard/relay.env`; an operator-local copy was historically recorded at `/home/daro/.config/our-clipboard/stage-relay.env`. Do not print/read these into chat or attach `docker inspect` output. Bootstrap secret-manager migration was not confirmed complete.

The upstream public certificate was recorded as expiring 2027-10-25, while public hostname TLS is managed by Caddy. Reverify health/certificate status through the authorized operator path when a real test needs it. Never assume a historical deployment remains healthy; do not redeploy or rotate credentials to prepare this handoff.

## Source map

- `src/main.rs`: CLI dispatch, doctor commands.
- `src/clipboard.rs`, `src/watch/`, `src/origin/`, `src/session.rs`: native text access, notifications and own-origin handling.
- `src/macos_session.rs`, `src/macos_session/native.rs`, `src/logind.rs`: session policy/native observations.
- `src/identity/`, `src/peer_trust.rs`: OS keys, profile storage and named approvals.
- `src/events/`, `src/freshness/`, `src/receipts.rs`, `src/receipts/`: events, clock/admission/durable/buffer/application/receipt foundations.
- `src/transport/outbound/`, `src/transport/outbound.rs`: WSS relay/offer/transport.
- `src/transport/peer_protocol.rs`, `src/transport/pilot.rs`, `src/transport/pilot/`: authenticated protocol and supervised runtime/config/preflight/controls/status/reconnect.
- `tests/linux/run-relay-pilot.py`: shared real WSS/native fixture, including logind diagnostic states and Wayland selection.
- `examples/logind-fixture.rs`: private synthetic login1 service, not a host system service.
- `tests/identity/`: private credential fixtures, signed offers, launch/preflight/peer approval coverage and failure metadata.
- `docs/OUTBOUND-PILOT.md`: primary physical test instructions and limits.
- `docs/PILOT-CONFIG.md`, `docs/PEER-TRUST.md`, `docs/PILOT-STATUS.md`, `docs/WAYLAND-PILOT.md`: operator contracts.
- `docs/PILOT.md`: legacy SSH path; unsuitable for Daro's outbound-only desktops.
- `.github/workflows/ci.yml`, `.github/workflows/retarget-stacked-prs.yml`: authoritative automated execution recipes.

Some historical README paragraphs describe foundations before later integrations existed. Resolve apparent contradictions using the current implementation, focused guides and dated evidence. Do not use an old sentence saying OS hooks are unwired to remove existing gates.

## Verification recipes and resumption checklist

For a narrow first increment:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib macos_session::tests
git diff --check
```

The filtered policy tests run without touching host clipboard/keyring or starting listeners. Native parser/FFI tests require macOS CI. For full suites, use the existing isolated CI/container paths: ordinary `cargo test` includes loopback listener tests and is not appropriate directly on a workstation whose policy forbids listening.

The logind fixture recipe (inside an isolated Linux test environment) is:

```sh
cargo build --locked --bin our-clipboard --example synthetic-clipboard-sync --example logind-fixture
docker build -t our-clipboard-tests -f tests/linux/Dockerfile .
docker build -t our-clipboard-relay-tests -f tests/linux/Dockerfile.relay .
docker run --rm --network none \
  -v "$PWD/target/debug/our-clipboard:/pilot:ro" \
  -v "$PWD/target/debug/examples/synthetic-clipboard-sync:/helper:ro" \
  -v "$PWD/target/debug/examples/logind-fixture:/logind-fixture:ro" \
  -v "$PWD/tests/linux/run-relay-pilot.py:/run-relay-pilot.py:ro" \
  our-clipboard-relay-tests python3 /run-relay-pilot.py /pilot /helper /logind-fixture
```

For signed/Wayland/credential scenarios, copy the exact image chain, user, environment and mounts from the corresponding CI job. Do not treat a preexisting local image tag as proof that it contains the current harness.

Suggested continuation order:

1. Refresh MCP context and GitHub; preserve local artifacts and assumptions.
2. Open the small native parser regression PR; obtain actual macOS CI execution.
3. Prepare the long-lived metadata observation/physical-test lane while independently investigating credential-fixture evidence or deterministic session sampling.
4. Ask Daro for outstanding physical results in one concise batch only when needed; do not request the whole already completed Mac diagnosis again.
5. Select the next platform/runtime spike based on evidence; defer membership policy questions until an increment depends on them.
6. Update canonical memory with exact revision, evidence, limitations and the next clear action. Never claim that test presence, READY, marker existence, a send, a service process or one diagnostic cycle proves end-to-end safety.
