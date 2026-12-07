# Pilot plan

This plan turns the A4 build priorities into tasks with owners, dates and dependencies. The pilot must show A1 objective O4 by 12 December 2026: intake, system certificates, whole-image and content Merkle checks, one item-specific approval, working-copy release, signed custody records, and independent verification with a signed receipt, run on a controlled case with a basic frontend in two environments.

The team agreed that every pilot task is finished before the final due date, leaving time to review the work and for each member to finish what depends on others. Dates below are the day a task's pull request should be merged into `main`, after review.

## Timeline

| Date (2026) | Milestone | What must be true |
| --- | --- | --- |
| Sat 5 Dec | Repository base | This repository, its docs and its CI are on `main` |
| Sun 6 Dec | Design freeze (A1 O3) | Record schemas, trust and receipt policies, ZIP limits and the ext4 profile frozen. H1 to H8 sealed and their digest published |
| Mon 7 Dec | Foundations merged | Codec, keys, Merkle, custody chain, identity, evidence store, receiver policy and fixtures usable by everyone |
| Tue 8 Dec | Integration test | One N1 ZIP built by the package builder (FAI-7) and checked by the core verifier functions (`check_chain`, `check_members`) on a second machine, with the same record formats (A4 Appendix D, integration risk) |
| Wed 9 Dec | Feature complete | Every must-have task merged. Anything missing is named, and the cases that depend on it are marked Not run |
| Thu 10 Dec | Build freeze | Only fixes for failing mandatory scenarios after this point |
| Fri 11 Dec | Blinded batch | H1 to H8 digest checked, one blinded run, Fedora repeat of the agreed subset |
| Sat 12 Dec | Pilot cutoff and A5 handover | Results saved, report and demonstration ready |

## Faisal Alhisan (@kwmx): protocol, backend authorization, integration

| Task | Work | Depends on | Target |
| --- | --- | --- | --- |
| FAI-0 | Repository base: structure, docs, conventions, CI, Docker | None | 5 Dec |
| FAI-1 | Freeze the record schemas; build `codec`, `keys`, `merkle`; export JSON Schemas; key generation commands | FAI-0 | 6 Dec |
| FAI-2 | Custody chain build side (`entry_hash`, `append`, `checkpoint`), custody log storage, checkpoint issuing | FAI-1 | 7 Dec |
| FAI-3 | Identity: users, scrypt password hashes, sessions, roles, cases, team assignments, admin commands, API authentication | FAI-0 | 7 Dec |
| FAI-4 | Resumable uploads (docs/uploads.md) and the Python upload client | FAI-3 | 8 Dec |
| FAI-5 | +2 item approval: requests, leader decisions, self-approval block, signed grants, `approval` checks | FAI-2, FAI-3 | 8 Dec |
| FAI-6 | Working-copy release with grant recheck and logging | FAI-5, ADL-1 | 8 Dec |
| FAI-7 | Package builder: package rows, signed manifest, ZIP written once and hashed, N1 fixture helper for the integration test | FAI-1, FAI-2 | 8 Dec |
| FAI-8 | Export authorization and release: export grants, recipient and full-log check, log freeze, handoff folder, checkpoint publication | FAI-5, FAI-7, ADL-2 | 9 Dec |
| FAI-9 | +4 detached receipt and `eviseal check-receipt` (R0 to R3) | FAI-1, SAE-5 | 9 Dec |
| FAI-10 | Lead the 8 Dec integration test; repeat N1, T1, T2, P2a and N2 on Fedora; coordinate the A5 handover | All | 8 to 12 Dec |

Faisal also presents the Day 8 technical briefing: a replay of the A3 exports and an explanation of approval.

## Adel Alrashdi (@adel14saad): intake, storage, ext4 inventory, frontend

| Task | Work | Depends on | Target |
| --- | --- | --- | --- |
| ADL-1 | Evidence store: read-only originals, working copies, export folder | FAI-0 | 7 Dec |
| ADL-2 | Intake: take a finished upload, store and verify it, hash it, register the item, request the certificate | FAI-1, FAI-2, FAI-4, ADL-1 | 8 Dec |
| ADL-3 | Freeze the raw ext4 profile (6 Dec); build `ext4.enumerate_files`, `order`, `root` and the indexing service | FAI-1 | 8 Dec |
| ADL-4 | Image claim checks: `ext4.check_claim` for N3, I1a, I1b, I2 to I4 | ADL-3 | 9 Dec |
| ADL-5 | Streamlit frontend: sign-in, assigned cases, items, requests, approvals, export requests, resumable upload component | FAI-3, FAI-4, FAI-5 | 9 Dec |
| ADL-6 | Fixtures: 8 MiB ext4 image built with `mkfs.ext4 -d`, DFR-15 download and hash check, debugfs cross-check | FAI-0 | 7 Dec |

## Saeed Alzahrani (@salza93): verifier, receiver decision, evaluation

| Task | Work | Depends on | Target |
| --- | --- | --- | --- |
| SAE-1 | Freeze the ZIP limits (6 Dec); build the archive screen (S1 to S3) | FAI-0 | 8 Dec |
| SAE-2 | Receiver policy file, key ring and roster loading | FAI-1 | 7 Dec |
| SAE-3 | Core verifier: `custody.check_chain` and `package.check_members` by 8 Dec for the integration test, then the `eviseal verify` orchestration | FAI-1, FAI-2, SAE-1, SAE-2 | 8 and 9 Dec |
| SAE-4 | History checker: checkpoint validation and saved history (view 06) | FAI-2, SAE-6 | 9 Dec |
| SAE-5 | +3 receiver decision and verification report | SAE-3 | 9 Dec |
| SAE-6 | Durable receiver store: transfers, checkpoints, audit, commit before publish | SAE-2 | 9 Dec |
| SAE-7 | Scenario tests, controls, and sealing H1 to H8 (digest published 6 Dec) | FAI-7 and FAI-8 for full runs | 6 to 11 Dec |
| SAE-8 | Paired baseline runs with ProofTrail 0.2.0, timings, memory and ZIP overhead | SAE-3 | 11 Dec |

## Critical path

FAI-1 blocks every other member, so it lands first, on the day of the design freeze. After it:

- FAI-2 and FAI-3 unblock intake (ADL-2), approvals (FAI-5) and the verifier's chain check (SAE-3).
- FAI-4 unblocks the upload path in both intake and the frontend.
- FAI-7 produces the first real ZIP, which the 8 December integration test needs, together with Saeed's `check_chain` and `check_members` from SAE-3.
- FAI-8 puts that ZIP behind the export checks, which the approval and context scenarios need.

If a foundation task slips, the owner says so in the team channel the same day, and the dependent owners write their code against the stub signatures and test it with hand-built records until the real function lands.

## Integration checkpoints

1. 6 December, design freeze. All three members review docs/records.md, the ext4 profile, the ZIP limits and the receiver policy format, and settle the open items listed there.
2. 8 December, integration test. Build one N1 ZIP with the package builder, check its signatures, chain, members, count and root with the core verifier functions on a second machine, and compare the canonical bytes of every record on both ends. The full `eviseal verify` command and the export checks join on 9 December. If formats or signatures differ, fix the shared core and rerun the same fixture (A4 Appendix D).
3. 10 December, build freeze. Tag the build. Record the Docker image digests and tool versions.
4. 11 December, blinded batch and Fedora repeat.
5. 12 December, pilot cutoff. Separate pilot and held-out results. A missed mandatory check, a regression or missing evidence blocks full pilot sign-off.

## Stretch and later work

Stretch goals for the pilot (A4 section 8): extra screens, crash recovery and the remaining cases. Crash recovery means recovering a commit that was interrupted, such as an archive left without its committed run. Every untested case is reported as Not run. Retries after a restart (X1, X2) are part of the pilot: the receiver gives the saved result for the same archive and rejects another archive under the same authenticated transfer ID.

Semester 2 (A4 section 8 and Appendix D.2): hosted access over HTTPS, public key discovery, encrypted evidence storage, key rotation, trusted timestamps, case and team management, derived items, dismissal, retention review and dual-approved deletion, and the optional extension interfaces from A4 view 12.

## Tracking

Each task gets a GitHub issue from the Task template, named with its task ID. Pull requests reference the issue. `git grep NotBuiltError` shows which stub functions are still waiting for their task.
