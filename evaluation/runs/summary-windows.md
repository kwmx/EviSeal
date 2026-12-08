# SAE-8 paired runs: windows

B2's rule 2 rejects a package whose custody/events.jsonl has an event with no signature, other than an anchor event with actor system. Anchors are left out because ProofTrail writes them unsigned itself and offers no way to sign them, as A3's output shows: pt-verify counts them as unsigned and still marks Event signatures VALID, and every second export of a case carries one (#46).

## Stage: receipt

| Tool or reader | Correct | False accepts | False rejects | Unexpected holds | Held cases rejected | Varies |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B0, A3 count | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B1 | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B2 | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| eviSeal | 4 of 4 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |

A3's outcome categories, one per scenario (A3 harness/summarize.py):

| Tool or reader | correct | incorrect_acceptance | incorrect_rejection | unexpected_hold | other_mismatch | inconsistent |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 0 | 0 | 0 | 0 | 0 | 0 |
| B0, A3 count | 0 | 0 | 0 | 0 | 0 | 0 |
| B1 | 0 | 0 | 0 | 0 | 0 | 0 |
| B2 | 0 | 0 | 0 | 0 | 0 | 0 |
| eviSeal | 4 | 0 | 0 | 0 | 0 | 0 |

- B0: unsupported: R0, R1, R2, R3
- B0, A3 count: unsupported: R0, R1, R2, R3
- B1: unsupported: R0, R1, R2, R3
- B2: unsupported: R0, R1, R2, R3

## Stage: receiver

| Tool or reader | Correct | False accepts | False rejects | Unexpected holds | Held cases rejected | Varies |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 18 of 33 | 15 of 28 | 0 of 5 | 0 | 0 | 0 |
| B0, A3 count | 18 of 34 | 15 of 29 | 0 of 5 | 0 | 1 | 0 |
| B1 | 22 of 33 | 11 of 28 | 0 of 5 | 0 | 0 | 0 |
| B2 | 24 of 33 | 9 of 28 | 0 of 5 | 0 | 0 | 0 |
| eviSeal | 42 of 42 | 0 of 37 | 0 of 5 | 0 | 0 | 0 |

A3's outcome categories, one per scenario (A3 harness/summarize.py):

| Tool or reader | correct | incorrect_acceptance | incorrect_rejection | unexpected_hold | other_mismatch | inconsistent |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 18 | 15 | 0 | 0 | 0 | 0 |
| B0, A3 count | 18 | 15 | 0 | 0 | 1 | 0 |
| B1 | 22 | 11 | 0 | 0 | 0 | 0 |
| B2 | 24 | 9 | 0 | 0 | 0 | 0 |
| eviSeal | 42 | 0 | 0 | 0 | 0 | 0 |

- B0: false accepts: A1, A2, A4, F0, F3, I1a, I1b, I2, I3, P1, P2a, P3, P4, P5, P6; early stop: T4; unsupported: A3r, A5, A6, A7, F1, F2, F4, F5, P2b, P7
- B0, A3 count: false accepts: A1, A2, A4, F0, F3, I1a, I1b, I2, I3, P1, P2a, P3, P4, P5, P6; held cases rejected: T4; unsupported: A3r, A5, A6, A7, F1, F2, F4, F5, P2b, P7
- B1: false accepts: A1, A2, A4, F0, F3, I1a, I1b, I2, I3, P4, P5; early stop: T4; unsupported: A3r, A5, A6, A7, F1, F2, F4, F5, P2b, P7
- B2: false accepts: A1, A2, A4, F0, F3, I1a, I1b, I2, I3; early stop: T4; unsupported: A3r, A5, A6, A7, F1, F2, F4, F5, P2b, P7
- eviSeal: no input: P2b, P6

## Stage: retry

| Tool or reader | Correct | False accepts | False rejects | Unexpected holds | Held cases rejected | Varies |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B0, A3 count | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B1 | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B2 | 0 of 0 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| eviSeal | 2 of 2 | 0 of 1 | 0 of 1 | 0 | 0 | 0 |

A3's outcome categories, one per scenario (A3 harness/summarize.py):

| Tool or reader | correct | incorrect_acceptance | incorrect_rejection | unexpected_hold | other_mismatch | inconsistent |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 0 | 0 | 0 | 0 | 0 | 0 |
| B0, A3 count | 0 | 0 | 0 | 0 | 0 | 0 |
| B1 | 0 | 0 | 0 | 0 | 0 | 0 |
| B2 | 0 | 0 | 0 | 0 | 0 | 0 |
| eviSeal | 2 | 0 | 0 | 0 | 0 | 0 |

- B0: unsupported: X1, X2
- B0, A3 count: unsupported: X1, X2
- B1: unsupported: X1, X2
- B2: unsupported: X1, X2

## Stage: sender

| Tool or reader | Correct | False accepts | False rejects | Unexpected holds | Held cases rejected | Varies |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 1 of 1 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B0, A3 count | 1 of 1 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B1 | 1 of 1 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| B2 | 1 of 1 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |
| eviSeal | 1 of 1 | 0 of 0 | 0 of 0 | 0 | 0 | 0 |

A3's outcome categories, one per scenario (A3 harness/summarize.py):

| Tool or reader | correct | incorrect_acceptance | incorrect_rejection | unexpected_hold | other_mismatch | inconsistent |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 1 | 0 | 0 | 0 | 0 | 0 |
| B0, A3 count | 1 | 0 | 0 | 0 | 0 | 0 |
| B1 | 1 | 0 | 0 | 0 | 0 | 0 |
| B2 | 1 | 0 | 0 | 0 | 0 | 0 |
| eviSeal | 1 | 0 | 0 | 0 | 0 | 0 |


## The twelve A3-condition scenarios (A4 Appendix B.3)

Which ones ran, and whether each matched its expected label.

| Scenario | Expected | eviSeal | ProofTrail B0 | ProofTrail B1 | ProofTrail B2 |
| --- | --- | --- | --- | --- | --- |
| P1 | Hold | Hold, matched | Accept, not matched | Hold, matched | Hold, matched |
| P2a | Hold | Hold, matched | Accept, not matched | Hold, matched | Hold, matched |
| P2b | Reject | Not run: Not run for the pilot (#41): no format proves supersession | Not run: ProofTrail takes no supersession reference; listed as unsupported rather than rerunning P2a's input (#46) | Not run: ProofTrail takes no supersession reference; listed as unsupported rather than rerunning P2a's input (#46) | Not run: ProofTrail takes no supersession reference; listed as unsupported rather than rerunning P2a's input (#46) |
| P3 | Hold | Hold, matched | Accept, not matched | Hold, matched | Hold, matched |
| P4 | Reject | Reject, matched | Accept, not matched | Accept, not matched | Reject, matched |
| P5 | Reject | Reject, matched | Accept, not matched | Accept, not matched | Reject, matched |
| P6 | Hold | Not run: Not run for the pilot (#30): every listed member is inside the ZIP | Accept, not matched | Hold, matched | Hold, matched |
| A1 | Reject | Reject, matched | Accept, not matched | Accept, not matched | Accept, not matched |
| A2 | Reject | Reject, matched | Accept, not matched | Accept, not matched | Accept, not matched |
| A4 | Reject | Reject, matched | Accept, not matched | Accept, not matched | Accept, not matched |
| I1a | Reject | Reject, matched | Accept, not matched | Accept, not matched | Accept, not matched |
| I1b | Hold | Hold, matched | Accept, not matched | Accept, not matched | Accept, not matched |

- eviSeal: 10 of 12 ran, 10 matched their label
- ProofTrail B0: 11 of 12 ran, 0 matched their label
- ProofTrail B1: 11 of 12 ran, 4 matched their label
- ProofTrail B2: 11 of 12 ran, 6 matched their label

## Verify time and memory

- Median verify time over 33 paired scenarios: eviSeal 0.382 s, ProofTrail 0.032 s, 12.0x (target at most 2x): MISSED. Scope: like for like: both are CLI runs
- Peak verifier memory, eviseal: 46.5 MiB
- Peak verifier memory, prooftrail: 71.4 MiB

## Performance runs (medians)

Both tools keep their PF work files inside their own container: eviSeal's N1, exported ZIP, receiver files and store, as ProofTrail's vault, so export and verify are measured the same way for both (A4 section 5.2).

The 1K, 8M and 128M inputs are the synthetic files of fixtures/synthetic.py, written from its fixed seed and checked against its pinned SHA-256, so every repetition and host reads the same bytes. The PF dry runs before this change, including both columns of the table below, used random bytes made once per work folder.

- 128M intake: 0.717 s against 1.763 s, 0.4x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- 128M export: 0.511 s against 1.742 s, 0.3x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- 128M verify: 0.865 s against 0.537 s, 1.6x (target at most 2x): met. Scope: like for like: both are CLI runs
- 128M indexing: 0.001 s (target 10 s): met
- 128M receipt signing: 0.62 ms (no target)
- 128M peak verifier memory: 48.1 MiB (target 256 MiB): met
- 128M ZIP overhead: 5,455 bytes (target 64 KiB): met
- 1K intake: 0.005 s against 0.492 s, 0.0x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- 1K export: 0.008 s against 0.534 s, 0.0x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- 1K verify: 0.316 s against 0.007 s, 47.2x (target at most 2x): MISSED. Scope: like for like: both are CLI runs. Budget miss; cause: interpreter start-up and imports, about 0.2 s, against ProofTrail's compiled binary (pt-verify, Rust)
- 1K indexing: 0.002 s (target 10 s): met
- 1K receipt signing: 0.63 ms (no target)
- 1K peak verifier memory: 46.0 MiB (target 256 MiB): met
- 1K ZIP overhead: 5,445 bytes (target 64 KiB): met
- 8M intake: 0.056 s against 0.693 s, 0.1x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- 8M export: 0.044 s against 0.623 s, 0.1x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- 8M verify: 0.335 s against 0.041 s, 8.1x (target at most 2x): MISSED. Scope: like for like: both are CLI runs. Budget miss; cause: interpreter start-up and imports, about 0.2 s, against ProofTrail's compiled binary (pt-verify, Rust)
- 8M indexing: 0.002 s (target 10 s): met
- 8M receipt signing: 0.61 ms (no target)
- 8M peak verifier memory: 48.4 MiB (target 256 MiB): met
- 8M ZIP overhead: 5,451 bytes (target 64 KiB): met
- cfreds intake: 1.979 s against 4.149 s, 0.5x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- cfreds export: 1.069 s against 4.568 s, 0.2x (target at most 2x): met. Scope: eviSeal's function time against ProofTrail's CLI time
- cfreds verify: 1.581 s against 1.380 s, 1.1x (target at most 2x): met. Scope: like for like: both are CLI runs
- cfreds indexing: 0.254 s (target 10 s): met
- cfreds receipt signing: 0.75 ms (no target)
- cfreds peak verifier memory: 49.0 MiB (target 256 MiB): met
- cfreds ZIP overhead: 5,455 bytes (target 64 KiB): met

### The one cost optimization (A4 section 5.4)

The one cost optimization A4 section 5.4 allows before the freeze (#75).

eviseal.Dockerfile compiles the standard library's bytecode at build time, so a new container no longer compiles it on its first Python start. eviSeal's code is not changed.

Its own effect: A new container's CLI start fell from about 0.6 s to 0.28 s, about 0.36 s per verify, measured apart from the work-file fix (#75).

The verify times below include both #75 changes: this optimization and the work-file fix described above. Most of the drop at 128 MiB and DFR-15 comes from the work-file fix, which is a measurement fix, not this optimization.

| Input | Verify before both changes | Verify after both changes |
| --- | --- | --- |
| 1K | 0.828 s | 0.258 s |
| 8M | 0.953 s | 0.275 s |
| 128M | 3.209 s | 0.749 s |
| cfreds | 6.910 s | 1.519 s |

Before: PF dry run on main at 2cdb3a2, one repetition, Windows. After: PF dry run with both changes, source df05678, one repetition, Windows.
