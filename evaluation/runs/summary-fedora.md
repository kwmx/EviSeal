# SAE-8 paired runs: fedora

B2's rule 2 rejects a package whose custody/events.jsonl has an event with no signature, other than an anchor event with actor system. Anchors are left out because ProofTrail writes them unsigned itself and offers no way to sign them, as A3's output shows: pt-verify counts them as unsigned and still marks Event signatures VALID, and every second export of a case carries one (#46).

## Stage: receiver

| Tool or reader | Correct | False accepts | False rejects | Unexpected holds | Held cases rejected | Varies |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 4 of 5 | 1 of 3 | 0 of 2 | 0 | 0 | 0 |
| B0, A3 count | 4 of 5 | 1 of 3 | 0 of 2 | 0 | 0 | 0 |
| B1 | 5 of 5 | 0 of 3 | 0 of 2 | 0 | 0 | 0 |
| B2 | 5 of 5 | 0 of 3 | 0 of 2 | 0 | 0 | 0 |
| eviSeal | 5 of 5 | 0 of 3 | 0 of 2 | 0 | 0 | 0 |

A3's outcome categories, one per scenario (A3 harness/summarize.py):

| Tool or reader | correct | incorrect_acceptance | incorrect_rejection | unexpected_hold | other_mismatch | inconsistent |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | 4 | 1 | 0 | 0 | 0 | 0 |
| B0, A3 count | 4 | 1 | 0 | 0 | 0 | 0 |
| B1 | 5 | 0 | 0 | 0 | 0 | 0 |
| B2 | 5 | 0 | 0 | 0 | 0 | 0 |
| eviSeal | 5 | 0 | 0 | 0 | 0 | 0 |

- B0: false accepts: P2a
- B0, A3 count: false accepts: P2a

## The twelve A3-condition scenarios (A4 Appendix B.3)

Which ones ran, and whether each matched its expected label.

| Scenario | Expected | eviSeal | ProofTrail B0 | ProofTrail B1 | ProofTrail B2 |
| --- | --- | --- | --- | --- | --- |
| P1 | Hold | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| P2a | Hold | Hold, matched | Accept, not matched | Hold, matched | Hold, matched |
| P2b | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| P3 | Hold | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| P4 | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| P5 | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| P6 | Hold | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| A1 | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| A2 | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| A4 | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| I1a | Reject | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |
| I1b | Hold | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded | Not run: no run recorded |

- eviSeal: 1 of 12 ran, 1 matched their label
- ProofTrail B0: 1 of 12 ran, 0 matched their label
- ProofTrail B1: 1 of 12 ran, 1 matched their label
- ProofTrail B2: 1 of 12 ran, 1 matched their label

## Verify time and memory

- Median verify time over 5 paired scenarios: eviSeal 0.283 s, ProofTrail 0.005 s, 51.6x (target at most 2x): MISSED. Scope: like for like: both are CLI runs
- Peak verifier memory, eviseal: 46.9 MiB
- Peak verifier memory, prooftrail: 4.4 MiB
