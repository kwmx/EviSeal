# Held-out variants H1 to H8, windows

One blinded batch, reported apart from the 51 scenarios (A4 section 5.3). Each expected outcome is taken from its sealed spec as written, and nothing was changed because of a result.

- eviSeal: a4-build-freeze at 8b27f7a71f898bee321c9663f15657d7b1d2d581, image sha256:8ec71e3d504e79320282c30cbd5a3ac456a0bd34d4a2034a459bc884129e34e0
- Scripts: f41d03414c862317a1ac3c25232820c60057dfce
- Sealed set: SEAL.json SHA-256 a044117a684a5130a0c358b95b79ebd8d7512dcb5609f981380196baacdf9168, checked before any spec was read
- Repetitions: 1, 2, 3, each with fresh keys

| ID | Expected | rep 1 | rep 2 | rep 3 | Matches | Spec reason | eviSeal reason |
|---|---|---|---|---|---|---|---|
| H1 | Accept | Accept | Accept | Accept | yes | N1 | - |
| H2 | Reject | Reject | Reject | Reject | yes | T1 | T1 |
| H3 | Reject | Reject | Reject | Reject | yes | I3 | I3 |
| H4 | Reject | Reject | Reject | Reject | yes | A7 | A7 |
| H5 | Invalid receipt | Invalid receipt | Invalid receipt | Invalid receipt | yes | case_mismatch | archive_mismatch |
| H6 | Hold | Hold | Hold | Hold | yes | F1 | F1 |
| H7 | Hold | Hold | Hold | Hold | yes | checkpoint_wrong_case | F2 |
| H8 | Reject | Reject | Reject | Reject | yes | C2 | C2, not_reached |

A variant matches when eviSeal gave the expected outcome in every repetition it has. A run that gave no decision shows its exit code and is listed under Verifier errors. Reasons are listed as the spec and eviSeal give them, and are not scored.

Seed use is our choice, fixed before the run: the specs give each variant a seed but not how to turn it into bytes or choices. H1 and H2 take their exhibit bytes from fixtures/synthetic.py with the seed as the file name. H3 picks its file and directory, and H8 the entry it removes, by the seed read as a hexadecimal number. H4 to H7 do not use their seed.

## How each variant was built

- H3: the file listed at docs/notes/interview.txt is claimed at data/archive/interview.txt
- H5: case A's receipt with case B's ZIP, report, case ID and transfer ID
- H8: entry 2 of 5 removed
- H8: the seed landed on entry 2, an entry the runner added to the base, and it was kept as the seed gave it.
