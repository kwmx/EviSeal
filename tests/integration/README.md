# Integration tests

Tests that cross layers: the API with a real SQLite database, intake with the evidence store, or a ZIP built by the server and verified by the CLI. Owner: Faisal Alhisan (@kwmx).

`test_n1_round_trip.py` is the 8 December joint test (docs/plan.md). It builds the N1 export with the server's package builder and checks it with receiver code only: the archive screen, the receiver policy and key ring, the record signatures, `package_members`, `custody_chain`, the approval checks and the decision rule. CI runs it on Linux and Windows against the pinned N1 hash.

To check a ZIP built on another machine, copy that machine's `n1.zip` and run:

```bash
EVISEAL_N1_ZIP=/path/to/n1.zip pytest tests/integration/test_n1_round_trip.py
```

The test then also screens and checks the copied ZIP, and requires it to match this machine's build byte for byte.
