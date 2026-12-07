# Record formats

This page describes schema `eviseal-0.1`: how records are encoded, signed, linked and packaged. The server and the companion CLI must produce identical bytes for the same record, so every rule here is part of the contract between them.

The models in `src/eviseal/core/records.py` are the authoritative field definitions. This page explains them and records the choices behind them.

Status: frozen on 6 December 2026 (A1 objective O3). Task FAI-1 settled Faisal's items and built the codec, the Merkle functions and the key files described here. Saeed's and Adel's items were settled the same day; "Freeze decisions" at the end of this page lists every decision. Any change now needs a new schema version and Faisal's approval in the pull request ("Changing the format").

## Encoding

| Rule | Detail |
| --- | --- |
| Canonical form | RFC 8785 (JCS), produced with `rfc8785` 0.1.4 through `codec.canonicalize`. Tests check the library against the RFC 8785 examples. |
| Numbers | Integers only, within ±(2⁵³ − 1). Floats are never allowed. |
| Text | UTF-8. JCS does not normalize Unicode, so strings are compared exactly as stored. |
| Digests | SHA-256 as 64 lowercase hex characters. |
| Signatures | Ed25519 (64 bytes) as 128 lowercase hex characters. |
| Timestamps | UTC with whole seconds, written `YYYY-MM-DDTHH:MM:SSZ` by `eviseal.core.clock.format_timestamp`. |
| IDs and account names | 1 to 128 characters: ASCII letters, digits, `.`, `_` and `-`, starting and ending with a letter or digit. Windows device names such as `CON` or `NUL` are refused, because IDs become file names. |
| Optional fields | Always present, as `null` when empty, so every record of one type has the same keys. |
| JSON names | Taken from the model aliases, for example `type` and `schema`. Input is accepted under these names only. |
| Parsing | JSON from outside the process (ZIP members, checkpoint files) is read only with `codec.parse_record`. It refuses duplicate keys, floats, NaN, Infinity, integers too long for the safe range and invalid UTF-8 before validating, and its error messages name fields but never repeat values. |

Only JSON records are canonicalized. Evidence bytes are hashed exactly as received, with no change to encoding or line endings (A1 Appendix B).

## Signing

Every signed record carries `type`, `schema`, `signer_key_id` and `signature`. The signature covers the canonical bytes of every other field, including `type`, `schema` and `signer_key_id` (A4 view 07). Build the signing input with `codec.canonicalize(record, exclude={"signature"})`; never assemble it by hand.

Each record type may be signed only by a key with the matching role, listed in the catalogue below and in `codec.SIGNER_ROLE`. `codec.sign` refuses a key with another role. The verifier calls `codec.verify_with_ring`, which looks up `signer_key_id` in the key ring built from its own policy and checks the role from the same table.

| Situation | Result | Reason code | Scenario |
| --- | --- | --- | --- |
| Signature verifies with an authorized key | Verified | `ok` | N1 |
| No trusted key for this signer | Inconclusive | `T4` | T4 |
| Signature fails with the configured key | Failed | `T3` | T3 |
| Signer is trusted, but not for this record type | Failed | `T5` | T5 |
| Record carries no signature | Failed | `unsigned` | P5 |
| Key supplied inside the ZIP | Ignored | | A4 section A.4 |

## Record catalogue

Signed records are signed by the key role shown. Field types and limits are in `records.py`.

| Record | Signed by | Fields |
| --- | --- | --- |
| `IntakeCertificate` | system | case_id, item_id, version, file_name, size, sha256, intake_time, officer, coverage, profile, leaf_count, merkle_root |
| `Inventory` | system | case_id, item_id, version, image_sha256, profile, leaf_count, merkle_root, files |
| `CustodyEntry` | system | case_id, entry_number, previous_entry_hash, time, actor, action, result, item_id, version, request_id, details |
| `Checkpoint` | checkpoint (a separate key from the system key) | case_id, issuer, issue_time, entry_number, entry_hash |
| `Approval` | system | approval_id, request_id, case_id, item_id, version, requester, approver, approver_role, permitted_action, time |
| `Manifest` | system | sender, recipient, export_actor, case_id, transfer_id, policy_version, members, member_count, package_root, log_excerpt |
| `VerificationReport` | not signed, hashed | archive_sha256, archive_length, policy_version, roster_version, checkpoint_sha256, checks, inapplicable_checks, decision, reasons, report_sha256 |
| `Receipt` | receiver | receipt_id, receiver_id, time, case_id, transfer_id, archive_sha256, archive_length, report_sha256, policy_version, decision, reasons |

Rows inside trees are not signed on their own. The record that holds their root is signed.

| Row | Used in | Fields |
| --- | --- | --- |
| `FileEntry` | Image inventory | path, inode, type (regular or symlink), size, sha256 (regular files), link_target (symbolic links) |
| `PackageMember` | Package tree | path, size, sha256, item_id, version, request_id, approval_id, approved_investigator, claim |
| `ExtractionClaim` | Inside a `PackageMember` | source_item_id, source_version, path, size, sha256 |

### Models check shape, never meaning

A model rejects a malformed digest, a float or an unknown field. It accepts a manifest whose `member_count` is wrong, an approval whose approver is also the requester, or a log excerpt that points at the wrong hash. Those are verification outcomes with their own reasons (Reject for the wrong count in A4 Appendix B.7, and for scenarios A4 and T7), so the check functions must receive them. If the model refused them, a tampered ZIP would end in a parse error instead of a reasoned decision.

### Intake certificate and inventory

`sha256` in the certificate covers every byte of the item. `coverage` says how much eviSeal can vouch for beyond that hash:

| Value | Meaning |
| --- | --- |
| `opaque` | Preserved and hashed only. The item is not a supported raw ext4 image, or indexing did not run. |
| `complete` | The inventory lists every in-scope path under the profile. |
| `incomplete` | Indexing ran, but something in scope was not read: a tool error or timeout, an unreadable file, a name or link target that is not valid UTF-8, or a size that fls and icat disagree on. Claims that depend on the gap stay unresolved (I1b). |

For an indexed image the certificate also binds `profile`, `leaf_count` and `merkle_root`. If indexing finishes after intake, a linked `Inventory` record carries those values and the original certificate stays as issued (A4 section A.1).

### The raw-ext4-1 profile

`raw-ext4-1` is the only image profile in the pilot (A4 Appendix B.7). A later profile gets a new name, so every inventory says which rules built it.

| Rule | raw-ext4-1 |
| --- | --- |
| Input | One raw ext4 filesystem image with no partition table. Anything else is `opaque`. |
| In scope | Every path to an allocated regular file or symbolic link reachable from the root directory, including files under `lost+found`. |
| Out of scope | Deleted and unallocated entries, directories, device files, FIFOs, sockets, and the virtual entries The Sleuth Kit adds, such as `$OrphanFiles`. Leaving them out does not make coverage `incomplete`, and a claim on one is Inconclusive (I1b). |
| Path | Relative to the filesystem root, with `/` between names and no leading `/` (for example `home/user/notes.txt`). Compared exactly as stored, with no Unicode normalization. |
| Regular file | `size` and `sha256` of its content as icat reads it. `link_target` is null. |
| Symbolic link | Never followed. `size` is the length of the target in bytes, `sha256` is null and `link_target` is the target text. |
| Hard links | One row per path, each with the shared `inode` (I4). |
| Not valid UTF-8 | A file whose name or link target is not valid UTF-8 is left out, and coverage is `incomplete`. `FileEntry.path` and `link_target` are UTF-8 strings, so such a name is never signed and no record changes. fls may show bytes it cannot print as `^`, so the indexer checks every name containing `^` against the debugfs listing and treats a name it cannot confirm as not valid UTF-8. |
| Tools | fls, icat, istat and debugfs run on an isolated read-only copy of the image, with fixed arguments, no shell and a time limit for each run. istat confirms what fls reports for an inode, and debugfs is read only to check names fls prints with `^`. |

The receiver reads an inventory whole, so its canonical form must fit `MAX_INVENTORY_BYTES` in `core/constants.py`. The package builder refuses to export a larger one.

## Custody chain

- Entries are numbered from 1 with no gaps.
- `previous_entry_hash` is the SHA-256 of the canonical bytes of the previous signed entry, signature included. Entry 1 uses 64 zeros.
- A formal export appends the export event and freezes the log through that entry. The ZIP carries the full log from entry 1, and the manifest's `log_excerpt` signs `last_entry` and `last_entry_hash`. A removed final entry is therefore detected even when the earlier links are intact (T7).
- Later events are appended to the server's log. They never change a ZIP that was already built.
- A `request` entry names the request in `request_id`, the item in `item_id` and `version`, and the action it asks for in `details["permitted_action"]` (`access`, `download` or `export`). An `approve` or `refuse` entry carries `details["approval_id"]` when a grant applies. `approval.match_request` relies on both.
- The server stores each entry with its exact canonical bytes and its hash (`server/services/custody_log.py`). Reading the log back checks each row's bytes against its hash, checks that the row's case and number match the signed entry, and checks that numbers run from 1 with no gaps. A row edited, renumbered, moved or deleted in the database is caught before export. Removing the newest entries is caught only against a published checkpoint.
- A checkpoint signs a case, sequence number and entry hash. It travels outside the ZIP. The receiver checks its signature, issuer, case and age, then compares it with its saved history (A4 view 06).
- A checkpoint's age is in bounds from 0 to the policy's `max_checkpoint_age_s`, inclusive. The pilot proposes 86,400 seconds. Ages of −1 and 86,401 seconds are out of bounds (A4 Appendix B.7).

## Approval checks

`eviseal.core.approval` judges what a grant means; `codec.verify_with_ring` must verify its signature first. The server runs these checks at release and the receiver runs them again on every carried grant, against its own roster (A4 section 3.3). Each failure reason is the A4 scenario ID where one applies.

| Function | Checks | Failure reasons |
| --- | --- | --- |
| `check_leader(grant, roster)` | The approver is an assigned leader of the roster's case and not the requester | `A4` self-approval; `A5` the approver is on the case in another role, or the grant records another role; `A6` the approver is not on the case; `case_mismatch` |
| `match_request(grant, event)` | The grant matches the signed `request` entry: case, request, requester, item, version and action | `A1` another requester; `A7` another version; `item_mismatch`; `request_mismatch`; `action_mismatch`; `not_a_request` |
| `match_item(grant, item_id, version, action)` | The grant covers exactly this item, version and action. Access, download and export each need their own grant | `A3` another action (`A3r` when a receiver finds it in a ZIP); `A7` another version; `item_mismatch` |
| `check_actor(actor, roster)` | The actor may perform formal exports for the case | `unauthorized_export_actor` |

A2 (an exported item with no grant at all) is decided by the caller: when no carried grant names the item, there is nothing to check.

## Merkle trees

eviSeal builds two separate trees with the same rules (A4 Appendix A.2).

| Tree | Rows | Root is bound in |
| --- | --- | --- |
| Image inventory | One `FileEntry` per in-scope path under the profile | Intake certificate or linked inventory |
| Package | One `PackageMember` per ZIP member, except the manifest | Manifest (`package_root`, `member_count`) |

1. Sort the rows by the raw UTF-8 bytes of `path` with `merkle.order_by_path`. For valid UTF-8 this matches Python's code-point order, but other languages often sort strings by UTF-16 units, which differs for characters outside the Basic Multilingual Plane. Encoding to bytes states the rule exactly and fails loudly on a name that is not valid UTF-8.
2. Encode each row as a leaf: wrap it in a `TreeLeaf` with its own `type` and `schema`, then take the JCS bytes. The wrapper keeps an image row and a package row from ever producing the same leaf.
3. Hash with RFC 9162 section 2.1.1. A leaf hash is SHA-256(0x00 ‖ leaf). A node hash is SHA-256(0x01 ‖ left ‖ right). With n leaves, split at the largest power of two below n. An empty tree's root is SHA-256 of no bytes.

The verifier recomputes the root from the rows it received and compares both the root and the count with the signed values. The manifest stays out of the package tree so it never hashes into its own root.

## ZIP layout

Frozen in FAI-1 and built in FAI-7. Member names are built from validated IDs only, so a user-supplied file name never becomes a path. The original file name stays in the intake certificate.

```text
manifest.json                                   signed Manifest, left out of the package tree
exhibits/<item_id>-v<version>                   exhibit bytes exactly as stored
records/certificates/<item_id>-v<version>.json  IntakeCertificate of each exhibit, and of each image an image claim names
records/inventories/<item_id>-v<version>.json   Inventory, when an image claim needs it
records/approvals/<approval_id>.json            Approval
records/custody.jsonl                           full case log, one signed entry per line
```

Build member paths with `package.exhibit_path`, `certificate_path`, `inventory_path` and `approval_path`, never by hand.

- Record members hold the record's canonical bytes. `records/custody.jsonl` holds one canonical signed entry per line, each followed by a newline, in log order; JCS escapes newlines inside strings, so a line is always one entry. Write and read it only with `package.encode_custody_log` and `package.parse_custody_log`.
- For an exhibit with an image claim, the package carries the source image's inventory and intake certificate at `inventory_path` and `certificate_path` of the claim's `source_item_id` and `source_version`. Only that certificate says whether the inventory covers the whole image, so without it a verifier can hold a claim but never reject it (I1a, I3). The builder refuses a claim without both records, and either record for an image no claim names. A source image that is also an exhibit of the transfer is carried once.
- An exhibit row takes `request_id` and `approval_id` from its export grant, and `approved_investigator` is that grant's requester. Rows for record members leave the item, request and grant fields `null`.
- Members are written in package tree order with `manifest.json` last. Every member is stored without compression, with the timestamp 1980-01-01 00:00:00, Unix file mode 0644 and Unix as the creating system, so the same inputs give the same ZIP bytes on Linux and Windows.

The ZIP has no directory entries, links or encrypted members. No two member names are equal ignoring case, and no record member is larger than its cap in `core/constants.py`; the builder refuses a transfer that would break either, because a receiver rejects it (S2, S3). The builder copies each exhibit from the store and checks it against its intake certificate as it goes; a mismatch deletes the half-written ZIP. After the ZIP is finalized, the server hashes the whole file. That hash appears in the receipt, never inside the ZIP.

## Receiver records

`VerificationReport.report_sha256` is the SHA-256 of the canonical report without that field. Compute it only with `eviseal.core.receipt.report_digest`.

### Checks in a report

Every check the receiver runs has a fixed name. The receiver policy's `required_checks` lists names from this catalogue. The policy loader refuses an unknown name, and a list that leaves out a mandatory check, as an input error. Each name is defined once, as a constant in the module that builds the check (for example `codec.SIGNATURE_CHECK`), and `eviseal.cli.policy` builds the catalogue from those constants.

| Check | Mandatory | Scenarios it reports |
| --- | --- | --- |
| `archive_screen` | Yes | S1, S2, S3 |
| `package_members` | Yes | T1, T2, P6 (Not run in the pilot), P8, member count, package root, `duplicate_row`, `unlisted_member` |
| `signature` | Yes | T3, T4 (Inconclusive), T5, T6, C1, C3 |
| `custody_chain` | Yes | C2, T7, P5, `untrusted_signer`, `wrong_signer_role` |
| `transfer_context` | Yes | P4, P7, X2, `sender_mismatch`, `transfer_mismatch`, `unexpected_item`, `version_mismatch`, `missing_item` |
| `history` | | F0 to F5, P1, P2a, P2b (Not run in the pilot), P3, N2; Inconclusive in P8 |
| `approval_leader` | | A4, A5, A6, `case_mismatch` |
| `approval_request` | | A1, A7, `item_mismatch`, `request_mismatch`, `action_mismatch`, `not_a_request` |
| `approval_item` | | A2, A3r, A7, `item_mismatch` |
| `export_actor` | | `unauthorized_export_actor` |
| `image_claim` | | N3, I1a, I1b, I2, I3, I4 |

The example policy requires all eleven. A3r is the A3 result of `approval.match_item` as the receiver reports it, and A2 is the receiver's own result when an exhibit carries no grant. X1 belongs to the receiver store, and X2 to `transfer_context`. R0 to R3 belong to the `receipt` check of `eviseal check-receipt`.

The models check only the shape of `checks` and `inapplicable_checks`. The receiver's report builder (`eviseal.cli.report`) enforces these rules:

- Every required check appears in exactly one place: as one or more `CheckResult` rows in `checks`, or once in `inapplicable_checks`.
- A check is inapplicable only when the authenticated contents leave it nothing to check. In the pilot that means `image_claim` when no exhibit row carries an `ExtractionClaim`. The receiver decides this only after the manifest signature verifies.
- A missing input is never inapplicable. With no checkpoint supplied, `history` is Inconclusive with reason F0.
- A required check that could not run, because an earlier step stopped the run or the manifest is not authenticated, gets one Inconclusive row with reason `not_reached`. Its message names the step that stopped.
- Inapplicable checks do not count toward the decision.
- `checks` is ordered by catalogue position, then by the item each row is about (item ID, then version), with case-wide rows first. `inapplicable_checks` is sorted with no repeats. The same run therefore always gives the same `report_sha256`.

The receipt binds the archive's SHA-256 and length, the report digest, the decision, the reasons and the policy version the receiver applied. `case_id` and `transfer_id` hold authenticated values only, or `null` when the receiver could not authenticate them. A failed receipt check never changes the earlier transfer decision (A4 Appendix B.5).

`receipt.sign_receipt` copies the archive, decision, reasons and policy version from the report, so a receipt cannot say something its report does not. It refuses a report whose own `report_sha256` no longer matches its contents.

`receipt.verify_binding` checks, in this order, and returns the first failure:

| Check | Failure reason | Scenario |
| --- | --- | --- |
| Signed by the pinned receiver key | `T3` (changed field or substituted key with the same ID), `T4` (another signer), `T5`, `unsigned` | R1, R2 |
| Names the archive given | `archive_mismatch` | R3 |
| The report still matches its own `report_sha256` | `report_altered` | |
| Names the report given | `report_mismatch` | |
| The report describes the archive given | `report_archive_mismatch` | |
| Decision, reasons and policy version match the report | `decision_mismatch` | |
| Names the expected case or transfer, when the caller gives one | `case_mismatch`, `transfer_mismatch` | H5 |

An unknown signer fails rather than staying inconclusive: only the pinned receiver key may sign a receipt.

## Key files

`eviseal-server keys generate` and `eviseal keys generate` write two JSON files per key with `core.keys.create_key_files`. Neither command overwrites an existing file.

| File | Fields | Handling |
| --- | --- | --- |
| Private key | `format` (`eviseal-signing-key-1`), `key_id`, `role`, `private_key_pem` | The Ed25519 key as PKCS#8 PEM, encrypted with a passphrase of at least 12 characters. Created with owner-only permissions. Never shared. |
| Public key | `format` (`eviseal-public-key-1`), `key_id`, `algorithm` (`Ed25519`), `public_key` (32 bytes as hex) | Shared with whoever must verify. Carries no roles. |

A public key file names no roles on purpose. The verifier's own policy says which roles each trusted key holds and passes them to `keys.load_verification_key`, so a key file cannot grant itself authority. The central server holds a system key and a separate checkpoint key; the receiving team holds a receiver key.

## JSON Schemas

`schemas/` holds a JSON Schema (draft 2020-12) for each record type, the tree leaf and the public key file, generated from the models with `python -m eviseal.core.schema_export schemas`. A test fails when the committed files no longer match the models.

## Freeze decisions

Every item is settled: Faisal's in FAI-1, and Saeed's and Adel's on 6 December.

| Item | Decision |
| --- | --- |
| Custody action list | intake, index, request, approve, refuse, release_copy, export. A denied attempt uses the action it tried, with result `denied`. |
| Manifest signature | Embedded in `manifest.json`, so the manifest is the only member left out of the package tree. |
| ZIP layout | As shown above. |
| ZIP compression | Stored, decided in FAI-7. On N1 (one 1 KiB exhibit, four log entries) the overhead is 5,445 bytes stored and 2,058 with deflate level 6 (which also shrinks the patterned test exhibit), both far inside the 64 KiB budget. Each extra custody entry adds about 540 bytes. Stored wins because exhibits rarely compress, deflate slows export and verification, and a stored member gives the verifier no expansion ratio to police (S3). The method changes no record. |
| Checkpoint key | A separate key with the checkpoint role. The receiver policy lists the checkpoint key IDs it trusts. |
| Signature encoding | Lowercase hex. |
| Key file format | As described under "Key files". |
| Report field for inapplicable checks | `inapplicable_checks`, a list of check names, following the rules under "Checks in a report". Settled with Saeed on 6 December. |
| CLI exit codes | 0 Accept, 3 Hold and 4 Reject (A4 view 03). 2 when an input is missing, unreadable, too large, cut off while being frozen, malformed or invalid: the ZIP, the policy file, a trusted key file, the receiver key file with its passphrase and role, or the command-line arguments. 1 when signing the receipt fails, the store commit fails, or the command is not built yet. Neither 1 nor 2 publishes a report or receipt or moves the receiver store. A checkpoint problem never ends the run; it leaves `history` Inconclusive. A fully read ZIP with unsafe content is Reject (4) with a receipt. `eviseal check-receipt` uses 0 for a valid receipt, 4 for an invalid one and 2 for an input error. Settled with Saeed on 6 December. |
| ZIP limits | The receiver policy's `zip_limits`, with the defaults and outcome rules in `docs/security.md` ("ZIP handling at the receiver"). The caps on record members are fixed in `core/constants.py`, so the package builder and the receiver use the same values. Settled with Saeed on 6 December. |
| Coverage values | `opaque`, `complete` and `incomplete`, with the meanings under "Intake certificate and inventory". Settled with Adel on 6 December. |
| ext4 profile | `raw-ext4-1`, with the rules under "The raw-ext4-1 profile". A name or link target that is not valid UTF-8 is not written in any encoding: the indexer leaves the file out and marks coverage `incomplete`, so a claim on it stays Inconclusive (I1b). Settled with Adel on 6 December. |

## Changing the format

1. Open a pull request that changes `records.py`, `constants.py` and this page together. Any member can propose one.
2. Bump `SCHEMA_VERSION`, explain the change in the pull request and get Faisal's approval. Say in the pull request which members' code the change affects, so they can update it. Regenerate the JSON Schema files in `schemas/`.
3. Rerun the 8 December integration fixture to confirm that both ends still produce the same canonical bytes (A4 Appendix D, integration risk).
