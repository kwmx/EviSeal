# Example receiver policy

`receiver-policy.json` is a starting point for the policy file that `eviseal verify --policy` reads. Copy it, then change the expected case, transfer, items and roster to match the transfer you are receiving. `src/eviseal/cli/policy.py` defines every field.

- `required_checks` lists all eleven checks from "Checks in a report" in `docs/records.md`. `archive_screen`, `package_members`, `signature`, `custody_chain` and `transfer_context` are mandatory, and the loader refuses a policy without them.
- `trusted_keys` names the central server's public key files. A relative path is read from the folder that holds the policy file, so this example expects them in a `keys` folder next to it. The roles come from this file, never from the key file. Trust the checkpoint key for `checkpoint` only, and list its ID in `checkpoint_key_ids`.
- `zip_limits` holds the pilot defaults from "ZIP handling at the receiver" in `docs/security.md`. A team receiving images larger than 2 GiB raises `max_archive_bytes`, and usually `max_expanded_bytes` and `max_screen_seconds` with it.
- `max_checkpoint_age_s` is the oldest checkpoint, in seconds, that `history` accepts.

The receiving team's own private key is not listed here. `eviseal verify --signing-key` names it, and its passphrase comes from `EVISEAL_RECEIVER_KEY_PASSPHRASE` or a prompt.

Owner: Saeed Alzahrani (@salza93), task SAE-2
