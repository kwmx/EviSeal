# Security policy

eviSeal is a private capstone pilot that uses only synthetic and public test data. It is not ready for real evidence: encrypted storage, key rotation, trusted timestamps and HTTPS are planned for Semester 2.

## Reporting a problem

If you find a vulnerability, a committed secret or a way around a permission check, tell Faisal Alhisan (@kwmx) directly and privately. Do not describe it in a public place. Include what you found, how to reproduce it, and which files or commits are involved.

If a private key, password or token was committed or shared:

1. Treat it as exposed, even if the commit was deleted.
2. Revoke or replace it, and generate new test keys.
3. Tell the team which records were signed with an exposed key, so they can be regenerated.

## Handling rules

The full baseline is in [docs/security.md](docs/security.md). The rules everyone must follow:

- Keep private keys, passwords, tokens and `.env` files out of Git and out of chat messages.
- Share public keys only.
- Use only synthetic files and public test images. Never bring real case data into the pilot.
- Run `pre-commit install` so the secret and large-file checks run before each commit.
