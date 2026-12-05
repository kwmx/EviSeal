# Contributing to eviSeal

This page describes how the team moves a change from a task to `main`. Read [docs/conventions.md](docs/conventions.md) for how to write the code itself, and [docs/setup.md](docs/setup.md) to get a working environment.

## Workflow

1. Pick a task from [docs/plan.md](docs/plan.md). Open a GitHub issue from the Task template if one does not exist yet.
2. Create a branch from an up-to-date `main`, named `<your-first-name>/<task-id>-<short-description>` in lowercase, such as `faisal/fai-1-record-codec`.
3. Make small commits as you go. Run `pytest`, `ruff check .`, `mypy` and `lint-imports` before you push; the pre-commit hooks run some of these for you.
4. Push the branch and open a pull request. Fill in the template completely.
5. CI must pass and at least one other team member must approve. `.github/CODEOWNERS` requests a review from the owners of the files you changed.
6. The author merges with Squash and merge once the pull request is approved, then deletes the branch.

Keep one task per pull request. If a task is large, split it into several pull requests that each leave `main` working, and say in each description which part of the task it covers.

## Commits

- Write the subject in the imperative mood, under 72 characters, starting with the task ID: `FAI-1: Add RFC 8785 canonicalization`.
- Use the body to explain why when the reason is not obvious from the diff.
- Commits and pull requests are authored by the team member responsible for the work, under their own Git identity.
- Never commit secrets, keys, `.env` files, real evidence or large binaries. If one slips through, tell the team at once; see [SECURITY.md](SECURITY.md).

## Pull requests

A pull request is ready for review when:

- It does one task, or one clearly described part of a task.
- Every new file has a header with its purpose and owner.
- New behaviour has tests, including the failure paths, and scenario tests carry their A4 scenario ID.
- No function duplicates one that already exists (see "One function, one place" in docs/conventions.md).
- Docs that describe the changed behaviour are updated in the same pull request.
- The security checklist at the end of [docs/security.md](docs/security.md) holds.
- CI is green.

## Reviews

Reviewers check correctness first, then security, then readability. In particular:

- Does the change follow the A4 design and docs/records.md? If it departs from them, is the reason written down?
- Are permission checks in the service layer, denying by default and logging denials?
- Is all untrusted input bounded and kept out of filesystem paths?
- Could a reader new to this file follow it from its header and comments?

Leave comments that say what should change and why. Approve when the pull request is correct and safe; small style points can be follow-up suggestions.

## Changing shared contracts

Changes to `src/eviseal/core/records.py`, `constants.py` or `docs/records.md` affect everyone, and CODEOWNERS asks all three members to review them. Before the 6 December freeze, the owner listed in docs/records.md decides. After the freeze, both other members must approve, and the schema version changes. GitHub only enforces one code-owner approval, so the author waits for the second approval before merging. See "Changing the format" in docs/records.md.

## Recommended repository settings

The repository admin should protect `main` in GitHub settings:

- Require a pull request before merging, with one approval and review from Code Owners.
- Require the CI checks to pass.
- Block force pushes and branch deletion.
- Allow squash merging only, and delete head branches automatically.
