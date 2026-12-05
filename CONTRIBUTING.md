# Contributing to eviSeal

This page describes how the team moves a change from a task to `main`. Read [docs/conventions.md](docs/conventions.md) for how to write the code itself, and [docs/setup.md](docs/setup.md) to get a working environment.

## Workflow

1. Pick a task from [docs/plan.md](docs/plan.md). Open a GitHub issue from the Task template if one does not exist yet.
2. Create a branch from an up-to-date `main`, named `<your-first-name>/<task-id>-<short-description>` in lowercase, such as `faisal/fai-1-record-codec`.
3. Make small commits as you go. Run `pytest`, `ruff check .`, `mypy` and `lint-imports` before you push; the pre-commit hooks run some of these for you.
4. Push the branch and open a pull request. Fill in the template completely.
5. CI must pass and Faisal must approve. Faisal reviews every pull request, and `.github/CODEOWNERS` requests his review automatically.
6. Once Faisal approves, the author merges with Squash and merge and deletes the branch. Faisal merges his own pull requests after reviewing them himself.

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

Faisal is the reviewer for every pull request: the only reviewer for his own work and the main reviewer for Adel's and Saeed's. His approval is the one that allows a merge. GitHub does not let an author approve their own pull request, so for his own pull requests Faisal reviews the change against the checklist below and merges it as the repository admin.

The review checks correctness first, then security, then readability. In particular:

- Does the change follow the A4 design and docs/records.md? If it departs from them, is the reason written down?
- Are permission checks in the service layer, denying by default and logging denials?
- Is all untrusted input bounded and kept out of filesystem paths?
- Could a reader new to this file follow it from its header and comments?

Leave comments that say what should change and why. Approve when the pull request is correct and safe; small style points can be follow-up suggestions.

## Changing shared contracts

Changes to `src/eviseal/core/records.py`, `constants.py` or `docs/records.md` affect everyone. Before the 6 December freeze, the owner listed in docs/records.md decides. After the freeze, Faisal approves the change and the schema version changes. The pull request says whose code the change affects, so they can update it. See "Changing the format" in docs/records.md.

## Recommended repository settings

The repository admin should protect `main` in GitHub settings:

- Require a pull request before merging, with one approval and review from Code Owners. With Faisal as the only code owner, every pull request from Adel or Saeed needs his approval.
- Let the repository admin (Faisal) bypass the approval rule, so he can merge his own pull requests after reviewing them. In a ruleset, add the admin role to the bypass list; with classic branch protection, leave "Do not allow bypassing the above settings" unchecked.
- Require the CI checks to pass.
- Block force pushes and branch deletion.
- Allow squash merging only, and delete head branches automatically.
