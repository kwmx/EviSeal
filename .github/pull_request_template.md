<!-- Pull request template. Fill in every section; delete hints in angle brackets. -->

## Task

<Task ID and issue, for example "FAI-1, closes #12". Say which part of the task this covers if it is split.>

## What changed and why

<Two to five sentences. Name the A4 view or section this implements, and anything that departs from the design.>

## Scenarios and requirements

<A4 scenario IDs this makes runnable or changes, for example T3, T4. Write "None" if there are none.>

## How it was tested

<Commands you ran and what they showed. Mention any scenario still marked Not run.>

## Checklist

- [ ] Every new file starts with a header that explains it and names its owner.
- [ ] Comments explain why; public functions have docstrings.
- [ ] No function duplicates an existing one; shared logic sits in the lowest layer that needs it.
- [ ] Records are built through `eviseal.core.records` and hashed or signed only through `eviseal.core.codec`.
- [ ] Permission checks live in services, deny by default and log denials, with tests for both outcomes.
- [ ] Untrusted input has size limits and never becomes a filesystem path.
- [ ] No secrets, keys, `.env` files, real evidence or large binaries in the diff.
- [ ] Docs describing the changed behaviour are updated.
- [ ] `pytest`, `ruff check .`, `ruff format --check .`, `mypy` and `lint-imports` pass locally.
