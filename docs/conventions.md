# Coding conventions

These rules keep the code readable for the whole team and keep the server and the verifier in agreement. Tools enforce most of them: ruff for style, docstrings and common security mistakes, mypy in strict mode for types, import-linter for layers, and `tests/test_conventions.py` for file headers. Reviewers check the rest.

## Language and tools

- Python 3.12 or later. Docker images and the oldest CI job use 3.12, so do not use features from newer versions.
- Format with `ruff format` and lint with `ruff check`. Line length is 100.
- Every function in `src/` has type hints and passes `mypy --strict`.
- `pre-commit install` runs ruff, the import layer check and the secret and large-file checks before each commit.

## File headers

Every file starts with a header that says what the file is. `tests/test_conventions.py` fails the build if a Python file has no docstring or no `Owner:` line, or if a config, Docker or YAML file does not start with a comment.

Python files start with a module docstring:

```python
"""One-line summary of what this module is.

Two to five sentences on what it does, what it does not do, and how it fits
with its neighbours. Mention the rules a reader must not break.

Owner: <Full Name> (@<github-handle>), task <task ID from docs/plan.md>
Design: <A4 view or section>, <docs page>
"""
```

The `Design:` line is optional but expected wherever an A4 view or a docs page explains the file. Use the real owner and task ID; the placeholders above are only the template.

Config files, Dockerfiles and YAML files start with a `#` comment block that says what the file is for and how to use it. Markdown files start with a `#` title.

## Comments

Write comments for the person who will change this code next week.

- Explain why, or which rule the code enforces. The code already says what it does.
- Cite the rule's source when there is one: `# T7: the manifest signs the last entry, so a removed tail is detected.`
- Every public function, class and method has a docstring (ruff's pydocstyle rules, Google style). Describe arguments, return values and raised exceptions when they are not obvious from the signature.
- Remove commented-out code. Git keeps the history.
- Describe current behaviour. History belongs in commit messages and pull requests.

## One function, one place

A rule written twice will eventually disagree with itself, and in eviSeal that would make the server and the verifier disagree on whether evidence is intact. Before writing a function:

1. Check the interface map in `src/eviseal/core/__init__.py` and the package table in docs/architecture.md.
2. Search for an existing function that does the job (`git grep "def <likely name>"`).
3. If one exists but does not quite fit, extend it or add a parameter, and update its tests. Do not copy it.
4. If two places need new shared logic, put it in the lowest layer both may import, usually `eviseal.core`.

Two examples from the stub design. Both trees sort rows by UTF-8 path bytes, so `package.order` and `ext4.order` are to call `merkle.order_by_path` instead of sorting on their own. The receiver's report module is to compute the report hash with `receipt.report_digest`, the same function the receipt check uses.

## Records and cryptography

- Build every record through the models in `eviseal.core.records`. Never write signed JSON by hand or patch a dictionary before signing.
- Parse JSON that comes from outside the process (a ZIP member, a checkpoint file, a stored record) only with `codec.parse_record`. It rejects duplicate keys, which `json.loads` and pydantic would otherwise resolve silently.
- Hash, canonicalize, sign and verify records and evidence only through `eviseal.core.codec`. Outside `codec`, `merkle` and `keys`, the only direct use of `hashlib` is password and session-token hashing in `server/services/identity.py`.
- Compare secrets, tokens and digests with `hmac.compare_digest`, never with `==`.
- Never write your own cryptographic primitive.

## Errors and results

- A check that finds a problem returns a `CheckResult` with status Failed or Inconclusive. A bad signature or a missing member is an expected outcome, not an exception.
- Raise an exception from `eviseal.core.errors` when the code cannot do what was asked: permission denied, unsafe input, storage failure. The API maps each type to an HTTP status in `server/api/errors.py`.
- Exception messages are shown to users. Keep them to one plain sentence and never include passwords, tokens, key material, evidence content or internal file paths.
- Catch `EvisealError` or a specific subclass. Never use a bare `except:` or swallow an exception silently.
- An unfinished function raises `NotBuiltError("<task ID>", "<module.function>")`. Remove the raise in the pull request that builds the function.
- Compare statuses, roles, actions and decisions by value: `result.status == CheckStatus.VERIFIED`, never `is`. A value read from a policy file, a parsed record or a caller may be a plain string equal to the member, and `is` is then False. `tests/test_conventions.py` fails on `is` or `is not` against an enum member in `src/`.

## Time

- Records hold UTC timestamps with whole seconds. Use `eviseal.core.clock.format_timestamp` and `parse_timestamp`.
- Code that needs the current time takes a `Clock` argument (services get it from `RequestContext`). Tests pass a `FixedClock`. Never call `datetime.now()` in business logic.
- Never use a naive datetime.

## Files and untrusted input

- Use `pathlib.Path`.
- Read large files in chunks with a size limit (`codec.digest_stream` shows the pattern). Never load a whole evidence file into memory.
- Never build a filesystem path from user input, a file name supplied at upload, or a path inside a ZIP. Build paths from validated IDs.
- Open originals read-only. Nothing in eviSeal writes to an original after intake.
- Write a file that must never replace another, such as a key, checkpoint, ZIP or receipt, with `eviseal.core.files.write_new_file`. It refuses an existing path.
- docs/security.md has the full rules for uploads, ZIPs and evidence storage.

## Database models

- One model module per area under `server/db/models/`, imported in that package's `__init__.py` so Alembic finds it.
- Use `UtcDateTime` from `server/db/base.py` for every timestamp column. It stores UTC and returns aware datetimes, which SQLite cannot do on its own, and keeps microseconds on MySQL.
- Use `id_string(<length>)` from `server/db/base.py` for every column that holds an ID, a username or a hash, so it compares byte for byte on MySQL too. A column that only references another table through `ForeignKey` copies that column's type and needs none of its own.
- Use `long_text()` from `server/db/base.py` for JSON documents that may pass 64 KiB, such as signed records, certificates and inventories. Plain `Text` is limited to 64 KiB on MySQL.
- In an `UPDATE` whose `SET` expressions read other columns of the same row, use `ordered_values` and assign the columns that are read last. MySQL assigns left to right, and a later expression sees the new value; SQLite and PostgreSQL use the old row for all of them. `identity._record_failure` shows the pattern.
- Service entry points take the `Database` and open a unit of work with `database.scope()`. A helper that must see the same transaction as its caller takes the caller's `Session`, as `cases.roles_on_case` does.
- Every schema change comes with an Alembic migration in the same pull request (`alembic revision --autogenerate -m "<what changed>"`). Read the generated file before committing it.
- Use the ORM or SQLAlchemy expressions. Never build SQL by joining strings.
- Do a request's changes in one unit of work, so a failure leaves nothing half written. A denied attempt is the exception: commit its custody entry in a separate unit of work before raising, or the rollback will erase it.

## Logging

- Use `logging.getLogger(__name__)`. Do not print from library code; only the CLI entry points print.
- Never log passwords, tokens, private keys, database URLs or evidence content. Log IDs and outcomes instead.
- Log every denied attempt at INFO or above with the actor, case, item and action.

## Naming

- Modules and functions: `snake_case`. Classes: `PascalCase`. Constants: `UPPER_SNAKE_CASE`.
- Use the A4 vocabulary: item, version, case, grant, export actor, recipient, checkpoint, receipt, Accept, Hold, Reject.
- Interface names from A4 view 07 map to snake_case functions: `checkChain` becomes `check_chain`, `encodeMember` becomes `encode_member`.
- Task IDs use the owner prefix FAI, ADL or SAE (for example FAI-3) so they never clash with scenario IDs such as F3 or A3.

## Tests

docs/testing.md covers layout, markers, fixtures and the scenario catalogue. In short: every pull request that adds behaviour adds tests for it, and a test for an A4 scenario carries `@pytest.mark.scenario("<id>")`.

## Dependencies

- Add a dependency only when the standard library or an existing dependency cannot do the job. Say why in the pull request.
- Put it in the right extra in `pyproject.toml`. The base install stays small because the receiving team installs only the core and the CLI.
- Regenerate `requirements/constraints.txt` as its header explains, and check that the license allows our use.

## Writing

Docs, comments, docstrings, commit messages and UI text are written for people. Use plain words, active voice and short sentences. Headings use sentence case. Say what something does without selling it. Use the same term for the same thing everywhere, and give conditions before instructions ("If the key is missing, return Hold"). Before merging documentation, reread it for filler, inflated claims and vague instructions. Avoid em dashes in prose, bold labels at the start of list items, and "not X but Y" phrasing that argues with a claim nobody made.
