# eviSeal documentation

These documents describe how eviSeal is built and how the team works on it. They follow the A4 technical design and stay in step with the code: a pull request that changes a rule described here updates the document in the same pull request.

## Reading order for a new team member

1. [architecture.md](architecture.md): the parts of the system, how data moves between them, and the import rules CI enforces.
2. [conventions.md](conventions.md): how to write code here, including file headers, comments, errors, time handling and the one-function-one-place rule.
3. [plan.md](plan.md): the pilot tasks, who owns each one, the dates, and what depends on what.
4. [../CONTRIBUTING.md](../CONTRIBUTING.md): branches, commits, pull requests and reviews.
5. [setup.md](setup.md): getting a working environment on Windows, Fedora or macOS.

## Reference

| Document | Use it when |
| --- | --- |
| [demo.md](demo.md) | You want to run the pilot demo, or show it to someone |
| [records.md](records.md) | You build, sign, hash or check any record, tree or ZIP |
| [security.md](security.md) | You handle keys, passwords, uploads, ZIPs, evidence files or HTTP endpoints |
| [uploads.md](uploads.md) | You work on evidence upload, on either the backend or the frontend |
| [testing.md](testing.md) | You write tests, fixtures or scenario runs |
| [decisions.md](decisions.md) | You want to know why the repository is set up the way it is |

## Source documents

The design comes from the team's capstone assessments: A1 (project proposal, 21 November 2026), A3 (baseline reproduction, 1 December 2026) and A4 (technical design and evaluation protocol, 6 December 2026). References such as "A4 view 05" or "A4 section 3.4" point into those documents. Scenario IDs such as T1 or F4 come from A4 Appendix B and are listed in [../evaluation/expected/scenarios.csv](../evaluation/expected/scenarios.csv).
