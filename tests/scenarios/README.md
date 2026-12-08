# Scenario tests

One test per A4 Appendix B scenario, marked with `@pytest.mark.scenario("<id>")`. Expected outcomes come from `evaluation/expected/scenarios.csv`; never hard-code a different answer in a test. The one exception to the folder is A3, the sender case: it needs the server's export service and fixtures, so its marked test is in `tests/unit/server/test_export.py`. docs/testing.md explains how scenario inputs are built from the valid N1 transfer and who owns each group. Owner: Saeed Alzahrani (@salza93).
