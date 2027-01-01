# Contributing to SENTINEL

Thanks for looking. SENTINEL is a research project about evidence for AI agent execution: a
synthetic experiment engine, a containment harness, and a verifier that checks the evidence those
experiments produce. The most useful contributions make a claim easier to test, make the evidence
easier to check, or make a limit clearer.

## Before you start

- Open an issue for any non-trivial change before writing it. Changes that touch the evidence
  format, the verifier, or the published numbers need agreement first, because committed bundles and
  the documents that cite them must keep verifying.
- Security problems do not go in an issue. Follow [SECURITY.md](SECURITY.md).

## Ground rules

- `main` is protected by convention: do not commit to it directly. Work on a branch and open a pull
  request.
- One pull request, one change. Leave unrelated edits out.
- Do not change committed evidence bundles, published results, or the documents that state them
  unless that is the point of the pull request, and then say what moves and why.
- The test suite must pass locally before you open the pull request.
- The lab is synthetic by design: no real credentials, personal data, live hosts or third-party
  systems in fixtures, tests or examples.

## Development setup

Requirements: Python 3.10 or later.

```bash
git clone https://github.com/zopair/SENTINEL.git
cd SENTINEL
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
```

The same commands run in CI (`.github/workflows/tests.yml`) on every pull request.

## Pull requests

- Branch from `main` and name the branch for the change (`fix/...`, `docs/...`, `feat/...`).
- Say what changed, why, and how you tested it. If a number moves, say which number.
- Keep the description factual: state what the code does and what it does not do.
- Expect review comments about claims. This project would rather state a limit than overstate a
  result.

## Reporting a bug

Use the issue template. Include the commit, the exact command, the seed if the run is seeded, and
the output you got next to the output you expected.

## Contributions and intellectual property

External contributions are not currently accepted. A proposed contribution requires prior
written approval and a separate signed agreement defining ownership and licensing before any
code, documentation, tests, or other material is submitted. Opening an issue or discussing an
idea does not grant permission to use SENTINEL or contribute material under the current
proprietary terms.
