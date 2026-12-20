# Contributing

This file says how to report a bug or ask a question, how to propose a change, and what a change comes with.

## Reporting a bug or asking a question

Open an issue in this repository on GitHub. Say which version or commit you used, what you ran, what you expected and
what happened.

Do not report a suspected vulnerability in an issue. Report it privately, as [`SECURITY.md`](SECURITY.md), "Reporting a
vulnerability", describes.

## Proposing a change

Open an issue that describes the change, or open a pull request with it.

## What a change comes with

- Tests for new behaviour, in `tests/`.
- The repository's own checks pass. Run these from the root folder of a clone (Python 3.12 or later, and `uv`):

```
uv sync
uv run pytest -q
```

  `uv sync` installs the versions `uv.lock` names. In another environment the tests need `cryptography` 48.0.0 or later,
  although the package itself accepts 46: they sign with its ML-DSA-87, and 48.0.0 is the first release whose published
  wheel can do that (measured on Linux x86_64).

  The tests include the checks of licence headers (`tests/test_licence_headers.py`), of machine paths and private text
  (`tests/test_no_machine_paths.py`) and of the documents (`tests/test_doc_claims.py`).

## Style

The style rules a tool of this repository enforces are these:

- Every source file starts with the SPDX identifier and the copyright line (`tests/test_licence_headers.py`).
- No tracked file names a home directory, a private working folder or the source files of Requisition's server
  (`tests/test_no_machine_paths.py`).

## Licence

A contribution is made under the Apache License 2.0, the licence of this repository ([`LICENSE`](LICENSE)).

## How a change reaches `main`

The maintainer reviews a proposed change and applies the changes it accepts. An accepted change arrives on `main` in a
commit made by the maintainer, and [`CHANGELOG.md`](CHANGELOG.md) credits the contributor. Releases are signed as
[`RELEASING.md`](RELEASING.md) describes.

See [`GOVERNANCE.md`](GOVERNANCE.md) for who maintains the repository.
