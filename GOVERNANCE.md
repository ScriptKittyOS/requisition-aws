# Governance

## Who maintains this repository

requisition-aws is maintained by Script Kitty OS & Labs (Sudo Apt Holdings LLC), the copyright holder named in
[`NOTICE`](NOTICE). The project has one maintainer today.

## Who decides

The maintainer decides what is accepted into this repository, what a release holds, and when a release is made.

## Roles

- **Maintainer.** Reviews proposed changes, applies the ones accepted, answers issues and reports of vulnerabilities,
  and makes releases. [`CONTRIBUTING.md`](CONTRIBUTING.md) says how a change is proposed.
- **Release signer.** A release is signed with release keys: [`RELEASE-KEYS.json`](RELEASE-KEYS.json) lists the
  ML-DSA-87 keys and [`RELEASE-SIGNERS`](RELEASE-SIGNERS) lists the OpenPGP keys that sign tags. [`RELEASING.md`](RELEASING.md)
  describes how a release is signed and, in section 5, where the keys are and who can use them. This file repeats no key
  value.

## How releases are decided and versioned

The maintainer decides when to release. A version has three numbers (for example `0.5.0`). [`CHANGELOG.md`](CHANGELOG.md)
has one heading per release, newest first, and says what changed in it. [`VERSIONS`](VERSIONS) lists every version
published before the newest, with the source commit and tree each was made from. A release is made from a signed tag, as
[`RELEASING.md`](RELEASING.md) describes.

## Raising a disagreement

Open an issue in this repository. The maintainer decides. A suspected vulnerability is not raised in an issue: see
[`SECURITY.md`](SECURITY.md), "Reporting a vulnerability".
