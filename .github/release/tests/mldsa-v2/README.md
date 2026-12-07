# Test case files for the key file v2, the SHA-384 digest list and the key transition statement

Made once with three test keys (OpenSSL 3.5.9, `openssl genpkey -algorithm ML-DSA-87`; signatures with
`openssl pkeyutl -sign -rawin`, wrapped by `../../wrap_release_signature.py`), whose private keys were not kept in
this repository. T1 plays the retired key, T2 the new key (status `test`; the cases set it to `release` in a copy where
they need it), T3 the standby key.

| File | What it is |
|---|---|
| `RELEASE-KEYS.json` | the key file (`requisition-release-keys/v2`): T2 `test`, T1 `retired` (it names `past/RELEASE-SHA256SUMS`), T3 `standby` |
| `RELEASE-SHA256SUMS`, `RELEASE-SHA384SUMS` | an example release's two digest lists, each with its signature by T2 (`*.mldsa87.json`) |
| `past/` | a digest list T1 signed before it was retired |
| `unlisted/` | the release's digest list, signed by T1 after it was retired |
| `standby/` | the release's digest list, signed by T3 |
| `notalist/` | bytes that are no digest list, under the digest list's name, signed by T2 |
| `RELEASE-KEY-TRANSITION.json` | the statement in which T1 names T2 as the new key, with its signature by T1 |
| `twice/`, `nonewline/` | a digest list that names a file twice, and one whose last line has no newline, each signed by T2 |
| `to-t3/` | the statement in which T1 names T3, signed by T1 |
| `malformed/` | statements of a wrong form, each signed by T1: another format, another algorithm, one key named twice, a date that does not exist, a date with a time, a date in the ISO basic form, a week date, a date that is a number, a member more, a member less, a key in upper-case hex |
| `attacker/` | the case files' key file with T2 as release and one more release key T4, and a new digest list signed by T4: with the T1 statement, it must be refused |

`../../test-release-scripts.sh` changes copies of them and expects each change to be refused.
