# canonical_payload.v4 vectors (a byte copy)

`vectors.jsonl` and `negative/cases.jsonl` are byte copies of the files of the same name in the `requisition`
repository's canonical version 4 fixture folder. They are generated there (`generate.mjs`), and the expected bytes of
every accepted row are computed by the method RFC 8785 gives for ECMAScript, not by an implementation under test.
The sources of the rows are on this page. The `source` member of the eight Probity rows ends in "SOURCES.md": that
is the source list of the folder they were generated in, and this page holds its content for them.

| file | SHA-256 |
|---|---|
| `vectors.jsonl` | `994c7ead2259b0fbbe5201b29f189e84d25c16bc6f12cc3c3a5a5d5cd4643f98` |
| `negative/cases.jsonl` | `ef5a499a9ed1e8fe336eee104e49457f9e157c4b760a8f46e1d2948c0964d669` |

## Rows of `vectors.jsonl` by source (the `source` member of each row)

| `source` starts with | what it is | rows | terms |
|---|---|---|---|
| `RFC 8785` | the samples of RFC 8785 sections 3.2.2 to 3.2.4, the control-character escapes of 3.2.2.2 and the number table of Appendix B (rebuilt from the IEEE 754 bit patterns the RFC prints) | 66 | IETF Trust Legal Provisions |
| `probityai/agent-evidence-vectors` | rows copied from the Probity corpus below (input bytes and expected bytes) | 8 | Apache-2.0 |
| `own` | written for the tests of the project that generates this file | 268 | this repository's |

## Third-party rows: Probity agent-evidence-vectors

- Repository: `https://github.com/probityai/agent-evidence-vectors`
- Commit: `13247ea551e470fb57413fdfab4f2738147613a1` (tag `v0.36.3`)
- File: `corpora/jcs-byte-vectors/cases.json`, SHA-256 `b07c54bc8d72d6cb79e9e249df973a01c70a456e5e1820bd00b4e6ca4903a29f`
- Licence: Apache License 2.0.
- What was taken: the data of eight cases (input and expected canonical bytes); each row's id is `probity-` and the
  upstream case name. No Probity code was copied or run.
- Change made: the data was re-encoded into this file's row shape (`input_b64`, `canonical_b64`); the bytes are
  unchanged.
- Not taken: the eleven decimal rows of that corpus, whose upstream origin is another project whose terms of
  redistribution were not verified.

`THIRD-PARTY.md` and `NOTICE` list these rows.

Never edit these here. The runner in this repository pins both digests; `requisition`'s
differential tool checks the copies byte for byte before it runs the four runners.
