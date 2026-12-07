# Conformance corpus of the offline verifiers

One set of input files and one table of expected verdicts that every public verifier of Requisition's records runs:
the Python receipt verifier (`verify_receipt.py`), the Elixir receipt verifier (the Hex package
`requisition_receipt_verifier`), the lab record verifier (`lab-verify`), the offline record verifier
(`verify_offline.py`, in this kit and in the `requisition-aws` package), the chain verifier of `requisition-aws`
(`verify_chain.py`), the record check of the `requisition-aws` gate, and the offline verifier of `requisition-ts`
(`verifyRecord`). Two verifiers that agree on every row give the same answer to the same bytes.

Every key in this corpus is synthetic. Each private key is derived from a public seed text (`tools/build.py`,
`SEED`), so anyone can sign with it and nothing it signs proves anything outside these tests.

## Files

- `cases.json`: the table. `{"format": "requisition-conformance/v1", "cases": [row, ...]}`.
- `cases/<folder>/...`: the input files of a row. `cases/args.json` and `cases/args-other.json` are the arguments
  objects shared by many rows.
- `codes.json`: the one table of every code these verifiers print (below).
- `MANIFEST.sha256`: the SHA-256 of every file above. A runner refuses to give a verdict when one differs.
- `tools/build.py`, `tools/mldsa87-sign.mjs` and `tools/p384-sign.mjs`: the generator. `python3 -I tools/build.py
  --noble-dir DIR` writes every file; `--check` compares and exits 1 on any difference. DIR holds
  `node_modules/@noble/post-quantum` (version 0.7.1) and `node_modules/@noble/curves` (version 2.4.0), used only to
  make the ML-DSA-87 and the ECDSA P-384 keys and signatures (both deterministic); running the corpus needs neither.

## A row

| member | meaning |
|---|---|
| `id` | unique name of the row |
| `class` | the defect class the row tests: one of the labels of "The classes", below |
| `profile` | the record family (`evaluation-lab` for every row of this version) |
| `surface` | the interface the row is run through: `receipt` (a receipt verifier: `--receipt --registry`, and the log checkpoint flags), `lab` (lab-verify: `--receipt --registry --act-hash`), `offline` (verify_offline: `--arguments --act-type --record --registry --lab-verify`), `chain` (verify_chain: `--registry --export`), `record` (a library's record check: the record, the key file, the expected act), `kit` (a script of this kit) |
| `inputs` | the files and values the surface takes, by role (a `record` row's expected act is the arguments of `@args` under the act type `payments.refund_send`, or the row's `expect_act_type` where it has one); a file name is relative to `cases/<files_of or id>/`; `@args` and `@args-other` name the shared arguments files; `@scratch:NAME` is a file the runner creates in an empty folder of its own (the held-state file) |
| `flags` | further command-line flags, in order |
| `options` | for the `record` surface: `requirePq`, `allowClassicalOnly`, `acceptSigners` (absent: the library's default set, `kms` alone; `"any"`: every signer; else the list of signer labels) |
| `expect` | `{"answer": "pass" or "refuse" or "usage", "code": the refusal code or null}` |
| `held_after` | where present: the held-state file's content after the run, or null for "no file" |
| `files_of` | where present: the folder that holds the row's files, when it is not the row's id |
| `needs` | where present: `["mldsa87"]`, the row's verdict rests on an ML-DSA-87 signature checked (below) |
| `note` | what the row changes, in one sentence |

`answer` is the verdict class: `pass`, `refuse`, `usage`, or `unchecked` (lab-verify's exit 7: an ML-DSA-87
signature it does not compute, never a pass). A command-line verifier gives it as its exit status by the one exit table
of these verifiers: 0 pass; 1 the record is refused; 2 usage (nothing was judged); 3 the inner verifier answered
otherwise (verify_offline); 4 post-quantum refused (verify_offline); 5 trust not established; 6 refused after a valid
signature; 7 not checked (lab-verify, ML-DSA-87 signature); 8 lab pass (every check held under a lab key, which is
never a trust root: lab-verify's `pass` rows expect 8, and so does a `pass` row of verify_offline or verify_chain
whose code is `lab_dev_key`, a record that is not a KMS record; their pass is 0 only when the record's signed signer is
`kms` and every entry of the key file that holds its public key says signer `kms`). A row whose `code` is not null compares the code printed whatever its answer. A library gives `ok` true for pass,
`ok` true with its lab flag set for a lab pass (a row's code `lab_dev_key`), `ok` false with the code for refuse, and
raises its argument or key-file error for usage.

One default accept set: a verifier that reads a signer and is given no accepted signers accepts `kms` alone, and a
library's key file read with its constructor's default does the same; `--accept-signer any` (a library's set "any")
accepts every signer, and `any` beside a label is a usage error. A pass is a KMS pass only when the record's signed signer
is `kms` and every entry of the key file that holds its public key says signer `kms`; any other pass is a lab pass. The receipt verifiers read no signer: the registry of chapter 10 of the
record format names none.

## The classes

Every value of `class` in `cases.json` is a row of this table; a label is this corpus's own name for what its rows
test, and no other document defines it. The labels C9 and C12 are not used: no row has either.

| class | what its rows test |
|---|---|
| `C1` | a witness policy of the log checkpoint and its quorum: one witness reached by two paths, or under two names, is refused, and so are a log key also named as a witness, one log key on two lines and a line with a field after its last; the controls meet or miss the quorum |
| `C2` | inputs two readers could split differently: the field separators, line ends, comments and thresholds of a witness policy, and a null member in the record file or the inclusion proof |
| `C3` | a witness policy that names no log is not read: nothing passes under it |
| `C4` | the post-quantum expectation never switched off in silence: an Ed25519-only record under a key file that holds an ML-DSA-87 entry (each spelling of the algorithm, signer, status and window), and a valid co-signature as the control |
| `C5` | a member displayed beside the envelope that differs from the signed member of that name, on every key path |
| `C6` | a kit script given another record than the one it names (the statement copied over the decision) fails |
| `C7` | one spelling of a signature, a key or a co-signature: a base64 spelling that is not the canonical one has no bytes |
| `C8` | malformed input: a file over the size bound, a lone surrogate, and signed bytes the reading rule does not read (a repeated member, nesting over 64, NaN, Infinity, an integer it does not read) are refused or a usage error, never a crash and never a pass; a record file holding two record forms is a usage error |
| `C10` | the held-state file: a pass writes the checkpoint's size, a refusal writes nothing |
| `C11` | a helper run without its SHA-256 checked: a verify_receipt.py planted beside lab-verify is never run |
| `C13` | a check that cannot fail: the kit's interop script given a cases file of one line fails |
| `C14` | an empty act type, given as the expected act or signed into the record |
| `CUT` | the relying party's cutover instant (`--pq-required-from`): a record of version 0 signed at or after it passes only with an ML-DSA-87 co-signature that covers its signed bytes and verifies under a usable key of the key file, and `--allow-classical-only` does not lift that; one signed before it is judged as before; an instant that names no real date and time is a usage error |
| `D` | a development key's pass: a lab pass (verify_offline exit 8, `lab_dev_key`), and a lab KMS key's pass as the control; a pass is a KMS pass only when the signed signer and every key file entry of its public key say `kms` |
| `F` | a record of a family the lab verifiers do not read (another profile, a later receipt type): not judged, never accused |
| `hands` | the signed hands label in its current spelling passes |
| `K` | the envelope's key_id bound to the signed one; a key's standing judged by its public key (one public key under two ids takes the strictest standing); a key file with an entry that fails its own form refused as a whole |
| `Q` | the post-quantum expectation and a stripped co-signature on every surface (a member `cosignature` that is not a co-signature is none); a co-signature beside the four fields of the record's own envelope, bare or inside an answer's `{decision}` form, judged as one beside the wrapped record (the `q-member-` rows), and one inside the wrapped envelope with a different one beside the wrapper refused as two (usage where a record file is read, `cosignature_invalid` on the chain); and no flag of a public verifier lifting either (`--cosignature-checked-by-caller` is no argument: usage); the stripped refusal is the last before the post-quantum expectation, so a stripped record that also fails an earlier check (its signature, its key's standing or window, the key_id binding, the reading rule, the key file's form) answers that check's code, never `cosignature_stripped` (the `q-order-` rows, each beside a control that announces no co-signature) |
| `R` | one reading rule and one key rule on every surface: integers within +-(2^53-1), a retired key with no `valid_to`, an algorithm that is absent or not exactly `ed25519` or `mldsa87`, signed metadata that is not an object, an absent `receipt_hash` |
| `V1` | a record of version 1 (signature lines under a floor the relying party names with `--floor`): on `nss` one ML-DSA-87 line decides alone and an ECDSA P-384 line is never looked at; on `commercial` both lines are required and both must verify; a line under a key the key file does not name is not looked at, one of an unknown algorithm under a key it names is refused; the envelope's form, its SHA-384 receipt hash, the key rule of version 1 (`sign_until`, `verify_until`, the instant of verification `--at`), the forms of each key and signature, the bound of 4,096 signed bytes; no floor, or an unknown one, is a usage error. A row that names `mldsa87` in `needs` rests on an ML-DSA-87 signature checked: a receipt verifier whose runtime cannot check one answers it usage, `mldsa87_unavailable_in_runtime` |
| `W` | an instant that names no real date or time (in a signed `occurred_at` or a key window) is not an instant |

## Running it

A runner reads `cases.json`, checks `MANIFEST.sha256`, runs every row of the surfaces its verifier has, and exits 0
only when every row ran and every answer (and code, where the verifier prints one) is the expected one. A run that
skipped a row, or ran fewer rows than the table holds for its surfaces, is not a pass.

## The code table

`codes.json` is `{"format": "requisition-conformance-codes/v1", "codes": [row, ...]}`, one row per code: `code`,
`printed_by` (the verifiers whose own source names it: `receipt` the Python and Elixir receipt verifiers, `lab`
lab-verify, `offline` verify_offline, `chain` verify_chain, `aws_lib` the `requisition-aws` gate and key file, `ts_lib`
the `requisition-ts` record check and key file), `same_as`, `meaning`, and `pass` on the four answers that are not a
refusal. Every code in `cases.json` is a row of it, and each verifier's tests check that the codes its source names
are exactly its rows.

The `lab_` rule: a code that starts with `lab_` is lab-verify's own, and no other verifier prints one, except
verify_offline, which passes lab-verify's answer on as lab-verify printed it, and `lab_dev_key`, the one code of a lab
pass, which verify_offline and verify_chain print for their own. `lab_X` means the same as the row `X`,
named in `same_as`; where chapter 4 of the record format specification fixed another spelling, `same_as` names the row
it means and `meaning` says so (`lab_key_status_not_active` is the key rule's `key_status_unusable`). A `lab_` row with
`same_as` null is lab-verify's alone. lab-verify passes the receipt verifier's refusals on unprefixed. A row that
expects `X` on the `lab` or `offline` surface is met by `lab_X` printed by lab-verify.

A usage error that names the form of an input it read (the key file, the record file) ends with the code of that form
(`key_algorithm_unknown`, `registry_duplicate_key`, `key_config_invalid`, `key_not_prime_order`,
`record_form_ambiguous`); an input that is not read, and a malformed call, carry no code (the rows say `null`). The Elixir receipt verifier ends its usage answer with `ed25519_unavailable_in_runtime` when its runtime refuses
Ed25519 (an Erlang/OTP whose OpenSSL runs in FIPS mode): nothing was judged, and the Python receipt verifier, which
needs no such runtime, never answers it. No row runs it: a runner's runtime is not an input of a row. In the same
way a receipt verifier whose runtime cannot check an ML-DSA-87 signature (the Elixir one on an Erlang/OTP whose crypto
has no ML-DSA-87; the Python one when its pinned `vendor/mldsa.py` is absent or changed) answers a row that names
`mldsa87` in `needs` with usage, `mldsa87_unavailable_in_runtime` (nothing judged), and every other row as the row
says: a runner told the runtime lacks it (`--without mldsa87`) expects that answer on those rows, and only there.
