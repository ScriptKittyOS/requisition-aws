# Conformance corpus of the offline verifiers

One set of input files and one table of expected verdicts that the verifiers named here run:
the Python receipt verifier (`verify_receipt.py`), the Elixir receipt verifier (the Hex package
`requisition_receipt_verifier`), the lab record verifier (`lab-verify`), the offline record verifier
(`verify_offline.py`, in this kit and in the `requisition-aws` package), the chain verifier of `requisition-aws`
(`verify_chain.py`), the record check of the `requisition-aws` gate, and the offline verifier of `requisition-ts`
(`verifyRecord`). Two verifiers that agree on every row give the same answer to the same bytes.

Every key in this corpus is a test key. The keys `tools/build.py` makes are synthetic: each private key is derived from
a public seed text (`SEED`), so anyone can sign with it and nothing it signs proves anything outside these tests. The
records under `cases/m-commercial/` and `cases/m-nss/` were not made here: the issuing system wrote them with its own
signer under the test keys of its own test suite (below, "Minted records"); their key files hold those test keys'
public halves, and nothing they sign proves anything outside these tests either.

## Files

- `cases.json`: the table. `{"format": "requisition-conformance/v1", "cases": [row, ...]}`.
- `cases/<folder>/...`: the input files of a row. `cases/args.json` and `cases/args-other.json` are the arguments
  objects shared by many rows.
- `codes.json`: the one table of every code these verifiers print (below).
- `minted.json`: the rows over the minted records (below, "Minted records"); `tools/build.py` adds them to `cases.json`.
- `needs.json`: the ids of the rows that carry `needs`, derived by the offline verifier kit's `tools/derive-needs.py` (below, "Running it");
  `tools/build.py` adds the marks to `cases.json` from it and writes none itself.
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
| `profile` | the record family: `evaluation-lab` (2,406 rows) or `production` (338 rows: every row of classes `V1C`, `V1D`, `V1F` and `V1W`) |
| `surface` | the interface the row is run through: `receipt` (a receipt verifier: `--receipt --registry`, and the log checkpoint flags), `lab` (lab-verify: `--receipt --registry --act-hash`), `offline` (verify_offline: `--arguments --act-type --record --registry --lab-verify`), `chain` (verify_chain: `--registry --export`), `record` (a library's record check: the record, the key file, the expected act), `kit` (a script of this kit) |
| `inputs` | the files and values the surface takes, by role (a `record` row's expected act is the arguments of `@args` under the act type `payments.refund_send`, or the row's `expect_act_type` where it has one); a file name is relative to `cases/<files_of or id>/`; `@args` and `@args-other` name the shared arguments files; `@scratch:NAME` is a file the runner creates in an empty folder of its own (the held-state file), where the row's `held_state_before` names a file of the row that the runner copies there first (the held state the relying party starts with); the log checkpoint's inputs are `checkpoint`, `inclusion_proof`, `witness_policy`, `held_state`, `consistency_proof`, `key_transition` and `held_to_transition_proof`, each given to its flag |
| `flags` | further command-line flags, in order |
| `options` | for the `record` surface: `requirePq`, `allowClassicalOnly`, `acceptSigners` (absent: the library's default set, `kms` alone; `"any"`: every signer; else the list of signer labels) |
| `expect` | `{"answer": "pass" or "refuse" or "usage", "code": the refusal code or null}` |
| `held_after` | where present: the held-state file's content after the run, or null for "no file" |
| `files_of` | where present: the folder that holds the row's files, when it is not the row's id |
| `needs` | where present: `["mldsa87"]`, derived and never written by hand: the reference receipt verifier, run on the row with its pinned vendored ML-DSA-87 file absent, answers usage, `mldsa87_unavailable_in_runtime` (below) |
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

## Minted records

`cases/m-commercial/`, `cases/m-nss/` and `cases/m-log/` hold records the issuing system wrote on its real lab path, in
three worlds. `commercial` and `nss` hold records of version 1 (a proposal, two passkey approvals, the statement, an
allow and its use and outcome, a deny, a second act approved and allowed, the window ledger's refusal): `commercial`
with an ML-DSA-87 line and an ECDSA P-384 line, `nss` with one ML-DSA-87 line and the floor `nss`. `records/` is each
record as written, `answers/` the answers served; `signed/` is a record changed one way and signed again by the issuing
system's own signer with the same keys (a faulty or compromised issuing path); `displayed/` and `wrapped/` are records
as written with members added outside the signed bytes (what a holder of a record can do with no key). `world.json`
names the act type, the act hashes and the floor. `chains/` is the account chain the issuing system exported
(`export.json`), and that chain with records changed one way and the chain after them signed again by the issuing
system's own signer (`seat_*.json`). `m-log` holds the log's checkpoints and their key changes: `notes/` the signed
checkpoints, `changes/` the key changes and the lists of them, `proofs/` the log's inclusion and consistency proofs,
`held/` and `policies/` the relying party's own inputs, written beside the checkpoints by the recipe, `records/r1.json`
the logged record. `minted.json` holds the rows over all of it; `tools/build.py` changes none of these bytes.

Every key in these files is derived from the corpus's published seed, as every other key of the corpus is: the development
keys of the key files (`lab-keys.json` of each world, the Ed25519 key named `lab-dev-ed25519` and the ML-DSA-87 key
named `lab-dev-mldsa87`) are the keys `tools/build.py` makes from that seed and those names, so their private halves
are public. `python3 -I tools/check_lab_keys.py --noble-dir DIR` derives them and refuses a key file with an entry
that is not one of them. The log keys of `m-log` (B, C and X) are not derived: they are random, were made once for the
run, and appear only in the notes, the policies and the key lists of that world, never in a key file.

Not every record of `m-log` is the real producer's output. The checkpoint producer refuses a retired key that signs again
and a retired key that hands the log to a second successor. Three kinds of file were therefore made with a signer
that is deliberately faulty (the producer with that one refusal turned off, in the test only), to model a compromised
issuing path; rows of class `LK` read them (a reader refuses the fork they show, and one control shows only the change to X): the notes `c6.x.v1` (the retired key A hands
the log to X, and X signs) and `c9.b.v1` (the retired key B signs again), the key change `changes/a-to-x.json`, and the
lists that name X (`list-a-b-a-x-b-c.json`, `list-a-b-a-x.json`, `list-a-x.json`). Every other file of `m-log` is the real
producer's output as written, or an input the recipe writes beside it: the notes `c3.a.v1`, `c4.b.v1`, `c5.b.v1`,
`c7.c.v1` and `c8.c.v1` (the key chain A, B, C), the changes `a-to-b.json` and `b-to-c.json` and the lists made from them,
and the proofs and the record the log served. `a-to-b.endorsement-changed.json`, the held states and the policies are
made by the recipe from those files.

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
| `LK` | the log's key changes (the offline verifier kit's `verifier/CHECKPOINTS.md`, "Key changes"): a log key has one successor (two changes from one key are `checkpoint_key_fork`), the changes are followed from the key the relying party starts from, and only the last key of that chain signs the checkpoint (a key the chain retired signs nothing: `checkpoint_no_trusted_signature`); a change no chain reaches is `checkpoint_transition_unendorsed`; and the held state names the log key(s) that signed the checkpoint it holds, so a refreshed pin list cannot swap the log's key. The rows read `cases/m-log/`, which the issuing system's own log wrote (the log signer, key changes and proofs); the relying party's lists of changes and held-state files are written beside them, and the one change with a byte of its endorsement changed, and the four held-state files whose `log_keys` is no list of distinct SHA-384 digests (a usage error: exit 2), are hand-built (their rows say so) |
| `R` | one reading rule and one key rule on every surface: integers within +-(2^53-1), a retired key with no `valid_to`, an algorithm that is absent or not exactly `ed25519` or `mldsa87`, signed metadata that is not an object, an absent `receipt_hash` |
| `V1` | a record of version 1 (signature lines under a floor the relying party names with `--floor`): on `nss` one ML-DSA-87 line decides alone and an ECDSA P-384 line is never looked at; on `commercial` both lines are required and both must verify; a line under a key the key file does not name is not looked at, one of an unknown algorithm under a key it names is refused; the envelope's form, its SHA-384 receipt hash, the key rule of version 1 (`sign_until`, `verify_until`, the instant of verification `--at`), the forms of each key and signature, the bound of 4,096 signed bytes; no floor, or an unknown one, is a usage error. A row that names `mldsa87` in `needs` rests on an ML-DSA-87 signature checked: a receipt verifier whose runtime cannot check one answers it usage, `mldsa87_unavailable_in_runtime` |
| `V1C` | the seats of an account chain of version 1 are bound to the record that names them: the real chain passes (the lab's development key under its version 0 rows: a lab pass); an allow decision whose authority group is not its statement's is `authority_group_mismatch`; an approval seated for another act, by another principal than the record's sanctioner, given by its requester, of an event that is not an approving one, whose window does not hold the statement, or whose passkey's enrolment names another principal, is `seat_record_unbound` (minted records) |
| `V1D` | the envelope of a record of version 1 is closed: exactly `signed_payload`, `receipt_hash` and `signatures`. A record the issuing system signed, with one member added beside the three (a displayed `verdict`, `receipt_type`, `status`, `sequence` or `metadata`, a note, a public key, a co-signature, a null), is refused `envelope_malformed` by the receipt verifiers and lab-verify, never shown; each record as issued passes (minted records) |
| `V1F` | the family and the authority group of a record of version 1, held by every reader that says it verified one, the receipt verifiers included: a record the issuing system signed (its own signer and keys) outside the family (`requisition.receipt.v1`, a kind of version 1, profile `production`) is `lab_record_family_unsupported`; one whose authority group is not the record format's, or that signs a verdict its kind does not sign (a decision signs allow or deny, a refusal signs refuse, no other kind signs one), is `lab_authority_group_inconsistent` (minted records) |
| `V1W` | one record file, one record, for a record of version 1: a file that is itself a record and also holds a record form under `decision`, `statement`, `record` or `receipt`, or that holds two wrapped records, is a usage error, `record_form_ambiguous`, whichever reader reads it; a bare record, one wrapped record and an answer of the issuing system are read (minted records) |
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
says: a runner told the runtime lacks it (`--without mldsa87`) expects that answer on those rows, and only there, and
finds the held-state file of such a row as the relying party started with it (the row's `held_state_before`, or none).
The order of the checks is the same on every runtime: only the ML-DSA-87 step itself answers so, so a row whose answer
comes before that step (a malformed envelope, a key the key rule refuses, a checkpoint input that is a usage error) is
answered as the row says on a runtime without ML-DSA-87 and carries no `needs`. The marks are derived from the reference
verifier's own answers, not written: the kit's `tools/derive-needs.py --write` writes `needs.json`, and `--check`, run by
`conformance/run.sh`, exits 4 when `needs.json` or the marks of `cases.json` are not that derivation, and 1 when they
are and the runner, told `--without mldsa87`, gives that verifier alone a RED row; `conformance/run.sh` exits with the
same code.

What `needs` says, exactly: it marks the rows whose expected answer the reference verifier reaches only after its
ML-DSA-87 step (it holds a record's family and authority group after its signatures; `elixir/VERDICTS.md`, "Record
version 1", states the order of the checks). It does not say that the expected
answer rests on the signature. Of the 166 marked rows (counted from `cases.json`), 52 expect a pass and 114 expect a
refusal: 66 `lab_authority_group_inconsistent`, 22 `lab_record_family_unsupported`, 6 `signature_invalid`, 4
`checkpoint_key_fork`, 4 `checkpoint_no_trusted_signature`, 4 `checkpoint_transition_unendorsed`, 3 `signature_malformed`, 2
`key_revoked`, 1 `line_algorithm_unknown`, 1 `pq_missing` and 1 `required_line_missing`. Most of these refusals are not
about the ML-DSA-87 signature itself. A verifier without ML-DSA-87 must answer usage, `mldsa87_unavailable_in_runtime`
(nothing judged), on each of the 166, and a verifier that refuses one of them earlier than the reference does answers
differently from the reference and is RED under `--without mldsa87`: which is why the order of the checks is part of
the rule.

A `--without mldsa87` run, and `derive-needs.py`, judge a tree by that tree's own reference verifier (the marks are what
that verifier answers without its vendored file). `SHA256SUMS` lists that verifier, the runner, `tools/derive-needs.py`,
the corpus and its marks, and the signed tag of a release covers that list: it is what anchors them together.
`--without mldsa87` tells the runner what the runtime lacks; it does not probe the verifier.
