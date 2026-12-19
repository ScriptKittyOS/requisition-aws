#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""verify_offline.py -- tie a Requisition lab record to the arguments the approvers were shown.

    python3 -I bin/verify_offline.py --arguments ARGS.json --act-type NAME --record RECORD.json \
        --lab-verify /path/to/bin/lab-verify --registry LAB-KEYS.json \
        [--checkpoint NOTE --inclusion-proof PROOF.json --witness-policy POLICY [--held-size N --held-root ROOT |
         --held-state FILE [--write-held-state]] [--consistency-proof PROOF.json]
         [--key-transition RECORD.json [--held-to-transition-proof PROOF.json]]]
    python3 -I bin/verify_offline.py --arguments ARGS.json --act-type NAME --record RECORD.json \
        --lab-verify /path/to/bin/lab-verify --registry KEYS-V1.json --floor nss|commercial [--at TIME]

ARGS.json   the arguments object exactly as shown to the approvers (for the AWS demo's argument
            rows: {"agent", "session", "tool", "args": {...}}).
NAME        the act type (e.g. payments.refund_send).
RECORD.json a lab record: the four-field envelope {signature, key_id, signed_payload, receipt_hash},
            or a /v1 answer carrying one under "statement" (GET /v1/sanction-requests/:id) or
            "decision" (POST /v1/execute).
--expect-receipt-type TYPE, --expect-statement-id HEX
            optional: the record the caller means. Judged with the binding: the signed receipt_type must be TYPE
            (else receipt_type_unexpected) and the signed metadata.statement_id must be HEX (else
            statement_id_mismatch), exit 1; each flag is given at most once. A statement copied over the decision
            it authorised then no longer passes as that decision.
--at TIME   optional: one instant, YYYY-MM-DDTHH:MM:SSZ; the answer then says whether the record's window was
            open at it (WHAT A PASS SAYS, below).

Two independent halves, both reported:

 1. THE BINDING (this file). It recomputes act_hash = lower-case hex SHA-384 of CanonicalPayload v3
    over ARGS with "act_type" put inside (Requisition's act hash; label
    sha384+canonical_payload.v3) and the arguments digest = SHA-256 of CanonicalPayload v3 over ARGS
    (Requisition's display digest), and compares them with the SIGNED bytes: metadata.act_hash (the
    signed payload_hash when the metadata carries none), act_type, act_hash_alg, and, when the record
    signs one, display_digest (in a decision: display_projection_digest).
    A record under any other label (the withdrawn sha384+canonical_payload.v4 string included; an older opaque one)
    is a MISMATCH on act_hash_alg, and a record with none is refused as ABSENT; neither is ever a pass.
    bin/lab-verify alone takes --act-hash as given and never recomputes it; this is
    the half that ties the decision to these exact arguments.
 2. THE SIGNATURE: Requisition's own bin/lab-verify, unchanged, run by this file (python3 -I
    lab-verify --receipt --registry --act-hash <the recomputed hash> --allow-classical-only, and each
    --accept-signer given here; the record file it is handed carries the co-signature beside the envelope, as given).
    This file judges the post-quantum expectation itself (below), so bin/lab-verify is run with
    --allow-classical-only; no flag lifts any other refusal of it. bin/lab-verify names a carried co-signature "NOT
    checked by this tool": that is its own answer, shown behind "  | ", and section 3 says what this file checked. A
    record bin/lab-verify refuses lab_cosignature_stripped (its last check, so every check before it held) is judged
    here as well, and is refused by this file's own co-signature check (cosignature_stripped, exit 4); were this file
    to find a co-signature there, the two answers disagree and the record FAILS (exit 3). For an Ed25519 record of a
    dev key this file accepts one
    answer: "DEGRADED (lab)" with verdict_code lab_dev_key and exit 8, the status bin/lab-verify gives a lab pass
    and no refusal (one dev key, served by the lab, NOT a trust root). Any other answer is reported as it came, and
    the record FAILS: a bin/lab-verify that answers a lab pass with exit 5 (released before it had a status of its
    own) fails closed.

    A RECORD REQUISITION'S LAB KMS SEAT SIGNED:
    the signed metadata says "signer": "kms" and names "kms_key_arn". bin/lab-verify then answers
    verdict_code lab_kms_key, and lab_dev_key only for a signer-dev record. Each code is accepted only
    for its own signer; a mismatch is a FAIL (exit 3). The PASS line of a signer-kms record prints,
    as the keys the key file pins as AWS KMS keys, the record's signed kms_key_arn (bin/lab-verify
    has compared it with the record's key_id) and, beside a co-signature whose signed cosign member
    has a kms_key_arn, that ARN (this file has compared it with the co-signing key's id: A
    CO-SIGNING LAB KMS KEY, below). It prints no other ARN, and says what offline checking cannot:
    that the private keys are held in AWS KMS is the key file's statement, not checked here.

RECORD.json may also be an ML-DSA-87 record's AgentReceipt form (the
eleven agent_receipt.v1 fields as top-level members plus "signature" and "key_id"), bare or under "receipt"
(beside "decision" in a /v1/execute answer). The signed bytes are then rebuilt by CanonicalPayload v3
over the eleven fields (they re-encode to the stored signed_payload);
when a "decision" envelope rides beside it, the two must name the same bytes.

 3. THE POST-QUANTUM SIGNATURE (only when the key file's entry for the record's key_id says
    "algorithm": "mldsa87"). bin/lab-verify cannot check it (Python's stdlib has no ML-DSA; it
    answers lab_signature_unchecked_mldsa87, exit 7, a status of its own). This file checks it with the vendored
    pure-Python verifier bin/vendor/mldsa.py (Filippo Valsorda's mldsa 1.0.1, CC0-1.0 OR 0BSD; its
    SHA-256 is pinned below and checked before it is loaded): pure ML-DSA-87 (FIPS 204), EMPTY
    context, over the UTF-8 bytes of signed_payload -- the only form the lab seat signs
    (Erlang/OTP's :crypto.verify(:mldsa87, :none, ...)). The key entry must pass
    THE KEY RULE (below), its public_key base64 of 2,592 bytes hashing to its own
    public_key_fingerprint.

CO-SIGNATURES (Requisition
writes them under its ML-DSA-87 co-signing option). An agent-tool record keeps ONE set of signed bytes with TWO
detached signatures: the Ed25519 envelope, and beside it "cosignature", a four-field envelope with the
ML-DSA-87 signature over the SAME signed_payload. The signed metadata says which: "cosign":
{"algorithm": "mldsa87", "key_id": ..., "status": "signed" | "seat_absent" | "signed_bytes_over_bound"}.
When a cosignature is present beside an Ed25519 record (in RECORD.json beside the record, or
--cosignature FILE) this file requires: its signed_payload and receipt_hash EQUAL the record's (byte
equality; nothing is re-serialized), cosign.status "signed", its key_id equal to the signed
cosign.key_id, that key's registry entry an mldsa87 one that passes THE KEY RULE, and the ML-DSA-87
signature valid over those exact bytes. An Ed25519 record whose signed cosign.status is "signed" with
no cosignature beside it was stripped: FAIL. A cosignature is present when --cosignature FILE is given (a file whose
value is not a four-field envelope of text members is a co-signature of the wrong form: FAIL, cosignature_malformed;
and when the signed cosign.status is "signed", such a value carries no co-signature, so the record was stripped:
cosignature_stripped), or when a member "cosignature" that is a four-field envelope of text members is written in
RECORD.json. ONE RECORD, ONE ANSWER: a member "cosignature" beside the four fields of the record's own envelope
(RECORD.json the bare envelope itself, or the envelope a wrapper holds), or beside the wrapped record of a /v1 answer,
that is a four-field envelope is the co-signature carried with the record, read and judged by the same rules wherever
it sits (bin/lab-verify reads one beside the envelope's four fields so too); a member that is not one (null, false,
{}, [], a text, a partial envelope) is no co-signature, wherever it sits, as the record format's rule and every reader
of these records read it (announced by the signed bytes, the record was stripped: cosignature_stripped), and the
report says so (never "co-signature: none" alone). Two different co-signatures are usage (exit 2), never one of them
judged in silence: one inside the wrapped envelope and another beside the wrapper, or --cosignature FILE beside a
record file that carries another.

A CO-SIGNING LAB KMS KEY (cosigning_kms_key; the rule bin/lab-verify's check_kms_key applies to the
record's own key). Requisition signs "signer": "kms" and "kms_key_arn" into the cosign member when the
co-signing seat is a KMS key, and neither when it is the dev seat. The
signed cosign member marks its key a lab KMS key when it says "signer": "kms" or has a kms_key_arn
member. A marked key's cosign member and key file entry must both say signer kms, its key_id must be
the lab KMS prefix of its algorithm + a resource id, and the signed cosign.kms_key_arn must be a KMS
key ARN ending in key/<that resource id>. Otherwise the record FAILS (exit 4) with one line naming the
key id and the values, before the signature is checked. A co-signing key the signed cosign member does
not mark gets no such check (its key file entry's signer label alone does not mark it), and the PASS
line prints no ARN for it.

--require-pq: an ML-DSA-87 signature over the record's bytes (the record's own, or a co-signature) MUST
be present and valid; a record signed "seat_absent" or "signed_bytes_over_bound", or with no cosign
member, FAILS, saying why. An outcome record (requisition.lab.outcome.v0) has no verdict: it is printed
as "outcome reported by the caller (not proof the effect happened)".

POLICY. THE KEY RULE (the issuing server's key rule is its text;
the same one function is in requisition_aws/keys.py and bin/verify_chain.py; tests/vectors/key_rule_vectors.v1.json
its shared vectors): a signature verifies under a key only if the key is not compromised/revoked, is active or retired,
and the record's signed occurred_at lies in [valid_from, valid_to) -- so a retired key verifies its own window and
nothing after it (key_not_valid_at_signing). Here it governs the ML-DSA-87 signature and co-signature (check_mldsa87);
bin/lab-verify applies the same rule itself to the record's own key, Ed25519 or ML-DSA-87 (its apply_key_rule).
--accept-signer LABEL (repeatable): refuse (signer_not_accepted) any record whose key entry's signer is not one of
  the labels, in both halves (forwarded to bin/lab-verify). ONE DEFAULT ACCEPT SET: without it the set is kms alone,
  in both halves, so a development key's record is refused (bin/lab-verify's lab_signer_not_accepted, exit 3) unless
  --accept-signer dev is given (since 0.3.0; before, any signer verified); --accept-signer any accepts every signer,
  and any beside a label is usage (exit 2). A pass under a key that is not a lab KMS key is a lab pass (exit 8).
POST-QUANTUM BY POLICY (PQ-EXPECT): the expectation is a property of the pinned key file and the flags alone. When the
key file holds any entry whose algorithm is mldsa87, an ML-DSA-87 signature (the record's own, or a co-signature) is
REQUIRED without --require-pq; nothing else enters: not the entry's signer, status or window, not the record's signed
occurred_at, not the record's own ``cosign`` claim. --allow-classical-only lifts that (explicit, and said in the
answer); --require-pq requires it of every record and wins over --allow-classical-only. KEY FILE FORM: every object in
the key file's entries names its algorithm exactly ed25519 or mldsa87, else the key file is not read (usage, exit 2),
before any record check, so a misspelt algorithm never switches the expectation off in silence.

LOG CHECKPOINTS (CHECKPOINTS.md, beside this repository's README). The checkpoint flags are handed, as given, to
bin/lab-verify, which hands them to Requisition's verify_receipt.py: the record's inclusion under a checkpoint of the
evaluation environment's log that the log key and the witnesses of the relying party's policy signed, and that the
checkpoint is not older than the tree size the relying party holds. The record file handed on then carries the
co-signature beside the record, whose bytes are part of the record's leaf in the log. A checkpoint refusal (a
checkpoint_ verdict_code) FAILS with exit 6, naming it; a pass requires the line "log checkpoint: all checks held: ..."
in bin/lab-verify's answer (else exit 6 as well), and its PASS line says what the checkpoint shows and no more.
--write-held-state is never handed to bin/lab-verify: this file writes the --held-state file itself, only once every
half passed, by HELD-STATE (one text with bin/lab-verify's and verify_receipt.py's: under a lock file <file>.lock, after
a second read, by a temporary file renamed over it, never lowered; a lock file that exists is usage, exit 2).

WHAT A PASS SAYS. Every PASS (exit 0, or 8 for a lab pass) prints, after its verdict line, one fixed sentence (PASS_LINE, the same text in
every Requisition verifier): a pass shows the bytes were signed under the key supplied, and it is not permission to
act. A deadline the signed bytes carry is reported after it as what the record says, for two kinds of record and no
other: a decision that allowed (the signed verdict is "allow"; its deadline is the signed metadata's exec_not_after,
or not_after when that is absent) and a statement (a statement record with no signed verdict, and exp; its deadline
is exp), each in its own words. A record with no signed verdict and no exp, such as a caller grant, and a record of
another kind that signs exp, have no window. The line is followed by "No
time was compared." With --at TIME (one instant, YYYY-MM-DDTHH:MM:SSZ; any other value, or the flag given twice, is a
usage error, exit 2, judged before any file is read) the last line says instead whether the record's window was open
at that instant: from its start (a decision's decided_at, a statement's nbf) up to, and not at, the deadline, by
comparing the signed text; a record that signs no start has only its end compared, and the line says so. No exit
depends on a time: an expired decision is still a valid record. --at is handed to bin/lab-verify as well, so the
answer of it printed in section 2 (its own sentence and lines, each behind "  | ") compares the same instant; the
bin/lab-verify given must be one that takes the flag. A FAIL prints no line that is the sentence; section 2 may still
show bin/lab-verify's own, behind "  | ", when its half passed and another half failed.
tests/vectors/pass_lines_vectors.v1.json holds the rows.

RECORD VERSION 1. A record with a member signatures (bare, or under "statement", "decision" or "record") is a record
of version 1: signed_payload, a receipt_hash that is the SHA-384 of its signed bytes, and signature lines (ML-DSA-87,
and ECDSA P-384 on the commercial floor). It is read with the key file of version 1 (--registry; GET /v1/keys under
the record format of version 1) and the relying party's floor (--floor nss or commercial). The two halves: 1. the
binding, as above (the act hash, act type and label; the display digest of requisition.statement.v1, the projection
digest of requisition.decision.v1, compared with the arguments; an outcome of version 1 is the caller's report, as
above; the approval and the enrolment record bind no act: act_hash_mismatch); 2. the signatures, judged by the offline
verifier kit's verifier of version 1 through bin/lab-verify, run with --floor, --at when given and
--allow-classical-only only when given (it lifts nothing for version 1), never with --accept-signer. bin/lab-verify
must answer lab_v1_verified with exit 0. Its usage answer (no floor among them: floor_missing) is exit 2; any other
refusal is FAIL exit 3 with its code, the kit's verifier's (envelope_malformed, receipt_hash_mismatch,
signature_invalid, key_revoked, key_verification_ended, required_line_missing, ...), except its act binding codes, for
which the binding's own answer (exit 1) is given. No section 3: --require-pq, and a key file that holds an ML-DSA-87
entry, are met by the floor's ML-DSA-87 line, which the kit's verifier requires. A co-signature (--cosignature, or a
member cosignature beside the record), --accept-signer and the log checkpoint's flags are of a lab record of version
0: given with a record of version 1, they are usage (exit 2), nothing judged; --floor given with a record of version 0
is usage too. A pass is exit 0: no signer set applies to a record of version 1 (the key file given is the relying
party's trust).

EXIT: 0 every half passes (binding equal; lab-verify lab_kms_key for a signer-kms record whose key every key file
entry of it says signer kms, else lab_dev_key, or for an ML-DSA-87 record
lab_signature_unchecked_mldsa87 with its exit 7 AND the ML-DSA-87 signature valid here) and it is A KMS PASS: the
record's signed signer is kms and every entry of the key file that holds a key that signed says signer kms; 8 the
same pass otherwise, where a key that signed is not a lab KMS key (a
development key, exportable and served by the lab, or any other signer accepted with --accept-signer): a LAB PASS,
"verdict_code: lab_dev_key", bin/lab-verify's status for its own lab pass, which no refusal shares (ONE DEFAULT ACCEPT
SET: kms alone unless --accept-signer names more; such a pass is never exit 0; since this release, it was 0); 1 the record does not bind these arguments, or its signed bytes are not read by
the reading rule, or it carries no receipt_hash (receipt_hash_mismatch, signed_payload_unreadable, act_hash_mismatch,
receipt_hash_missing); 3 lab-verify did not answer as above (its own refusal code); 4 the
ML-DSA-87 signature, the co-signature or its key entry fails (the record's own ML-DSA-87 signature: signature_malformed,
signature_invalid, or its key entry's code; cosignature_malformed,
cosignature_invalid, cosignature_stripped), or post-quantum is required (--require-pq, or the key file) and not met
(pq_missing); 6 the log checkpoint is refused (its checkpoint_ code), or not said to hold
(checkpoint_not_established; LOG CHECKPOINTS); 2 usage: nothing about any record was judged, including an input that
is not read (a file over 1,048,576 bytes, or not read by the reading rule: since 0.3.0 this is 2, it was 1), a record
file holding more than one record (record_form_ambiguous, named in the message), an empty --act-type, and a usage
error bin/lab-verify reports for the checkpoint inputs (exit 2 there). Every FAIL ends with one line
"verdict_code: <code>". A usage error that names the form of an input it read ends with the code of that form
(record_form_ambiguous, key_algorithm_unknown); an input that is not read, and a malformed call, carry none. The codes
are the conformance corpus's one code table (codes.json); lab-verify's own lab_ codes are passed on as it printed them. An exception no check foresaw is usage, exit 2, naming its type, never
a traceback. Standard library and the one vendored file only.

The encoder below is a second copy of requisition_aws/canonical.py's (this file must run under -I,
which cannot import the package); tests/test_verify_offline.py pins the two equal.
"""

import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import types

LABEL = "sha384+canonical_payload.v3"
ENVELOPE = ("signature", "key_id", "signed_payload", "receipt_hash")
EXIT_OK, EXIT_MISMATCH, EXIT_USAGE, EXIT_LAB_VERIFY, EXIT_SIGNATURE = 0, 1, 2, 3, 4
# a pass under a development key (exportable, served by the lab) is a lab pass: bin/lab-verify's status for one,
# which no refusal shares (ONE DEFAULT ACCEPT SET: a pass is exit 0 only when every key that signed is a lab KMS key)
EXIT_LAB_PASS = 8
EXIT_CHECKPOINT = 6
# ONE DEFAULT ACCEPT SET: the signers accepted when the relying party names none (--accept-signer), as bin/lab-verify's
DEFAULT_ACCEPT_SIGNERS = frozenset({"kms"})
# bin/lab-verify's exit status for a record whose signature it did not check (the ML-DSA-87 path)
LAB_UNCHECKED = 7
# bin/lab-verify's exit status for a lab pass (lab_dev_key, lab_kms_key): a status of its own, which no refusal shares
LAB_PASS = 8
# bin/lab-verify's exit status for a trust refusal, lab_cosignature_stripped among them
EXIT_LAB_STRIPPED = 5
# the log checkpoint's flags, handed to bin/lab-verify as given (LOG CHECKPOINTS), and the line that says every check held
CHECKPOINT_FLAGS = ("--checkpoint", "--inclusion-proof", "--witness-policy", "--held-size", "--held-root",
                    "--consistency-proof", "--key-transition", "--held-state", "--held-to-transition-proof")
CHECKPOINT_HELD = "log checkpoint: all checks held: inclusion, witness quorum, not older than the held size"
# the eleven agent_receipt.v1 fields (the fields Requisition hashes)
ELEVEN = ("chain_scope", "sequence", "receipt_type", "subject_type", "subject_id", "status",
          "payload_hash", "previous_hash", "occurred_at", "metadata", "schema_version")
# the vendored verifier: bin/vendor/mldsa.py, PyPI mldsa 1.0.1 (bin/vendor/VENDORED.md)
MLDSA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor", "mldsa.py")
MLDSA_SHA256 = "0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a"
# FIPS 204 Table 2; bin/lab-verify's MLDSA87_PUBLIC_BYTES and MLDSA87_SIGNATURE_BYTES
MLDSA87_PUBLIC_BYTES, MLDSA87_SIGNATURE_BYTES = 2592, 4627
# this file judges the post-quantum expectation itself (PQ-EXPECT, check_cosignature, check_mldsa87), so bin/lab-verify
# is run with the relying party's flag that lifts its own expectation; no flag lifts any other refusal of bin/lab-verify
LAB_CLASSICAL = "--allow-classical-only"
# bin/lab-verify's refusal of a record whose signed bytes announce a co-signature it does not carry (exit 5)
LAB_STRIPPED = "lab_cosignature_stripped"
# No co-signature was given: no --cosignature flag, and no member "cosignature" in the record file that is a four-field
# envelope (cosignature_of: a member that is not one is no co-signature). A co-signature given by the flag is carried as
# given, whatever JSON value it holds (null included), and judged as one: the flag's presence, never the value's.
NO_COSIGNATURE = type("NoCosignature", (), {"__repr__": lambda self: "NO_COSIGNATURE"})()
OUTCOME_KIND = "requisition.lab.outcome.v0"  # the outcome record
# RECORD VERSION 1 (the module docstring): the outcome and decision kinds of version 1, the code of bin/lab-verify's pass
# of a record of version 1, and the codes of its act binding (judged here as the binding half)
OUTCOME_KINDS = (OUTCOME_KIND, "requisition.outcome.v1")
DECISION_KINDS = ("requisition.lab.decision.v0", "requisition.decision.v1")
LAB_V1_PASS = "lab_v1_verified"
# bin/lab-verify's codes of the act binding begin so; the binding (section 1) gives its own answer for them
LAB_ACT_PREFIX = "lab_act_hash_"
# The lab KMS keys' key id prefix by algorithm, and their signer label: bin/lab-verify's two assignments of
# these names, copied (tests/test_cosign.py compares the two files' source). A KMS key id is the prefix +
# the key ARN's resource id.
KMS_KEY_ID_PREFIX = {
    "ed25519": "requisition_lab_kms_ed25519_",
    "mldsa87": "requisition_lab_kms_mldsa87_",
}
KMS_SIGNER = "kms"
PQ_ABSENT_WHY = {
    "seat_absent": "the record's signed cosign.status is seat_absent: Requisition's ML-DSA-87 seat was not "
                   "running when it was signed, so it carries an Ed25519 signature only",
    "signed_bytes_over_bound": "the record's signed cosign.status is signed_bytes_over_bound: its signed bytes "
                               "exceed ML-DSA-87's 4,096-byte bound in the lab, so it was issued Ed25519 only",
    "signed": "the record's signed cosign.status is signed, and no co-signature is beside it (stripped, above)",
    None: "the record's signed cosign.status is absent or null, no co-signature is beside it, and the key file "
          "holds no single ML-DSA-87 entry for the record's own key",
}
# for a record the binding refused: main reads no signed metadata of it (signed_md is {}), so no status gives a reason
PQ_UNBOUND_WHY = ("the record does not bind these arguments (above); no co-signature is beside it, and the key file "
                  "holds no single ML-DSA-87 entry for the record's own key")

_SHORT = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


# the usage errors that name the form of an input that was read: each ends with its code (codes.json)
USAGE_CODES = ("record_form_ambiguous", "key_algorithm_unknown")


class Refused(ValueError):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code  # an encoder's refusal carries the name requisition_aws/canonical.py gives it, v3 and v4


def _string(value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused("a lone surrogate", "invalid_string") from None
    out = []
    for ch in value:
        cp = ord(ch)
        if cp in _SHORT:
            out.append(_SHORT[cp])
        elif cp < 0x20:
            out.append("\\u%04X" % cp)
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _encode(value):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise Refused("a float is outside the act-hash domain", "float_refused")
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise Refused("a non-string key", "non_string_key")
            _string(key)  # a lone surrogate in a name is refused before the names are sorted
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return "{" + ",".join(_string(k) + ":" + _encode(v) for k, v in items) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_encode(v) for v in value) + "]"
    raise Refused("an unencodable value", "unencodable")


def encode(value):
    return _encode(value).encode("utf-8")


# --- canonical_payload.v4: a second copy of requisition_aws/canonical.py's encode_v4 and canonicalize_v4 (this file
# runs under -I). A strict subset of RFC 8785: for every input it accepts, its bytes are the standard's; the rest is
# refused HERE, by the encoder. tests/test_canonical_v4.py runs the shared vectors against both copies. -------------
#
# REASON PRECEDENCE, when a text has more than one fault. The reason is a function of the text alone, the same in all four
# implementations (Requisition's version 4 encoder, requisition_aws/canonical.py, this copy and requisition-ts's
# canonicalizeV4); the rows of group "two-faults" in tests/vectors/canonical_v4/vectors.jsonl pin it, and requisition's
# four-way comparison tool compares the reason code of every row. The text is refused with the FIRST reason of this list that
# applies, whatever the positions of the faults:
#   1. invalid_utf8      the bytes are not UTF-8;
#   2. too_deep          more than 64 nested containers, counted by a scan of the brackets outside strings alone (a double
#                        quote that is not escaped opens or closes a string, a backslash skips the next character, "[" and "{"
#                        count up, "]" and "}" down, with no floor), before and independently of syntax;
#   3. malformed_json    not RFC 8259 JSON;
# then, only for text that is valid JSON, judged over the whole document:
#   4. duplicate_key     two member names equal after unescaping, in any object;
#   5. lone_surrogate    an escaped surrogate without its other half, in a name or a value;
#   6. float_refused     a number with a fraction or an exponent;
#   7. negative_zero     the integer lexeme -0 (RFC 8785 erratum 7920), judged from the lexeme: no value has a sign of zero;
#   8. integer_out_of_range  an integer outside +-(2^53-1).
# A TERM handed to the encoder is walked in order and the first fault is its reason; for a term with more than one fault only
# "refused" is common to the implementations.

MAX_DEPTH_V4 = 64  # containers; the 65th is refused
MAX_INTEGER_V4 = 9_007_199_254_740_991  # 2^53-1


def _string_v4(value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise Refused("a lone surrogate", "lone_surrogate") from None
    out = []
    for ch in value:
        cp = ord(ch)
        if cp in _SHORT:
            out.append(_SHORT[cp])
        elif cp < 0x20:
            out.append("\\u%04x" % cp)  # RFC 8785 3.2.2.2: lower-case hex
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _encode_v4(value, depth):
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    kind = type(value)  # exact types only: a subclass may render itself differently
    if kind is int:
        if not -MAX_INTEGER_V4 <= value <= MAX_INTEGER_V4:  # THE BOUND, in the encoder
            raise Refused("an integer outside +-(2^53-1)", "integer_out_of_range")
        return "%d" % value
    if kind is float:
        raise Refused("a float: decimals are not admitted", "float_refused")
    if kind is str:
        return _string_v4(value)
    if kind is dict:
        if depth >= MAX_DEPTH_V4:
            raise Refused("nesting deeper than %d" % MAX_DEPTH_V4, "too_deep")
        if not all(type(k) is str for k in value):
            raise Refused("a non-string key", "non_string_key")
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))  # UTF-16 code units
        return "{" + ",".join(_string_v4(k) + ":" + _encode_v4(v, depth + 1) for k, v in items) + "}"
    if kind is list:
        if depth >= MAX_DEPTH_V4:
            raise Refused("nesting deeper than %d" % MAX_DEPTH_V4, "too_deep")
        return "[" + ",".join(_encode_v4(v, depth + 1) for v in value) + "]"
    raise Refused("an unencodable value", "unencodable")


def encode_v4(value):
    return _encode_v4(value, 0).encode("utf-8")


def _reader_v4():
    """The reader's hooks and the content faults they note (a duplicate name, a float, the integer lexeme -0, an integer
    outside the bound): NOTED, not raised, so the whole text is read before the precedence order (above) picks the reason."""
    faults = {}

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                faults.setdefault("duplicate_key", "a duplicate member name")
            out[key] = value
        return out

    def float_(lexeme):
        faults.setdefault("float_refused", "a number with a fraction or an exponent")  # from the lexeme: never parsed
        return 0

    def int_(lexeme):
        if lexeme == "-0":  # erratum 7920, from the lexeme: int("-0") is 0. RFC 8259 admits no other spelling of it.
            faults.setdefault("negative_zero", "the integer -0 (RFC 8785 erratum 7920)")
            return 0
        if len(lexeme.lstrip("-")) > 16:  # 2^53-1 has 16 digits; int() is never handed more (it has its own limit)
            faults.setdefault("integer_out_of_range", "an integer outside +-(2^53-1)")
            return 0
        return int(lexeme)

    return faults, pairs, float_, int_


def _constant_v4(name):
    raise Refused("%s is not JSON" % name, "malformed_json")


def _lone_surrogate_v4(value):
    if type(value) is str:
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return True
        return False
    if type(value) is dict:
        return any(_lone_surrogate_v4(k) or _lone_surrogate_v4(v) for k, v in value.items())
    if type(value) is list:
        return any(_lone_surrogate_v4(v) for v in value)
    return False


def _depth_v4(text):
    depth, in_string, escaped = 0, False, False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH_V4:
                raise Refused("nesting deeper than %d" % MAX_DEPTH_V4, "too_deep")
        elif ch in "]}":
            depth -= 1


def canonicalize_v4(data):
    """The canonical_payload.v4 bytes of JSON text (bytes or str), or Refused with one of the shared codes; the reason of a
    text with more than one fault is the first of the precedence order above."""
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("not UTF-8", "invalid_utf8") from None
    _depth_v4(data)
    faults, pairs, float_, int_ = _reader_v4()
    try:
        value = json.loads(data, object_pairs_hook=pairs, parse_constant=_constant_v4, parse_float=float_, parse_int=int_)
    except Refused:
        raise
    except (ValueError, RecursionError):
        raise Refused("not RFC 8259 JSON", "malformed_json") from None
    if "duplicate_key" in faults:
        raise Refused(faults["duplicate_key"], "duplicate_key")
    if _lone_surrogate_v4(value):
        raise Refused("a lone surrogate", "lone_surrogate")
    for code in ("float_refused", "negative_zero", "integer_out_of_range"):
        if code in faults:
            raise Refused(faults[code], code)
    return encode_v4(value)


ENCODERS = {LABEL: encode}


def act_hash(act_type, args, label=LABEL):
    """Lower-case hex SHA-384 of the arguments with act_type put inside, under `label`'s encoder. A label this file
    does not derive under is Refused: it is never derived under another."""
    encoder = ENCODERS.get(label) if isinstance(label, str) else None
    if encoder is None:
        raise Refused("act_hash_alg %r is not one this verifier derives under" % (label,), "act_hash_alg_unknown")
    if not isinstance(args, dict) or "act_type" in args:
        raise Refused("the arguments must be an object without an act_type member")
    if not isinstance(act_type, str) or not act_type:
        raise Refused("the act type must be a non-empty string", "act_type_not_a_string")
    return hashlib.sha384(encoder(dict(args, act_type=act_type))).hexdigest()


def display_digest(args):
    return hashlib.sha256(encode(args)).hexdigest()


# --- THE KEY RULE: a byte copy of requisition_aws/keys.py's (this file runs under -I and cannot import the
# package; tests/test_key_rule.py pins the sources equal and runs the shared vectors against both) ---------------

_INSTANT_SHAPE = "dddd-dd-ddTdd:dd:ddZ"


def _is_instant(value):
    """Exactly ``YYYY-MM-DDTHH:MM:SSZ`` (ASCII digits only), the one spelling every verifier accepts, naming a real date
    and time (the record format specification, section 1.3): month 01 to 12, a day that month has in that year of the
    proleptic Gregorian calendar, hour 00 to 23, minute and second 00 to 59. A text of that form that names no real date
    or time (30 February, 24:00:00, a leap second) is not an instant, and is never compared as text."""
    if not (isinstance(value, str) and len(value) == 20
            and all((c in "0123456789") if m == "d" else c == m for c, m in zip(value, _INSTANT_SHAPE))):
        return False
    year, month, day = int(value[0:4]), int(value[5:7]), int(value[8:10])
    if not 1 <= month <= 12 or int(value[11:13]) > 23 or int(value[14:16]) > 59 or int(value[17:19]) > 59:
        return False
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return 1 <= day <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]


def key_standing(entry, occurred_at, accept_signers=None):
    """None when ``entry`` may be used for a record signed at ``occurred_at``, else the reason. See the module doc."""
    if accept_signers is not None and not accept_signers:
        raise ValueError("an empty accepted-signers set is a configuration error, never 'any'")
    status = entry.get("status")
    if status in ("compromised", "revoked"):
        return "key_revoked"
    if status not in ("active", "retired"):
        return "key_status_unusable"
    valid_from, valid_to = entry.get("valid_from"), entry.get("valid_to")
    if status == "retired" and valid_to is None:
        return "key_status_unusable"  # retired with no end is no standing at all
    if not _is_instant(valid_from) or (valid_to is not None and not _is_instant(valid_to)):
        return "key_window_unreadable"
    if not _is_instant(occurred_at):
        return "signed_instant_unreadable"
    if occurred_at < valid_from or (valid_to is not None and occurred_at >= valid_to):
        return "key_not_valid_at_signing"
    signer = entry.get("signer")  # a list or an object is no label: it is not accepted, and no set is asked for it
    if accept_signers is not None and (isinstance(signer, (list, dict)) or signer not in accept_signers):
        return "signer_not_accepted"
    return None


_KEY_RULE_ORDER = ("key_revoked", "key_status_unusable", "key_window_unreadable", "signed_instant_unreadable",
                   "key_not_valid_at_signing", "signer_not_accepted")


def key_standing_of_entries(entries, occurred_at, accept_signers=None):
    """THE KEY RULE over every well-formed entry that holds one public key, the record's own entry among them: None when
    each of them lets the key sign at ``occurred_at``, else the first reason in the rule's order. One public key under
    two ids takes the strictest standing of its entries: a revoked, compromised or retired entry beats an active one,
    and the narrower window holds."""
    reasons = [key_standing(entry, occurred_at, accept_signers) for entry in entries]
    refused = [reason for reason in reasons if reason is not None]
    return min(refused, key=_KEY_RULE_ORDER.index) if refused else None


def _no_dupes(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate member")
    return dict(pairs)


def _no_constant(name):
    raise ValueError("%s is not JSON (RFC 8259 section 6)" % name)


def _finite_float(lexeme):
    # a negative zero written with an exponent and no fraction (-0e5): Python's reader keeps its sign and Erlang's drops
    # it, so a text two runtimes read to two values is not read (the reading rule)
    if lexeme[:2] == "-0" and lexeme[2:3] in ("e", "E"):
        raise ValueError("a negative zero written with an exponent and no fraction (%s)" % lexeme)
    value = float(lexeme)
    if value in (float("inf"), float("-inf")):  # 1e400: a valid lexeme, never an infinite float here
        raise ValueError("a number outside the double range (RFC 8259 section 9 limit)")
    return value


def _no_lone_surrogate(value):
    """The value, or ValueError when a string or a member name holds an unpaired surrogate: the text was UTF-8, so a
    lone surrogate can only be written as a \\u escape, and no UTF-8 text can carry the code point it reads to."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                raise ValueError("a string holds an unpaired surrogate")
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            for name, inner in item.items():
                if any(0xD800 <= ord(ch) <= 0xDFFF for ch in name):
                    raise ValueError("a member name holds an unpaired surrogate")
                stack.append(inner)
    return value


MAX_DEPTH = 64  # containers; the 65th is refused (requisition-ts src/json.ts MAX_DEPTH; Requisition's bounded JSON reader has the same bound)
MAX_INTEGER = 9_007_199_254_740_991  # CanonicalPayload v3's integer range (canonical.MAX_INTEGER)


def _check_depth(text):
    depth, in_string, escaped = 0, False, False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise ValueError("nesting deeper than %d" % MAX_DEPTH)
        elif ch in "]}":
            depth -= 1


def _bounded_int(lexeme):
    value = int(lexeme)
    if not -MAX_INTEGER <= value <= MAX_INTEGER:
        raise ValueError("an integer outside +-(2^53-1), the canonical form's range")
    return value


def loads_strict(data):
    """requisition_aws.client.loads_strict's rule, copied (this file runs under -I and cannot import the
    package; tests/test_cli_strict_json.py pins the two equal): duplicate members, NaN/Infinity/-Infinity
    and numbers that are not finite doubles refused; bytes decoded as strict UTF-8 (no UTF-16/32 detection,
    no surrogatepass); a BOM refused; nesting deeper than MAX_DEPTH (64) containers and an integer outside
    +-(2^53-1) refused; an unpaired surrogate in a string or member name, and a negative zero written with an
    exponent and no fraction (-0e5), refused (the reading rule). Every refusal is a ValueError."""
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data).decode("utf-8")
    _check_depth(data)
    return _no_lone_surrogate(json.loads(data, object_pairs_hook=_no_dupes, parse_constant=_no_constant,
                                         parse_float=_finite_float, parse_int=_bounded_int))


# The largest input file that is read, in bytes (the reading rule; verify_receipt.py's MAX_INPUT_BYTES): a larger file
# is not read (usage, exit 2), and no more than this many bytes plus one are taken into memory.
MAX_INPUT_BYTES = 1048576


def load(path):
    with open(path, "rb") as handle:
        data = handle.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("%s is larger than %d bytes" % (path, MAX_INPUT_BYTES))
    return loads_strict(data)


def _is_envelope(obj):
    return isinstance(obj, dict) and all(isinstance(obj.get(k), str) for k in ENVELOPE)


def _is_hashless_envelope(obj):
    """An envelope whose receipt_hash is absent or not text: a record that states no digest of its own bytes. It is
    read as the record, and refused (receipt_hash_missing, exit 1), as the receipt verifiers refuse it."""
    return (isinstance(obj, dict) and all(isinstance(obj.get(k), str) for k in ("signature", "key_id", "signed_payload"))
            and not isinstance(obj.get("receipt_hash"), str))


def _is_form(obj):
    return (isinstance(obj, dict) and all(k in obj for k in ELEVEN)
            and isinstance(obj.get("signature"), str) and isinstance(obj.get("key_id"), str))


def envelope_from_form(form):
    """An AgentReceipt form -> the four-field envelope: the signed bytes are CanonicalPayload v3 over
    the eleven fields exactly as received (never re-derived from anything else)."""
    extra = set(form) - set(ELEVEN) - {"signature", "key_id"}
    if extra:
        raise Refused("the AgentReceipt form carries members outside the eleven fields: %s" % sorted(extra))
    payload = encode({k: form[k] for k in ELEVEN}).decode("utf-8")
    return {"signature": form["signature"], "key_id": form["key_id"], "signed_payload": payload,
            "receipt_hash": hashlib.sha256(payload.encode("utf-8")).hexdigest()}


# The record forms a wrapper may hold. A wrapper holds ONE record: two forms in one file are not read (usage), never
# one of them judged in silence; a receipt beside a decision is two records too (give the one to be judged).
RECORD_FORMS = ("decision", "statement", "record", "receipt")


def _is_v1(obj):
    """A record of version 1: an object with a member signatures (the kit's verifier dispatches the same way)."""
    return isinstance(obj, dict) and "signatures" in obj


def _is_record(obj):
    """A record form a wrapper may hold: a record of version 1, a four-field envelope, an AgentReceipt form."""
    return _is_v1(obj) or _is_envelope(obj) or _is_form(obj)


def record_in_file(record):
    """ONE RECORD FILE, ONE RECORD: (None, the file) when the file is itself the record, (its name, the record) for the
    one record a wrapper holds, (None, None) when there is none. The file is itself the record when it is
    a record form (a record of version 1, a four-field or hashless envelope, an AgentReceipt form), and then it holds
    no record form under decision, statement, record or receipt; a file that is no record form holds at most one there.
    A record beside another (outer and inner, or two wrapped) is not read (usage, record_form_ambiguous), never one of
    them judged in silence: every reader of a record file (requisition-aws's and requisition-ts's) picks by this rule."""
    if not isinstance(record, dict):
        return None, None
    forms = [name for name in RECORD_FORMS if _is_record(record.get(name))]
    if _is_record(record) or _is_hashless_envelope(record):
        if forms:
            raise Refused("the record file is a record and holds another under %s: which one is meant is not read "
                          "(record_form_ambiguous)" % ", ".join(forms), "record_form_ambiguous")
        return None, record
    if len(forms) > 1:
        raise Refused("the record file holds more than one record (%s): which one is meant is not read "
                      "(record_form_ambiguous)" % ", ".join(forms), "record_form_ambiguous")
    return (forms[0], record[forms[0]]) if forms else (None, None)


def v1_record_of(record):
    """The record of version 1 the record file holds (record_in_file): the file itself, or the one under decision,
    statement or record; else None."""
    name, held = record_in_file(record)
    return held if _is_v1(held) and name != "receipt" else None


def envelope_of(record):
    """The record of version 0 the record file holds (record_in_file): the file itself, an AgentReceipt form under
    receipt, or a four-field envelope under decision, statement or record. Any other record form a wrapper holds is
    counted by record_in_file and not read here."""
    if not isinstance(record, dict):
        raise Refused("no lab record found")
    name, held = record_in_file(record)
    if name is None and (_is_envelope(held) or _is_hashless_envelope(held)):
        return held
    if name in (None, "receipt") and _is_form(held):
        return envelope_from_form(held)
    if name in ("decision", "statement", "record") and _is_envelope(held):
        return held
    raise Refused("no four-field lab record or AgentReceipt form found")


def _carried(envelope):
    """The member "cosignature" beside the four fields of a record's own envelope: the co-signature when it is a
    four-field envelope itself, else NO_COSIGNATURE (a member that is not one is no co-signature, as every reader of
    these records reads it)."""
    member = envelope.get("cosignature", NO_COSIGNATURE)
    return member if _is_envelope(member) else NO_COSIGNATURE


def cosignature_of(record):
    """The co-signature that rides with the record. ONE RECORD, ONE ANSWER, whatever the form of the record file:
    - beside a bare four-field envelope, inside the envelope a /v1 answer wraps (beside its four fields), and in a /v1
      answer beside the wrapped record, the member "cosignature" when it is a four-field envelope itself
      (bin/lab-verify reads one beside the envelope's four fields as a carried co-signature too); a member that is not
      one (null, false, {}, [], a text, a partial envelope) is no co-signature, wherever it sits, as the record format
      reads it ("null, empty or another type is no co-signature"; MEMBER_NOT_A_COSIGNATURE says so in the report;
      announced by the signed bytes, the record is stripped);
    - a co-signature inside the wrapped envelope and a different one beside the wrapper are two co-signatures: which
      one is meant is not read (ValueError: usage), never one of them judged in silence. The same bytes in both are one.
    NO_COSIGNATURE when there is none."""
    if not isinstance(record, dict) or _is_form(record):
        return NO_COSIGNATURE
    if _is_envelope(record) or _is_hashless_envelope(record):
        return _carried(record)
    inside = NO_COSIGNATURE
    for key in ("decision", "statement", "record"):
        if _is_envelope(record.get(key)):
            inside = _carried(record[key])
            break
    beside = _carried(record)
    if beside is NO_COSIGNATURE:
        return inside
    if inside is not NO_COSIGNATURE and beside != inside:
        raise ValueError("the record carries a co-signature inside its own four fields and another beside it: which "
                         "one is meant is not read")
    return beside


# the report's line for a member "cosignature" beside a record's four fields that is not a four-field envelope
# (cosignature_of), printed only for such a member
MEMBER_NOT_A_COSIGNATURE = ("co-signature: none (the member \"cosignature\" beside the record is not a four-field "
                            "envelope of text members, so it is no co-signature)")


# --- the post-quantum half ---------------------------------------------------------------------


def _read_regular_vendored(path):
    """The bytes (at most 1 MiB + 1) of the regular file at `path`, or None: opened without following a link and without
    waiting, read only if it is a regular file, so a pipe or a device put at its name never stalls the run."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        if os.fstat(descriptor).st_mode & 0o170000 != 0o100000:
            return None
        with os.fdopen(os.dup(descriptor), "rb") as handle:
            return handle.read((1 << 20) + 1)
    finally:
        os.close(descriptor)


def load_mldsa(path=MLDSA_PATH, pinned=MLDSA_SHA256):
    """Load the vendored verifier by path (python -I does not put this directory on sys.path),
    refusing it unless its bytes hash to the pinned SHA-256."""
    source = _read_regular_vendored(path)
    if source is None:
        raise Refused("bin/vendor/mldsa.py is not a readable regular file")
    if hashlib.sha256(source).hexdigest() != pinned:
        raise Refused("bin/vendor/mldsa.py is not the pinned file (sha256 %s)" % pinned)
    name = "requisition_vendored_mldsa"
    module = types.ModuleType(name)
    module.__file__ = path
    sys.modules[name] = module  # dataclasses look the module up while the class is built
    exec(compile(source, path, "exec"), module.__dict__)
    return module


def _b64(text):
    """Canonical base64 only: the padded standard alphabet, and the text must be what encoding its bytes
    gives back, so the unused low bits of the last character are zero; any other text has no bytes."""
    if not isinstance(text, str):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, TypeError, ValueError):
        return None
    return raw if base64.b64encode(raw).decode("ascii") == text else None


def key_entry(registry, key_id):
    entries = registry.get("entries") if isinstance(registry, dict) else None
    matches = [e for e in entries if isinstance(e, dict) and e.get("key_id") == key_id] if isinstance(entries, list) else []
    return matches[0] if len(matches) == 1 else None


class Lines(list):
    """Report lines that also carry the verdict_code of the refusal they report (None when nothing was refused)."""
    code = None


def _refused(lines, code):
    out = Lines(lines)
    out.code = code
    return out


def all_kms(registry, entries):
    """A KMS PASS: True when each of ``entries`` is a key file entry and it, and every other entry of the key file that
    holds its public key (same_key_entries), says signer kms."""
    return all(isinstance(e, dict) and all(other.get("signer") == KMS_SIGNER for other in same_key_entries(registry, e))
               for e in entries)


def same_key_entries(registry, entry):
    """ONE PUBLIC KEY, ONE STANDING: the entry and every other entry of the key file that holds its public key and hashes
    to its own fingerprint (bin/lab-verify, run first on both paths, refuses a key file with any other entry that fails
    its own form: lab_key_file_malformed). THE KEY RULE is applied to all of
    them (key_standing_of_entries): one public key under two ids takes the strictest standing of its entries."""
    def raw_of(item):
        raw = _b64(item.get("public_key")) if isinstance(item.get("public_key"), str) else None
        return raw if raw is not None and hashlib.sha256(raw).hexdigest() == item.get("public_key_fingerprint") else None

    mine = raw_of(entry)
    entries = registry.get("entries") if isinstance(registry, dict) else None
    others = [e for e in entries if isinstance(e, dict) and e is not entry and mine is not None
              and raw_of(e) == mine] if isinstance(entries, list) else []
    return [entry] + others


def check_mldsa87(envelope, entry, mldsa=None, accept_signers=None, group=None):
    """Return (lines, ok). Pure ML-DSA-87, empty context, over signed_payload's UTF-8 bytes, under THE KEY RULE, applied
    to every entry of ``group`` (the entries that hold this entry's public key: same_key_entries; the entry alone when
    none is given). The lines of a refusal carry its code (lines.code): the key rule's reason, key_fingerprint_mismatch,
    key_public_key_malformed, signature_malformed or signature_invalid."""
    key_id = envelope["key_id"]
    reason = key_standing_of_entries(group or [entry], _occurred_at(envelope), accept_signers)
    if reason is not None:
        return _refused(["key entry %s: refused by the key rule: %s (status %r, signer %r)"
                         % (key_id, reason, entry.get("status"), entry.get("signer"))], reason), False
    raw = _b64(entry.get("public_key")) if isinstance(entry.get("public_key"), str) else None
    if raw is None or hashlib.sha256(raw).hexdigest() != entry.get("public_key_fingerprint"):
        return _refused(["key entry %s: public_key does not hash to its public_key_fingerprint" % key_id],
                        "key_fingerprint_mismatch"), False
    if len(raw) != MLDSA87_PUBLIC_BYTES:
        return _refused(["key entry %s: a %d-byte key, not ML-DSA-87's %d" % (key_id, len(raw), MLDSA87_PUBLIC_BYTES)],
                        "key_public_key_malformed"), False
    signature = _b64(envelope["signature"])
    if signature is None or len(signature) != MLDSA87_SIGNATURE_BYTES:
        return _refused(["signature: not base64 of %d bytes (ML-DSA-87's size)" % MLDSA87_SIGNATURE_BYTES],
                        "signature_malformed"), False
    mldsa = mldsa or load_mldsa()
    try:
        key = mldsa.VerificationKey(raw, parameters=mldsa.ParameterSet.ML_DSA_87)
        key.verify(signature, envelope["signed_payload"].encode("utf-8"))
    except (mldsa.VerificationError, ValueError) as error:
        return _refused(["ML-DSA-87 signature: INVALID under %s (%s)" % (key_id, error)], "signature_invalid"), False
    return ["ML-DSA-87 signature: valid under %s (key fingerprint %s), pure, empty context, checked by "
            "the vendored mldsa 1.0.1 (sha256 %s...)" % (key_id, entry["public_key_fingerprint"], MLDSA_SHA256[:16])], True


def _occurred_at(envelope):
    try:
        signed = loads_strict(envelope["signed_payload"])
    except (ValueError, KeyError, TypeError):
        return None
    return signed.get("occurred_at") if isinstance(signed, dict) else None


def key_file_form(registry):
    """KEY FILE FORM (PQ-EXPECT step 1), judged before any record check: every object in the key file's entries names
    its algorithm exactly ed25519 or mldsa87. The message naming the first entry that does not, else None. A key file
    that is not read this way is a usage error: a misspelt algorithm would otherwise switch the post-quantum
    expectation off in silence (key_algorithm_unknown)."""
    entries = registry.get("entries") if isinstance(registry, dict) else None
    for index, entry in enumerate(entries if isinstance(entries, list) else []):
        if isinstance(entry, dict) and entry.get("algorithm") not in ("ed25519", "mldsa87"):
            return ("the key file's entry %d (key_id %r) names algorithm %r; a key file names ed25519 or mldsa87 only "
                    "(key_algorithm_unknown)" % (index, str(entry.get("key_id"))[:128], str(entry.get("algorithm"))[:64]))
    return None


def pq_pinned(registry):
    """True when the pinned key file holds an object entry whose algorithm is mldsa87 (PQ-EXPECT step 2)."""
    entries = registry.get("entries") if isinstance(registry, dict) else None
    return isinstance(entries, list) and any(isinstance(e, dict) and e.get("algorithm") == "mldsa87" for e in entries)


def pq_expected(registry, envelope):
    """True when the pinned key file holds an ML-DSA-87 entry (PQ-EXPECT): the file says the records it pins are signed
    post-quantum. The record is not read for it: not its signer, its signed instant or its own ``cosign`` claim, and
    not the entry's standing (envelope is kept as the argument for the callers)."""
    return pq_pinned(registry)


def derivation_label(envelope):
    """Always v3: the one label this file derives under; the v4 string is not a label (withdrawn), so a record that names it fails on act_hash_alg like any other label. The envelope is not read."""
    return LABEL


def receipt_hash_of(envelope):
    """The receipt hash the record's bytes give: SHA-384 for a record of version 1 (N-3.16), SHA-256 for version 0."""
    digest = hashlib.sha384 if _is_v1(envelope) else hashlib.sha256
    return digest(envelope["signed_payload"].encode("utf-8")).hexdigest()


def hash_name(envelope):
    return "SHA-384" if _is_v1(envelope) else "SHA-256"


def check_binding(args, act_type, envelope):
    """Return (lines, ok, recomputed_act_hash)."""
    lines, ok = [], True
    label = derivation_label(envelope)
    recomputed = act_hash(act_type, args, label)
    digest = display_digest(args)
    if receipt_hash_of(envelope) != envelope["receipt_hash"]:
        return ["receipt_hash: MISMATCH (not the %s of signed_payload)" % hash_name(envelope)], False, recomputed
    try:
        signed = loads_strict(envelope["signed_payload"])
    except ValueError as error:
        return ["signed_payload: NOT READ by the reading rule (%s)" % error], False, recomputed
    md = signed.get("metadata") if isinstance(signed, dict) else None
    if not isinstance(md, dict):
        return ["signed_payload: no metadata"], False, recomputed
    kind = signed.get("receipt_type")
    lines.append("record: %s (receipt_hash %s)" % (kind, envelope["receipt_hash"]))
    if kind in OUTCOME_KINDS:
        lines.append("outcome reported by the caller (not proof the effect happened): %s, result_digest %s, "
                     "evidence %s, reported_at %s" % (md.get("outcome"), md.get("result_digest"),
                                                     md.get("evidence"), md.get("reported_at")))
        if "verdict" in md:
            lines.append("verdict: PRESENT on an outcome record, which must carry none")
            ok = False
    elif "verdict" in md:
        code = md.get("code")
        lines.append("signed verdict: %s%s" % (md["verdict"], (" " + code) if code and isinstance(code, str) else ""))
        if code is not None and not isinstance(code, str):
            lines.append("code: NOT TEXT (signed %r)" % (code,))
            ok = False
    digest_member = "display_projection_digest" if kind in DECISION_KINDS else "display_digest"
    signed_hash = md.get("act_hash")
    if not isinstance(signed_hash, str) and isinstance(signed.get("payload_hash"), str):
        # a record that binds its act in payload_hash (Requisition's effector allow). bin/lab-verify reads payload_hash
        # only when subject_type is effector.
        signed_hash = signed["payload_hash"]
    checks = [
        ("act_hash", recomputed, signed_hash),
        ("act_type", act_type, md.get("act_type")),
        ("act_hash_alg", label, md.get("act_hash_alg")),
    ]
    if digest_member in md:
        checks.append((digest_member, digest, md.get(digest_member)))
    else:
        lines.append("%s: not signed in this record (the act_hash above binds every argument)" % digest_member)
    for name, mine, theirs in checks:
        if name == "act_hash_alg" and "act_hash_alg" not in md:
            # no member is not a label that differs: an absent act_hash_alg fails for every kind of record
            ok = False
            lines.append("act_hash_alg: ABSENT (the signed record carries no act_hash_alg member; recomputed %s)" % mine)
            continue
        same = mine == theirs
        ok = ok and same
        lines.append("%s: %s (recomputed %s, signed %s)" % (name, "equal" if same else "MISMATCH", mine, theirs))
    return lines, ok, recomputed


def run_lab_verify(lab_verify, envelope, registry, expected_hash, python, accept_signers=(), checkpoint=(),
                   cosignature=NO_COSIGNATURE, at=None, v1_flags=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "record.json")
        with open(path, "w") as handle:
            # the co-signature, as given, rides beside the record: bin/lab-verify judges a stripped one by the same
            # bytes as this file, and with the checkpoint flags its bytes are in the record's leaf
            json.dump(dict(envelope, cosignature=cosignature) if cosignature is not NO_COSIGNATURE else envelope, handle)
        proc = subprocess.run(
            [python, "-I", lab_verify, "--receipt", path, "--registry", registry, "--act-hash", expected_hash]
            + ([LAB_CLASSICAL] if v1_flags is None else v1_flags)
            + [a for label in accept_signers for a in ("--accept-signer", label)]
            + list(checkpoint) + ([] if at is None else ["--at", at]),
            capture_output=True,
            text=True,
            timeout=60,
        )
    output = (proc.stdout + proc.stderr).strip()
    code = None
    for line in output.splitlines():
        if line.startswith("verdict_code:"):
            code = line.split(":", 1)[1].strip()
    return proc.returncode, code, output


def cosigning_kms_key(cosign, key_id, entry):
    """A CO-SIGNING LAB KMS KEY (module docstring), for a co-signature's signed cosign member, its key_id and
    that key's key file entry: None when the cosign member does not mark the key, or marks it and it is that
    KMS key; otherwise the one line that refuses it."""
    entry_signer, signed_signer, arn = entry.get("signer"), cosign.get("signer"), cosign.get("kms_key_arn")
    if signed_signer != KMS_SIGNER and "kms_key_arn" not in cosign:
        return None
    prefix = KMS_KEY_ID_PREFIX[entry["algorithm"]]
    if (entry_signer != KMS_SIGNER or signed_signer != KMS_SIGNER
            or not key_id.startswith(prefix) or len(key_id) == len(prefix)):
        return ("co-signature key %r is marked a lab KMS key and is not one (key file entry signer %r, signed "
                "cosign.signer %r, signed cosign.kms_key_arn %r): both must say signer kms and the id must be "
                "%s<the KMS key's resource id>" % (key_id, entry_signer, signed_signer, arn, prefix))
    resource = key_id[len(prefix):]
    if (not isinstance(arn, str) or not arn.startswith("arn:") or arn.split(":")[2:3] != ["kms"]
            or not arn.endswith(":key/" + resource)):
        return ("co-signature key %r: the signed cosign.kms_key_arn %r is not the ARN of the KMS key that id "
                "names (key/%s)" % (key_id, arn, resource))
    return None


def check_cosignature(envelope, cosignature, registry, mldsa=None, accept_signers=None, beside=NO_COSIGNATURE):
    """Return (lines, ok, present). The co-signature over the SAME bytes (byte equality). The lines of a refusal carry
    its code (lines.code): cosignature_stripped (the signed bytes say one exists and none is given, or a value that is
    not a four-field envelope),
    cosignature_malformed (not a four-field envelope, or a signature with no canonical bytes of ML-DSA-87's size), else
    cosignature_invalid. `beside` is the member "cosignature" of the record file beside a wrapped record, as written
    (for the report's line only: cosignature_of read it)."""
    signed = loads_strict(envelope["signed_payload"])
    md = signed.get("metadata") if isinstance(signed, dict) else {}
    cosign = md.get("cosign") if isinstance(md, dict) else None
    status = cosign.get("status") if isinstance(cosign, dict) else None
    lines = ["signed cosign: %s" % (json.dumps(cosign, sort_keys=True) if cosign is not None else "absent")]
    if cosignature is NO_COSIGNATURE:
        if status == "signed":
            return _refused(lines + ["co-signature: MISSING, yet the signed bytes say it exists: stripped"],
                            "cosignature_stripped"), False, False
        # a member beside the record that is no co-signature is said so, never "none" alone (bin/lab-verify's answer
        # above names it present)
        not_one = any(member is not NO_COSIGNATURE and not _is_envelope(member)
                      for member in (envelope.get("cosignature", NO_COSIGNATURE), beside))
        return Lines(lines + [MEMBER_NOT_A_COSIGNATURE if not_one else "co-signature: none"]), True, False
    if not _is_envelope(cosignature):
        if status == "signed":
            # the signed bytes say a co-signature exists, and this value is none: stripped, as with no member at all
            return _refused(lines + ["co-signature: not a four-field envelope, yet the signed bytes say it exists: "
                                     "stripped"], "cosignature_stripped"), False, False
        return _refused(lines + ["co-signature: not a four-field envelope"], "cosignature_malformed"), False, True
    if cosignature["signed_payload"] != envelope["signed_payload"] or cosignature["receipt_hash"] != envelope["receipt_hash"]:
        return _refused(lines + ["co-signature: does NOT cover the record's own bytes (signed_payload or receipt_hash "
                                 "differ)"], "cosignature_invalid"), False, True
    lines.append("co-signature covers the same bytes: signed_payload and receipt_hash byte-equal")
    if status != "signed":
        return _refused(lines + ["co-signature present but the signed cosign.status is %r, not signed" % status],
                        "cosignature_invalid"), False, True
    if cosignature["key_id"] != cosign.get("key_id"):
        return _refused(lines + ["co-signature key_id %r is not the signed cosign.key_id %r"
                                 % (cosignature["key_id"], cosign.get("key_id"))], "cosignature_invalid"), False, True
    entry = key_entry(registry, cosignature["key_id"])
    if entry is None or entry.get("algorithm") != "mldsa87":
        return _refused(lines + ["co-signature key %r: no single mldsa87 entry in the key file" % cosignature["key_id"]],
                        "cosignature_invalid"), False, True
    refusal = cosigning_kms_key(cosign, cosignature["key_id"], entry)
    if refusal is not None:
        return _refused(lines + [refusal], "cosignature_invalid"), False, True
    pq_lines, pq_ok = check_mldsa87({"signature": cosignature["signature"], "key_id": cosignature["key_id"],
                                     "signed_payload": envelope["signed_payload"]}, entry, mldsa, accept_signers,
                                    same_key_entries(registry, entry))
    if pq_ok:
        return Lines(lines + pq_lines), True, True
    return _refused(lines + pq_lines, "cosignature_malformed" if pq_lines.code == "signature_malformed"
                    else "cosignature_invalid"), False, True


# --- WHAT A PASS SAYS: one text in verify_receipt.py, bin/lab-verify, verify_offline.py and verify_chain.py ---
# A pass is a statement about bytes and a key, and PASS_LINE says so after the verdict. A deadline the signed bytes
# carry is reported as what the record says, never compared with a clock, for two kinds of record and no other. The
# kind is read from the signed bytes (window_kind): a decision that allowed carries the verdict "allow" in its
# metadata (WINDOW_DECISION: its deadline is exec_not_after, or not_after when that is absent, and its start is
# decided_at); a statement is a record whose signed receipt_type is in WINDOW_STATEMENT_TYPES and whose metadata carries
# no verdict member and carries exp (WINDOW_STATEMENT: its deadline is exp, its start nbf). Every other record has no
# window: a verdict that is not "allow" allowed nothing, a record of another kind that signs exp and no verdict is no
# statement, and a record with no verdict and no exp is neither kind (a caller grant signs not_after, the day the
# grant ends, which is no deadline for an execution). With an instant given (--at), that instant is compared with the signed values as text, which is
# chronological order for the one accepted form: the window is open from its start (a record that signs none has
# only its end compared) up to, and not at, its end. A member that is present and is not an instant of the accepted
# form is said so and is never compared. No exit depends on any of it.
PASS_LINE = (
    "A pass shows these bytes were signed under the key you supplied. It is not permission to act. "
    "Whether an action may run is decided by the issuing system when it runs."
)
# each kind: (the sentence its deadline is reported in, the members read as its end, the members read as its start)
WINDOW_DECISION = ("This decision allowed execution until %s.", ("exec_not_after", "not_after"), ("decided_at",))
WINDOW_STATEMENT = ("This statement was valid until %s.", ("exp",), ("nbf",))
# the signed receipt_type of a statement record, the only kind whose exp is reported: a lab statement (record
# version 0) or a statement of record version 1
WINDOW_STATEMENT_TYPES = ("requisition.lab.statement.v0", "requisition.statement.v1")
WINDOW_INSTANT_SHAPE = "dddd-dd-ddTdd:dd:ddZ"


def window_instant(value):
    """True for exactly YYYY-MM-DDTHH:MM:SSZ (ASCII digits) that is a real instant of the proleptic Gregorian
    calendar: month 01 to 12, a day that month has in that year, hour 00 to 23, minute and second 00 to 59."""
    if not (isinstance(value, str) and len(value) == 20
            and all((c in "0123456789") if m == "d" else c == m for c, m in zip(value, WINDOW_INSTANT_SHAPE))):
        return False
    year, month, day = int(value[0:4]), int(value[5:7]), int(value[8:10])
    if month < 1 or month > 12 or int(value[11:13]) > 23 or int(value[14:16]) > 59 or int(value[17:19]) > 59:
        return False
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    return 1 <= day <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]


def window_kind(signed, metadata):
    """WINDOW_DECISION, WINDOW_STATEMENT or None: the kind of record a deadline is reported for. A signed verdict
    decides alone: a record that carries one is a decision, and it allowed only when the verdict is the text
    "allow". A record that carries none is a statement when its signed receipt_type is in WINDOW_STATEMENT_TYPES and it
    carries exp, and is neither kind otherwise."""
    if "verdict" in metadata:
        return WINDOW_DECISION if metadata["verdict"] == "allow" else None
    if signed.get("receipt_type") not in WINDOW_STATEMENT_TYPES:
        return None
    return WINDOW_STATEMENT if "exp" in metadata else None


def window_lines(signed, at=None):
    """The lines about the record's window that follow PASS_LINE; `at` is None or an accepted instant."""
    if not isinstance(signed, dict):
        signed = {}
    metadata = signed.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    sentence, end_names, start_names = window_kind(signed, metadata) or (None, (), ())
    end_name = next((name for name in end_names if name in metadata), None)
    if end_name is None:
        return [] if at is None else ["No time was compared: this record carries no execution window."]
    end = metadata[end_name]
    if not window_instant(end):
        return [
            "The signed %s is not a readable instant, so no deadline is reported." % end_name,
            "No time was compared." if at is None
            else "No time was compared: the signed %s is not a readable instant." % end_name,
        ]
    lines = [sentence % end]
    if at is None:
        return lines + ["No time was compared."]
    start_name = next((name for name in start_names if name in metadata), None)
    if start_name is None:
        if at < end:
            return lines + ["At %s the window was open (until %s; the record signs no start, so none was compared)." % (at, end)]
        return lines + ["At %s the window was closed (it ended at %s)." % (at, end)]
    start = metadata[start_name]
    if not window_instant(start):
        return lines + ["No time was compared: the signed %s is not a readable instant." % start_name]
    if at < start:
        return lines + ["At %s the window was closed (it opened at %s)." % (at, start)]
    if at >= end:
        return lines + ["At %s the window was closed (it ended at %s)." % (at, end)]
    return lines + ["At %s the window was open (from %s, until %s)." % (at, start, end)]
# --- end of WHAT A PASS SAYS ---


# --- HELD-STATE: one text in verify_receipt.py, bin/lab-verify and verify_offline.py (CHECKPOINTS.md, "The held-state
# file"). Only the outermost tool of a run writes the file, and only once its final verdict is a pass; an inner tool is
# never handed --write-held-state. The write never lowers the file and never happens in place: under an exclusive lock
# file <file>.lock (created, never waited on), the file is read again; it is replaced, by a temporary file in its own
# directory flushed, synced and renamed over it, only when it is still what this run read at its start and it is
# absent, or names the same origin with a smaller size. The temporary file is created new, never through a name that
# is there (O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600 at its creation, a random name): a link planted beside the file is
# never written through, and the write is then refused. A test passes HELD_STATE_HOOK through runpy's init_globals to
# act between this run's read and its write; in every other run it is None.
HELD_STATE_HOOK = globals().get("HELD_STATE_HOOK")


def write_held_state(path, text, origin, size, before, read):
    """Write `text`, the state of the checkpoint judged (`origin`, `size`), to the held-state file at `path`. `before`
    is the file's JSON value as this run read it at its start (None: absent); `read` reads it again. Returns the line
    that says what happened, or None when there is nothing to write; ValueError (a usage error) when the lock file
    exists or the write fails, in which case the file is as it was."""
    if HELD_STATE_HOOK is not None:
        HELD_STATE_HOOK(path)
    lock = path + ".lock"
    try:
        os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        raise ValueError("cannot write the held-state file: %s exists (another run, or a stale lock to remove)" % lock)
    except OSError as error:
        raise ValueError("cannot write the held-state file %s: %s" % (path, error))
    temporary = None  # set once this run has created it: only a file this run made is ever removed
    try:
        try:
            now = read(path)
        except FileNotFoundError:
            now = None
        except (OSError, ValueError):
            now = ()  # no longer readable: not what this run read, and not this run's to replace
        if now != before:
            return "log checkpoint: the held-state file changed during this run; not written"
        held_size = before.get("size") if isinstance(before, dict) else None
        if before is not None and not (before.get("origin") == origin and isinstance(held_size, int)
                                       and not isinstance(held_size, bool) and held_size < size):
            return None
        name = os.path.join(os.path.dirname(os.path.abspath(path)),
                            ".%s.%s.tmp" % (os.path.basename(path), os.urandom(8).hex()))
        descriptor = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        temporary = name
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        return "log checkpoint: the held-state file now holds size %d" % size
    except OSError as error:
        raise ValueError("cannot write the held-state file %s: %s" % (path, error))
    finally:
        for leftover in (temporary, lock):  # the temporary is there only when the rename did not happen
            if leftover is None:
                continue
            try:
                os.remove(leftover)
            except OSError:
                pass
# --- end of HELD-STATE ---


def held_state_before(opts):
    """The held-state file as this run reads it at its start (None: absent), when --write-held-state is given; a file
    that is not read is a ValueError (usage)."""
    if not opts.get("write-held-state"):
        return None
    try:
        return load(opts["checkpoint"][opts["checkpoint"].index("--held-state") + 1])
    except FileNotFoundError:
        return None


def held_log_keys(lines):
    """THE HELD LOG KEYS (CHECKPOINTS.md): the SHA-384 (hex) of each log key that signed the checkpoint, as the pass's
    lines "log checkpoint: signed by the log key <name>+<id>, public key SHA-384 <hex>" name them, sorted; ValueError
    when they name none."""
    keys = sorted(set(m.group(1) for m in re.finditer(
        r"^(?:\| )?log checkpoint: signed by the log key \S+, public key SHA-384 ([0-9a-f]{96})$", lines, re.M)))
    if not keys:
        raise ValueError("cannot write the held-state file: the pass names no log key that signed the checkpoint")
    return keys


def held_state_written(opts, before, lines):
    """After a PASS: the checkpoint's state (origin, size and root: the first three lines of the note bin/lab-verify's
    verify_receipt.py accepted; log_keys, the log keys bin/lab-verify's pass `lines` name) written by HELD-STATE; the
    line that says what happened, or None."""
    flags = opts["checkpoint"]
    try:
        with open(flags[flags.index("--checkpoint") + 1], "rb") as handle:
            rows = handle.read(MAX_INPUT_BYTES + 1).decode("utf-8").split("\n")
        origin, size, root = rows[0], int(rows[1]), rows[2]
    except (OSError, ValueError, IndexError) as error:
        raise ValueError("cannot write the held-state file: the checkpoint's first three lines are not read (%s)" % error)
    text = json.dumps({"log_keys": held_log_keys(lines), "origin": origin, "root": root, "size": size},
                      sort_keys=True) + "\n"
    return write_held_state(flags[flags.index("--held-state") + 1], text, origin, size, before, load)


def check_expected(opts, signed):
    """DEMO-BINDS (--expect-receipt-type, --expect-statement-id), judged with the binding: the signed receipt_type and the
    signed metadata.statement_id must be the ones the caller expects. (lines, code or None)."""
    lines, code = [], None
    if "expect-receipt-type" in opts:
        same = signed.get("receipt_type") == opts["expect-receipt-type"]
        lines.append("receipt_type: %s (expected %s, signed %s)" % ("equal" if same else "MISMATCH",
                                                                    opts["expect-receipt-type"], signed.get("receipt_type")))
        code = code or (None if same else "receipt_type_unexpected")
    if "expect-statement-id" in opts:
        signed_id = signed.get("metadata", {}).get("statement_id")
        same = signed_id == opts["expect-statement-id"]
        lines.append("statement_id: %s (expected %s, signed %s)" % ("equal" if same else "MISMATCH",
                                                                    opts["expect-statement-id"], signed_id))
        code = code or (None if same else "statement_id_mismatch")
    return lines, code


def refusal_of_binding(envelope):
    """The verdict_code of a binding that did not hold: the record's own hash first, then its signed bytes not read by
    the reading rule, else the act it binds is not these arguments' (act_hash_mismatch: any bound member differs)."""
    if receipt_hash_of(envelope) != envelope["receipt_hash"]:
        return "receipt_hash_mismatch"
    try:
        signed = loads_strict(envelope["signed_payload"])
    except ValueError:
        return "signed_payload_unreadable"
    if not isinstance(signed, dict) or not isinstance(signed.get("metadata"), dict):
        return "signed_payload_unreadable"
    return "act_hash_mismatch"


# bin/lab-verify's answers that are a pass (or its own unchecked status): never the verdict_code of a FAIL here
LAB_PASS_CODES = ("lab_dev_key", "lab_kms_key", "lab_recorded_no_authority", "lab_signature_unchecked_mldsa87")


def fail(message, code, status):
    """A FAIL: its verdict line, then the one code line every refusal of every Requisition verifier ends with."""
    print("verdict: FAIL (%s)" % message)
    print("verdict_code: %s" % code)
    return status


def main_v1(opts, args, record, envelope, registry):
    """RECORD VERSION 1 (the module docstring): the binding (this file) and the signatures (the kit's verifier of version
    1, through bin/lab-verify, under --floor); a FAIL names the first that refuses, in the order: bin/lab-verify's
    usage answer (exit 2), its refusal of the signatures (exit 3, its code: the kit's), the binding (exit 1)."""
    given = [name for name, why in (
        ("cosignature", "--cosignature"), ("accept-signer", "--accept-signer"),
        ("write-held-state", "--write-held-state")) if name in opts]
    if opts["checkpoint"]:
        given.append("the log checkpoint's flags")
    if isinstance(record, dict) and record is not envelope and "cosignature" in record:
        given.append("a member cosignature beside the record")
    if given:
        print("input: a record of version 1, given with %s" % ", ".join(given))
        print("verdict: USAGE (a record of version 1 carries its signature lines in itself and is judged under the key "
              "file given alone; co-signatures, accepted signers and the log checkpoint are of a lab record of version "
              "0; nothing was judged)")
        return EXIT_USAGE
    if not all(isinstance(envelope.get(name), str) for name in ("signed_payload", "receipt_hash")):
        lines, ok, recomputed = ["record: a record of version 1 whose signed_payload or receipt_hash is not text"], \
            False, act_hash(opts["act-type"], args)
        lines[0] += " (the binding is not read; the signatures' half names the refusal)"
    else:
        lines, ok, recomputed = check_binding(args, opts["act-type"], envelope)
    # a record whose signed_payload or receipt_hash is not text has no binding to read: the signatures' half refuses it
    # (the kit's envelope_malformed), and a pass of that half would be no answer this file expects
    binding_code = None if ok else (refusal_of_binding(envelope) if isinstance(envelope.get("signed_payload"), str)
                                    and isinstance(envelope.get("receipt_hash"), str) else "inner_answer_unexpected")
    if ok and ("expect-receipt-type" in opts or "expect-statement-id" in opts):
        expected_lines, binding_code = check_expected(opts, loads_strict(envelope["signed_payload"]))
        lines += expected_lines
        ok = binding_code is None
    print("== 1. the binding: these arguments, this act type, this signed record (of version 1)")
    for line in lines:
        print("  " + line)
    print("== 2. the record's signatures: the kit's verifier of version 1, through bin/lab-verify, unchanged")
    flags = (([] if "floor" not in opts else ["--floor", opts["floor"]])
             + ([LAB_CLASSICAL] if opts.get("allow-classical-only") else []))
    exit_code, verdict_code, output = run_lab_verify(
        opts["lab-verify"], envelope, opts["registry"], recomputed, opts.get("python", sys.executable or "python3"),
        (), (), NO_COSIGNATURE, opts.get("at"), v1_flags=flags)
    for line in output.splitlines():
        print("  | " + line)
    print("  lab-verify exit %d, verdict_code %s" % (exit_code, verdict_code))
    passed = exit_code == EXIT_OK and verdict_code == LAB_V1_PASS
    if passed and (opts.get("require-pq") or pq_pinned(registry)):
        print("  post-quantum REQUIRED (%s): met (the floor's ML-DSA-87 line verified)"
              % ("--require-pq" if opts.get("require-pq") else "key file policy"))
    if exit_code == EXIT_USAGE:
        print("verdict: USAGE (bin/lab-verify judged nothing: its answer above)")
        if isinstance(verdict_code, str):
            print("verdict_code: %s" % verdict_code)
        return EXIT_USAGE
    act_answer = isinstance(verdict_code, str) and verdict_code.startswith(LAB_ACT_PREFIX)
    if not passed and not act_answer:
        code = (verdict_code if isinstance(verdict_code, str) and verdict_code not in LAB_PASS_CODES + (LAB_V1_PASS,)
                else "inner_answer_unexpected")
        return fail("lab-verify did not answer %s with exit 0 for this record of version 1" % LAB_V1_PASS, code,
                    EXIT_LAB_VERIFY)
    if not ok:
        return fail("the signed record does not bind these arguments", binding_code, EXIT_MISMATCH)
    if not passed:
        return fail("lab-verify did not answer %s with exit 0 for this record of version 1" % LAB_V1_PASS,
                    verdict_code, EXIT_LAB_VERIFY)
    signed = loads_strict(envelope["signed_payload"])
    said = ("What it records is the caller's report, above, not proof the effect happened."
            if signed.get("receipt_type") in OUTCOME_KINDS else "What it decided is its signed verdict, above.")
    print("verdict: PASS -- the record of version 1 is bound to these arguments and its signature lines are valid "
          "under the floor %s and the keys of the key file given (the kit's verifier, through bin/lab-verify). %s"
          % (opts["floor"], said))
    for line in [PASS_LINE] + window_lines(signed, opts.get("at")):
        print(line)
    return EXIT_OK


def main(argv):
    opts, i = {"checkpoint": []}, 0
    flags = ("--arguments", "--act-type", "--record", "--lab-verify", "--registry", "--python", "--cosignature",
             "--floor")
    while i < len(argv):
        if argv[i] == "--require-pq":
            opts["require-pq"] = True
            i += 1
        elif argv[i] == "--allow-classical-only":
            opts["allow-classical-only"] = True
            i += 1
        elif argv[i] == "--accept-signer" and i + 1 < len(argv) and argv[i + 1]:
            opts.setdefault("accept-signer", []).append(argv[i + 1])
            i += 2
        elif argv[i] in flags and i + 1 < len(argv):
            opts[argv[i][2:]] = argv[i + 1]
            i += 2
        elif argv[i] == "--at" and i + 1 < len(argv) and "at" not in opts and window_instant(argv[i + 1]):
            # WHAT A PASS SAYS: the time is judged as an argument, before anything is read. It changes no verdict.
            opts["at"] = argv[i + 1]
            i += 2
        elif argv[i] in CHECKPOINT_FLAGS and i + 1 < len(argv) and argv[i] not in opts["checkpoint"]:
            opts["checkpoint"] += [argv[i], argv[i + 1]]
            i += 2
        elif argv[i] in ("--expect-receipt-type", "--expect-statement-id") and i + 1 < len(argv) \
                and argv[i][2:] not in opts:
            # DEMO-BINDS: what the caller expects this record to be, compared with its signed bytes
            opts[argv[i][2:]] = argv[i + 1]
            i += 2
        elif argv[i] == "--write-held-state":
            # HELD-STATE: never handed to bin/lab-verify; this file writes the file itself, after its own PASS
            opts["write-held-state"] = True
            i += 1
        else:
            print("usage: verify_offline.py --arguments ARGS.json --act-type NAME --record RECORD.json "
                  "--lab-verify PATH --registry KEYS.json [--floor nss|commercial] [--cosignature COSIG.json] "
                  "[--require-pq] [--allow-classical-only] "
                  "[--expect-receipt-type TYPE] [--expect-statement-id HEX] "
                  "[--at YYYY-MM-DDTHH:MM:SSZ] "
                  "[--accept-signer LABEL]... [--python python3] [--checkpoint NOTE --inclusion-proof PROOF.json "
                  "--witness-policy POLICY [--held-size N --held-root ROOT | --held-state FILE [--write-held-state]] "
                  "[--consistency-proof PROOF.json] [--key-transition RECORD.json [--held-to-transition-proof PROOF.json]]]",
                  file=sys.stderr)
            return EXIT_USAGE
    if "any" in opts.get("accept-signer", ()) and len(opts["accept-signer"]) > 1:
        print("usage: --accept-signer any is every signer: it is given alone, never beside a signer label",
              file=sys.stderr)
        return EXIT_USAGE
    missing = [f for f in ("arguments", "act-type", "record", "lab-verify", "registry") if f not in opts]
    if missing:
        print("usage: missing --" + ", --".join(missing), file=sys.stderr)
        return EXIT_USAGE
    if opts.get("write-held-state") and "--held-state" not in opts["checkpoint"]:
        print("usage: --write-held-state writes the file --held-state names", file=sys.stderr)
        return EXIT_USAGE
    if opts["act-type"] == "":
        # the client libraries' rule (canonical.act_hash: act_type_not_a_string), judged before any file is read
        print("usage: --act-type must name an act type; the empty text is none (act_type_not_a_string)", file=sys.stderr)
        return EXIT_USAGE
    try:
        args = load(opts["arguments"])
        record = load(opts["record"])
        v1 = v1_record_of(record)
        if v1 is not None:
            registry = load(opts["registry"])
            act_hash(opts["act-type"], args)
            return main_v1(opts, args, record, v1, registry)
        if "floor" in opts:
            raise ValueError("--floor judges a record of version 1 (a record with a member signatures); this record "
                             "is of version 0")
        envelope = envelope_of(record)
        cosignature = cosignature_of(record)
        if "cosignature" in opts:
            given = load(opts["cosignature"])
            if cosignature is not NO_COSIGNATURE and given != cosignature:
                # two co-signatures (the file named and the record file's member): which one is meant is not read,
                # never one of them judged in silence
                raise ValueError("--cosignature names a co-signature and the record file carries another beside the "
                                 "record: which one is meant is not read")
            cosignature = given
        registry = load(opts["registry"])
        form = key_file_form(registry)
        if form is not None:
            raise Refused(form, "key_algorithm_unknown")
        act_hash(opts["act-type"], args)  # the arguments are an object an act hash is derived over
        held_before = held_state_before(opts)
    except (OSError, ValueError) as error:
        # an input that is not read says nothing about any record: usage (exit 2); a form of an input it read that it
        # does not take names its code (the one code table), an input not read none
        print("input: NOT READ (%s)" % error)
        print("verdict: USAGE (an input is not read; nothing was judged)")
        if getattr(error, "code", None) in USAGE_CODES:
            print("verdict_code: %s" % error.code)
        return EXIT_USAGE
    if _is_hashless_envelope(envelope):
        # the record states no digest of its own bytes: refused before either half (as the receipt verifiers refuse it)
        print("== 1. the binding: these arguments, this act type, this signed record")
        print("  receipt_hash: ABSENT or not text: the record states no digest of its own bytes")
        return fail("the record carries no receipt_hash", "receipt_hash_missing", EXIT_MISMATCH)
    lines, ok, recomputed = check_binding(args, opts["act-type"], envelope)
    binding_code = None if ok else refusal_of_binding(envelope)
    if ok and ("expect-receipt-type" in opts or "expect-statement-id" in opts):
        expected_lines, binding_code = check_expected(opts, loads_strict(envelope["signed_payload"]))
        lines += expected_lines
        ok = binding_code is None
    entry = key_entry(registry, envelope["key_id"])
    pq = entry is not None and entry.get("algorithm") == "mldsa87"
    print("== 1. the binding: these arguments, this act type, this signed record")
    for line in lines:
        print("  " + line)
    print("== 2. the record: bin/lab-verify, unchanged")
    # ONE DEFAULT ACCEPT SET: no --accept-signer is kms alone (bin/lab-verify's default too: nothing is forwarded);
    # --accept-signer any is every signer (None here, forwarded as given)
    accept = opts.get("accept-signer")
    signers = DEFAULT_ACCEPT_SIGNERS if accept is None else (None if accept == ["any"] else frozenset(accept))
    exit_code, verdict_code, output = run_lab_verify(
        opts["lab-verify"], envelope, opts["registry"], recomputed, opts.get("python", sys.executable or "python3"),
        accept or (), opts["checkpoint"], cosignature, opts.get("at")
    )
    for line in output.splitlines():
        print("  | " + line)
    print("  lab-verify exit %d, verdict_code %s" % (exit_code, verdict_code))
    if opts["checkpoint"] and exit_code == EXIT_USAGE:
        # a usage error in the relying party's checkpoint inputs, which bin/lab-verify and verify_receipt.py judge
        print("verdict: USAGE (the log checkpoint's inputs, as bin/lab-verify reports them above)")
        return EXIT_USAGE
    pq_ok, pq_present = True, False
    # The signed metadata, read ONLY from a record the binding accepted: check_binding parsed these exact
    # bytes with loads_strict inside the try above and returned ok only with a metadata object. A record
    # it refused (an array, a hash mismatch) gets {} and reaches the clean FAIL below,
    # never a traceback.
    signed_md = loads_strict(envelope["signed_payload"])["metadata"] if ok else {}
    kms = signed_md.get("signer") == "kms"
    # A KMS PASS: bin/lab-verify answers lab_kms_key only when the record's signed signer is kms and every entry of the
    # key file that holds the record's key says signer kms; else lab_dev_key
    expected_code = "lab_kms_key" if kms and all_kms(registry, [entry]) else "lab_dev_key"
    if pq:
        print("== 3. the post-quantum signature: ML-DSA-87 (FIPS 204), the record's own, checked here")
        try:
            pq_lines, pq_ok = check_mldsa87(envelope, entry, accept_signers=signers,
                                            group=same_key_entries(registry, entry))
        except (OSError, ValueError) as error:
            pq_lines, pq_ok = _refused(["the vendored verifier could not be loaded (%s)" % error], "signature_invalid"), False
        pq_present = pq_ok
        # bin/lab-verify checked no signature of this record, and says so with a status of its own (never 5)
        lab_ok = exit_code == LAB_UNCHECKED and verdict_code == "lab_signature_unchecked_mldsa87"
    else:
        print("== 3. the post-quantum co-signature: ML-DSA-87 (FIPS 204) over the same bytes, checked here")
        try:
            pq_lines, pq_ok, pq_present = check_cosignature(
                envelope, cosignature, registry, accept_signers=signers,
                beside=record.get("cosignature", NO_COSIGNATURE) if isinstance(record, dict) else NO_COSIGNATURE)
        except (OSError, ValueError) as error:
            pq_lines, pq_ok, pq_present = _refused(["the co-signature could not be checked (%s)" % error],
                                                   "cosignature_invalid"), False, True
        lab_ok = exit_code == LAB_PASS and verdict_code == expected_code
    # bin/lab-verify refused the record as stripped, its last check (every check before it held): this file's own
    # co-signature check must find it stripped too (below), else the two answers disagree and the record FAILS
    lab_stripped = not pq and exit_code == EXIT_LAB_STRIPPED and verdict_code == LAB_STRIPPED
    for line in pq_lines:
        print("  " + line)
    if not pq and pq_present and pq_ok and lab_ok:
        print("  both signatures verified: the Ed25519 signature (by bin/lab-verify) and the ML-DSA-87 co-signature (by this tool)")
    pq_required_unmet = None
    # post-quantum is required by --require-pq, AND by the pinned key file itself when it holds an ML-DSA-87 key
    # of the record's signer (the record's own cosign claim decides nothing); only --allow-classical-only lifts the
    # second, explicitly.
    by_policy = (not opts.get("require-pq") and not opts.get("allow-classical-only") and not pq
                 and ok and pq_expected(registry, envelope))
    if by_policy:
        print("  post-quantum REQUIRED by the key file: it holds an ML-DSA-87 key (lift with --allow-classical-only)")
    elif opts.get("allow-classical-only") and not opts.get("require-pq") and pq_pinned(registry):
        print("  post-quantum NOT required: --allow-classical-only lifts the key file's ML-DSA-87 expectation")
    if (opts.get("require-pq") or by_policy) and not (pq_present and pq_ok):
        cosign = signed_md.get("cosign")
        status = cosign.get("status") if isinstance(cosign, dict) else None
        # a status that is a list or an object is no key this table can be asked for: it is printed, as a number is
        why = None if isinstance(status, (list, dict)) else PQ_ABSENT_WHY.get(status)
        if not ok:
            why = PQ_UNBOUND_WHY
        pq_required_unmet = (why or "the record's signed cosign.status is %r" % (status,)) \
            if not pq and not pq_present \
            else "the ML-DSA-87 signature, the co-signature or its key entry does not check out (above)"
        print("  post-quantum REQUIRED (%s): NOT MET -- %s"
              % ("--require-pq" if opts.get("require-pq") else "key file policy", pq_required_unmet))
    elif opts.get("require-pq") or by_policy:
        print("  post-quantum REQUIRED (%s): met" % ("--require-pq" if opts.get("require-pq") else "key file policy"))
    if not ok:
        return fail("the signed record does not bind these arguments", binding_code, EXIT_MISMATCH)
    if opts["checkpoint"]:
        print("== 4. the log checkpoint: verify_receipt.py's checks, through bin/lab-verify")
        held_lines = [line for line in output.splitlines() if line.startswith("| log checkpoint: ")
                      or line.startswith("log checkpoint: ")]
        for line in held_lines:
            print("  " + line.lstrip("| "))
        if isinstance(verdict_code, str) and verdict_code.startswith("checkpoint_"):
            return fail("the log checkpoint: %s" % verdict_code, verdict_code, EXIT_CHECKPOINT)
        if lab_ok and not any(line.endswith(CHECKPOINT_HELD) for line in held_lines):
            return fail("the log checkpoint: bin/lab-verify did not say every check held", "checkpoint_not_established",
                        EXIT_CHECKPOINT)
    if lab_stripped and (pq_ok or pq_lines.code != "cosignature_stripped"):
        return fail("lab-verify refused the record as stripped and this file's co-signature check did not find it "
                    "stripped: the two answers disagree", LAB_STRIPPED, EXIT_LAB_VERIFY)
    if not lab_ok and not lab_stripped:
        wanted, wanted_exit = ("lab_signature_unchecked_mldsa87", LAB_UNCHECKED) if pq else (expected_code, LAB_PASS)
        # bin/lab-verify's own refusal code is this answer's; a pass code, or none, is never the code of a FAIL
        code = (verdict_code if isinstance(verdict_code, str) and verdict_code not in LAB_PASS_CODES
                else "inner_answer_unexpected")
        if verdict_code == wanted:
            # the code expected, with another status: say which (an unchecked answer is never a pass's status)
            return fail("lab-verify answered %s with exit %d, not %d, for this record's signed signer %r"
                        % (wanted, exit_code, wanted_exit, signed_md.get("signer")), code, EXIT_LAB_VERIFY)
        return fail("lab-verify did not answer %s for this record's signed signer %r" % (wanted, signed_md.get("signer")),
                    code, EXIT_LAB_VERIFY)
    if not pq_ok:
        # the record's own ML-DSA-87 signature: its signature_* code (exit 4 says it is the post-quantum half); a
        # co-signature: its own code (check_cosignature)
        code = (pq_lines.code or "cosignature_invalid") if not pq else (pq_lines.code or "signature_invalid")
        return fail("the ML-DSA-87 signature, the co-signature or its key entry does not check out", code,
                    EXIT_SIGNATURE)
    if pq_required_unmet:
        return fail("post-quantum required: %s" % pq_required_unmet, "pq_missing", EXIT_SIGNATURE)
    # The ARNs a signer-kms PASS names are compared values only: the record's own (bin/lab-verify's check_kms_key,
    # on both of its paths) and, beside a co-signature that checked out above, the signed cosign.kms_key_arn
    # (check_cosignature passes a cosign member that has one only when cosigning_kms_key found it to be its key's).
    arns, cosign = [signed_md.get("kms_key_arn")], None
    if pq:
        signatures = "its ML-DSA-87 (post-quantum) signature is valid"
    elif pq_present:
        signatures = ("its Ed25519 signature AND its ML-DSA-87 (post-quantum) co-signature over the same bytes "
                      "are valid")
        cosign = signed_md["cosign"]
        arns.append(cosign.get("kms_key_arn"))
    else:
        signatures = "its Ed25519 signature is valid"
    kind = loads_strict(envelope["signed_payload"]).get("receipt_type")
    said = ("What it records is the caller's report, above, not proof the effect happened." if kind == OUTCOME_KIND
            else "What it decided is its signed verdict, above.")
    custody = "(lab profile, lab keys, not a trust root; KMS custody is the key file's statement, not checked offline)"
    # ONE DEFAULT ACCEPT SET (the connectors' kms): a pass under a development key is a lab pass, exit 8, as
    # bin/lab-verify gives it; exit 0 only for A KMS PASS: the record's signed signer is kms and every entry of the key
    # file that holds a key that signed says signer kms
    signing = [entry] if pq else [key_entry(registry, envelope["key_id"])] + (
        [key_entry(registry, cosign["key_id"])] if cosign is not None else [])
    kms_pass = kms and all_kms(registry, signing)
    if kms and cosign is not None and "kms_key_arn" not in cosign:
        # a co-signing key the signed bytes name no KMS key for: cosigning_kms_key let it through unmarked
        keys = (": the record's key, which the key file pins as AWS KMS key %s, and the co-signing key %s (key file "
                "entry signer %r), for which the signed bytes name no KMS key %s"
                % (arns[0], cosign["key_id"], key_entry(registry, cosign["key_id"]).get("signer"), custody))
    elif kms and not kms_pass:
        keys = (" (DEGRADED (lab): the record signs signer kms, but an entry of the key file that holds a key that "
                "signed does not say signer kms: a lab pass, not a trust root)")
    elif kms:
        keys = " the key file pins as AWS KMS keys %s %s" % (", ".join(a for a in arns if a is not None), custody)
    else:
        keys = " (DEGRADED (lab): dev keys served by the lab, not a trust root)"
    if opts["checkpoint"]:
        said += (" It is included in a checkpoint of the evaluation environment's log that the log key and the "
                 "witnesses of the given policy signed, not older than the tree size given (section 4).")
    if opts.get("write-held-state"):
        # every half passed: the held-state file may now be written (HELD-STATE), once, here
        try:
            written = held_state_written(opts, held_before, output)
        except ValueError as error:
            print("verdict: USAGE (%s)" % error)
            return EXIT_USAGE
        if written is not None:
            print("  " + written)
    print("verdict: PASS -- the record is bound to these arguments and %s under the LAB key(s)%s. %s"
          % (signatures, keys, said))
    for line in [PASS_LINE] + window_lines(loads_strict(envelope["signed_payload"]), opts.get("at")):
        print(line)
    if not kms_pass:
        print("verdict_code: lab_dev_key")
        return EXIT_LAB_PASS
    return EXIT_OK


if __name__ == "__main__":
    try:
        status = main(sys.argv[1:])
    except SystemExit:
        raise
    except BaseException as error:
        # Last resort, for an exception no check above foresaw: usage (exit 2), never a traceback and never an exit a
        # verdict owns; the exception's type is named so the defect can be reported.
        sys.stdout.flush()
        print("internal error (%s): verify_offline.py could not evaluate the input; nothing was judged."
              % type(error).__name__, file=sys.stderr)
        status = EXIT_USAGE
    sys.exit(status)
