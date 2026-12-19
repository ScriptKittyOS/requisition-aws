#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""verify_chain.py -- a stranger's offline check of one Requisition lab ACCOUNT chain export against
signed records kept outside it (F1b).

    python3 -I bin/verify_chain.py --registry LAB-KEYS.json --export EXPORT [--held FILE]... \
        [--require-pq] [--at TIME] [--json]
    python3 -I bin/verify_chain.py [--registry LAB-KEYS.json] --registry-v1 KEYS-V1.json --floor nss|commercial \
        --export EXPORT [--held FILE]... [--at TIME] [--json]

EXPORT      one account chain's stored rows, ordered by sequence: the CSV bin/export_chain.sh writes
            (header chain_scope,sequence,signature,key_id,signed_payload,receipt_hash,cosignature,
            cosignature_key_id, and signatures for a record of version 1) or JSON {"records": [row, ...]} (or a bare list), each row a four-field
            envelope (a member "cosignature" beside its four fields that is a four-field envelope is the row's
            co-signature) or {"record": envelope, "cosignature": envelope} (the wrapped envelope's own such
            member is read the same way). Every position is read from the
            SIGNED payload (in Requisition's record store signed_payload is authoritative); the
            other columns are lookup copies and are not trusted.
--held FILE signed records kept outside the store: an envelope; {"record"|"statement"|"decision":
            envelope, "cosignature": ...}; a list of those; {"records": [...]}; or a relying party's
            equivocation evidence entry {"held": envelope, "presented": envelope} (or {"evidence":
            [entries]}, as requisition_aws.Store.evidence() returns them). Identical copies are one.
LAB-KEYS    the key file GET /v1/keys serves (lab keys: NOT a trust root). THE KEY RULE (one rule in
            every verifier, the issuing server's key rule is its text and
            tests/vectors/key_rule_vectors.v1.json its vectors): a record verifies under a key iff, in this order,
            the key is not compromised/revoked (key_revoked), is active or retired (key_status_unusable), has a
            readable window (key_window_unreadable; a retired key needs a valid_to), the record's signed occurred_at
            is readable (signed_instant_unreadable) and lies in valid_from <= occurred_at < valid_to
            (key_not_valid_at_signing), and, under --accept-signer, the key's signer is accepted
            (signer_not_accepted). A refused KEY is a trust refusal under that name, never signature_invalid (which
            accuses the record); an honest rotated history verifies.
--accept-signer LABEL   (repeatable) refuse any record whose key entry's signer is not one of the labels.
            ONE DEFAULT ACCEPT SET: without it the set is kms alone (KMS custody bounds what verifies), so a
            development key's record is refused signer_not_accepted unless --accept-signer dev is given (since
            0.3.0; before, any signer verified). --accept-signer any accepts every signer; any beside a label is
            usage. A result "ok" is a KMS pass (exit 0) only when, for every signature that verified (a record's or a
            co-signature's), the record's signed metadata.signer is kms and every entry of the key file that holds
            that key's public key says signer kms; any other "ok" is a LAB PASS: exit 8, "verdict_code: lab_dev_key"
            (--json: "lab" true), never exit 0.

Signatures: Ed25519 by bin/vendor/ed25519_rfc8032.py (a pinned byte copy of the Ed25519 routine of the
receipt verifier published in receipt-verification r4); ML-DSA-87 by bin/vendor/mldsa.py (pinned). Both are loaded by path and refused unless
their SHA-256 is the pinned one (bin/vendor/VENDORED.md).

POST-QUANTUM (PQ-EXPECT): every record that BINDS AN ACT -- its signed metadata carries act_hash or cosign, or its signed
subject_type is effector -- needs a valid ML-DSA-87 signature over its own bytes (its own, or the co-signature whose
bytes, hash and key id match the signed cosign member) when it is EXPECTED: under --require-pq, or when the key file
holds an entry whose algorithm is mldsa87 and --allow-classical-only is not given (--require-pq wins). Nothing else
enters (not the entry's signer, status or window, not the record's instant or its own cosign claim). Other records (a
grant, an enrolment) are reported "Ed25519 only". Whatever is expected, a record whose signed cosign.status is signed
needs its co-signature (cosignature_stripped, cosignature_invalid, cosignature_malformed), and a co-signature that rides
with a record (a four-field envelope beside a bare record, inside the envelope a wrapped row holds, or beside the
wrapper, or the CSV columns) is judged: one the signed bytes do not announce (cosign.status signed, naming its key) is
cosignature_invalid (as the gate and bin/verify_offline.py answer one beside a wrapped record), never dropped in
silence; one inside the wrapped envelope and a different one beside the wrapper are two, refused cosignature_invalid.
A member "cosignature" that is not a four-field envelope is no co-signature, as every reader of these records reads
it. KEY FILE FORM: every object
in the key file's entries names its algorithm exactly ed25519 or mldsa87, else usage (exit 2); KEY ENTRY FORM: an
entry's public_key_fingerprint is present and is the SHA-256 of its key's canonical bytes, else
key_fingerprint_mismatch. THE KEY FILE IS ONE TRUST ROOT (default deny): every entry of the key file other than the
row's own must pass its own form (an object; a key_id that is text; a public_key that is canonical base64 of its
algorithm's length; a public_key_fingerprint that is the SHA-256 of those bytes; a valid_from that is an instant and a
valid_to that is null or an instant), else the row is refused key_file_malformed: no entry is dropped in silence.

RECORD VERSION 1. A row with a member signatures (in the CSV: a column signatures that is not empty, its JSON array of
lines) is a record of version 1, and is judged as the offline verifier kit's verifier of version 1 judges it (judge_v1,
below: its order and its codes), under the key file of version 1 (--registry-v1; GET /v1/keys under the record format
of version 1: SHA-384 fingerprints, signing and verification windows) and the relying party's floor (--floor nss: an
ML-DSA-87 line decides alone; --floor commercial: an ML-DSA-87 and an ECDSA P-384 line, both of which must verify), at
--at when given, else this machine's clock read once. Its FAIL code is the kit's first refusal (envelope_malformed,
receipt_hash_mismatch, registry_missing_key, registry_duplicate_key, line_algorithm_unknown, line_algorithm_mismatch,
key_algorithm_not_v1, key_revoked, key_status_unusable, key_window_unreadable, signed_instant_unreadable,
key_not_valid_at_signing, key_verification_ended, public_key_malformed, key_fingerprint_mismatch, key_file_malformed,
signature_malformed, signed_bytes_over_bound, signature_invalid, required_line_missing; the envelope is closed: a
member beside signed_payload, receipt_hash and signatures is envelope_malformed); then the checks every row meets
(DISPLAY-EVERY-PATH, signed_metadata_missing, the chain position); then the two rules every reader of a record of
version 1 holds alike, under lab-verify's names: THE FAMILY (a signed schema_version that is not
requisition.receipt.v1, a receipt_type that is not one of the record kinds of version 1, V1_KINDS, or a metadata.profile
that is not production: lab_record_family_unsupported) and THE AUTHORITY GROUP (lab_authority_group_inconsistent: the
statement and the allow decision carry the whole group, approval_rule, authority_basis, requester, sanctioners,
approval_records, approver_authenticators and hands, and it meets the record format's consistency table, V1_RULE_HANDS
and v1_group_fault; any other record, and a deny decision, carries no member of it; no record carries hands_evidence; a
verdict is signed by its kind only: a decision signs allow or deny, a refusal refuse, and no other kind one). No co-signature rides with it (one that does is
cosignature_invalid), its post-quantum expectation is met by the floor's ML-DSA-87 line, no signer set applies to it
(--accept-signer judges the rows of version 0 only, and a note says so), and it makes no lab pass. A chain may hold
rows of both versions: --registry is needed for the rows of version 0, --registry-v1 and --floor for those of version
1 (each absent when needed is usage; no floor is usage "verdict_code: floor_missing", another than nss or commercial
"verdict_code: floor_unknown"). One account's chain: its rows of version 0 sign the scope requisition-lab:account:<id>,
its rows of version 1 requisition:account:<id>, the same <id>. The link of a row of version 1 is the SHA-384 of the
signed bytes of the row before it, whatever that row's version (the record format, N-3.17); of a row of version 0 their
SHA-256. A chain never goes back from version 1: a row of version 0 at any sequence after the chain's first row of
version 1 is record_version_downgrade; a row of version 1 whose signed occurred_at is before the row it follows is
occurred_at_backwards (the issuing system's own chain walk refuses both).

THE SEATS OF A RECORD OF VERSION 1. At the switch to records of version 1 every approver enrols again: an approval or an
enrolment record of version 0 never counts as the authority of a record of version 1 (the issuing system finds a seat's
approval and its key's enrolment in the chain under the kind of the record format it signs in). So each hash a valid row
of version 1 names in its signed metadata.approval_records (the statement and the allow decision that copies it) must be
a valid row of this chain before it, of the kind requisition.approval.v1, and the key that approval names
(credential.passkey_record_id, credential.public_key_sha256 and approval_context.credential_id_sha256) must be enrolled
by a valid row of the kind requisition.passkey_enrolment.v1 of this chain before the approval, whose subject_id is that
passkey record and which signs the same two digests (seat_fault). A named row of version 0, or a key whose only
enrolment of the chain is of version 0, is seat_record_version_0 (a row of version 1 names its approvals in the hash
form of version 1, so one that names a row of version 0 by its SHA-256 is already lab_authority_group_inconsistent); a
named row the chain does not hold valid before the record, a named row of another kind, approval_records that is not a
list, or a key no enrolment of the chain holds, is seat_record_absent. The seats are as many as the row's signed
approval_rule requires (record_only none, self_authorized and one_approver one, two_person two), else
seat_record_absent; two seats that name one approval, or whose approvals rest on one key (one passkey record, one public
key digest or one credential digest) or are given by one approver (approval_context.principal_id), are
seat_record_shared. When every seat holds all of that, each is also BOUND to the record that seats it, else
seat_record_unbound (binding_fault, seat_unbound): the approval's signed approval_context.act_hash and act_hash_alg are the record's, its act_id is
the record's approval_request_id, its event_type is approved for seat 1 and coapproved for every later seat (the
issuing system signs no other approving event), its principal_id is the record's sanctioners[i] and is not its
requester.user_id, its seat_index is i and its seats_required the number of seats, its window holds the statement's iat
(issued_at, at its whole second, at or before iat, and iat before expires_at), and every enrolment of version 1 of its
passkey names the same principal_id. Before any seat, an allow decision carries its statement's authority group: the
statement its statement_id names (a valid statement of version 1 of the chain before it) signs the same
approval_rule, authority_basis, requester, sanctioners, approval_records, approver_authenticators and hands, else
authority_group_mismatch (group_fault); the decision's seats are then held to its own act and to that statement's
iat. The first seat that does not hold is the row's answer. The authority group itself is THE AUTHORITY GROUP's
(RECORD VERSION 1, above); the hands value is not re-derived here from the approvals.

Account scopes only (requisition-lab:account:<id>, and requisition:account:<id> for a record of version 1): permit
chains may legitimately skip sequences, so any other scope is refused (exit 2).

FAIL codes (each names its records; a pair names both):
  link_broken             a row's signed previous_hash is not the hash of the row before it (SHA-256; SHA-384 for a
                          row of version 1)
  record_version_downgrade  a row of version 0 after the chain's first row of version 1
  occurred_at_backwards   a row of version 1 dated before the row it follows
  seat_record_version_0   a row of version 1 whose seat (metadata.approval_records) is an approval of version 0, or an
                          approval whose key the chain enrols under version 0 only
  seat_record_absent      a row of version 1 whose seat is not a valid approval of version 1 of the chain before it, or
                          an approval whose key no valid enrolment of the chain before it holds, or whose seats are not
                          as many as its signed approval_rule requires
  seat_record_shared      a row of version 1 two of whose seats name one approval, or approvals that rest on one key or
                          are given by one approver
  seat_record_unbound     a row of version 1 whose seat is an approval not bound to it: another act, request or event,
                          a principal that is not its sanctioner of that seat (or is its requester), another seat
                          index or count, a window that does not hold the statement's iat, or a passkey enrolled for
                          another principal
  authority_group_mismatch  an allow decision of version 1 whose authority group is not its statement's, or whose
                          statement_id names no valid statement of version 1 of the chain before it
  lab_record_family_unsupported  a row of version 1 of a kind, schema or profile this release does not read
  lab_authority_group_inconsistent  a row of version 1 whose authority group is not the record format's (RECORD VERSION
                          1, above)
  sequence_gap            a sequence is missing between two rows
  sequence_duplicate      two rows at one sequence
  export_not_from_genesis the first row is not sequence 1 with previous_hash null
  held_record_differs     the export's record at a held record's position is another one (or none)
  export_short            the export ends before a held record's sequence
  equivocation            two VALID signed records at one position (held + export, within the export,
                          or within held): the signer signed two histories
  signature_invalid       an export row whose hash, key or signature does not verify
  displayed_field_mismatch an export row that displays, beside its envelope, a member of its signed bytes with another
                          type or value (DISPLAY-EVERY-PATH; public_key is ignored; the signature verified)
  key_revoked, key_status_unusable, key_window_unreadable, signed_instant_unreadable, key_not_valid_at_signing,
  signer_not_accepted     an export row whose KEY the rule above refuses (the signature was not judged); the rule is
                          applied to every entry of the key file that holds the row's public key, and the strictest
                          answer is the key's (one public key under two ids takes the strictest standing)
  key_id_mismatch         an export row whose signed metadata names a key_id that is not the envelope's (the signature
                          verified; the key_id is outside the signed bytes, the signed one is the record's)
  signed_metadata_missing an export row whose signed bytes carry no metadata object
  key_not_prime_order     an export row whose Ed25519 key is not a canonical prime-order point ([L]P is the identity: no small-order
                          and no mixed-order key); a signature with a non-canonical R or S >= L is signature_invalid
  registry_duplicate_key  an export row whose key_id the key file names more than once (a registry fault, not a bad signature)
  key_file_malformed      an export row whose key file holds another entry that fails its own form (a registry fault)
  held_record_invalid     a held record that does not verify (it accuses nothing)
  held_other_scope        a held record of another chain scope (never a silent pass)
  pq_missing              under --require-pq, an agent-tool record without a valid ML-DSA-87 signature
  cosignature_stripped, cosignature_invalid, cosignature_malformed
                          a record whose signed cosign.status is signed and whose co-signature is absent, does not
                          cover its bytes or verify, or has no canonical base64 bytes of ML-DSA-87's size; or a
                          co-signature beside a record whose signed bytes do not announce one, or two different
                          co-signatures with one record (cosignature_invalid)
  signed_payload_unreadable  an export row whose signed bytes the reading rule does not read as a JSON object (a lone
                          surrogate escape, -0e5, NaN, a repeated member, nesting over 64, ...); its position is
                          not read either, so the other checks do not place it
Result "ok" when there is none. A FAIL ends with one line "verdict_code: <the first FAIL line's code>" (--json: the
member "verdict_code"; null on ok).

WHAT IT JUDGES: the export it is given. A stranger needs the operator's export or a relying party's held
records; an operator who hands over an old dump passes against nothing newer. A claim about the live
service waits for checkpoints. Lab profile, lab key: two records at one position prove that the
holder of that key signed two histories.

WHAT A PASS SAYS. Result "ok" ends, after the RESULT line, with one fixed sentence (PASS_LINE, the same text in every
Requisition verifier), and a LAB PASS then with one line "verdict_code: lab_dev_key" (a line "LAB PASS: ..." before the
RESULT line says why). The sentence says a pass shows the bytes were signed under the key supplied, and it is not permission to act.
Before the RESULT line, each export row whose signed bytes carry a deadline is reported as what the record says, for
two kinds of record and no other: a decision that allowed (the signed verdict is "allow"; its deadline is the signed
metadata's exec_not_after, or not_after when that is absent), "sequence N: This decision allowed execution until
<time>.", and a statement (a statement record with no signed verdict, and exp; its deadline is exp), "sequence N:
This statement was valid until <time>.", each followed by "sequence N: No time was compared." A record with no signed
verdict and no exp, such as a caller grant, and a record of another kind that signs exp, have no window. With --at TIME (one instant, YYYY-MM-DDTHH:MM:SSZ; any other value is a usage error,
exit 2) the second line says instead whether that record's window was open at that instant: from its start (a
decision's decided_at, a statement's nbf) up to, and not at, the deadline, by comparing the signed text; a record that
signs no start has only its end compared, and the line says so. No exit and no result depends on a time: an expired
decision is still a valid record. A FAIL prints neither the sentence nor these lines. --json carries them as fixed
members: "notice" (the sentence when the result is ok, else null), "at" (the time given, else null) and "windows" (one
{"sequence", "receipt_hash", "lines"} per export row that has lines; empty on a FAIL).
tests/vectors/pass_lines_vectors.v1.json holds the rows of the rule.

EXIT: 0 ok, every key that verified a record or a co-signature a lab KMS key (signer kms); 8 ok under a key that is not
(a LAB PASS, "verdict_code: lab_dev_key"); 1 FAIL; 2 usage, an unreadable input (one over 1,048,576 bytes included: every input file is read
within that bound), or a scope that is not an account chain. A usage error that names the form of the key file ends with
"verdict_code: key_algorithm_unknown"; other usage errors carry no code (the conformance corpus's one code table).
Standard library and the two pinned vendored files only (ECDSA P-384 for a record of version 1: a copy of the kit
verifier's arithmetic, below).
"""

import argparse
import base64
import binascii
import csv
import hashlib
import io
import json
import os
import re
import sys
import time
import types

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2
# a result "ok" under a key that is not a lab KMS key: a lab pass, a status of its own that no refusal shares
EXIT_LAB_PASS = 8
# ONE DEFAULT ACCEPT SET: the signers accepted when the relying party names none (--accept-signer)
DEFAULT_ACCEPT_SIGNERS = frozenset({"kms"})
KMS_SIGNER = "kms"
ENVELOPE = ("signature", "key_id", "signed_payload", "receipt_hash")
ACCOUNT_SCOPE = re.compile(r"\Arequisition-lab:account:[A-Za-z0-9-]{1,64}\Z")
VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor")
MLDSA_PATH = os.path.join(VENDOR, "mldsa.py")
MLDSA_SHA256 = "0e8885d01ed76919f3152caa160f90949c03efc6a3748865aaf4beb2737c7a4a"
ED25519_PATH = os.path.join(VENDOR, "ed25519_rfc8032.py")
ED25519_SHA256 = "cef4cb15f0f6f2b820c4cb06a3df6abd35352adcbaf26c93e836a928403a096e"
MLDSA87_PUBLIC_BYTES, MLDSA87_SIGNATURE_BYTES = 2592, 4627


class Usage(Exception):
    """A usage error: nothing about any record was judged. ``code`` is set only where the error names the form of an
    input that was read (the conformance corpus's one code table: key_algorithm_unknown); it then ends the answer."""

    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


# THE READING BOUND of every input file (the key file, the export, a held file): the reading rule's 1,048,576 bytes,
# as every other verifier of these records reads its inputs. A file over it is not read (usage).
MAX_INPUT_BYTES = 1048576


def read_input(path):
    """The text of an input file, read only within the bound and only as UTF-8; otherwise usage."""
    with open(path, "rb") as handle:
        data = handle.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise Usage("%s: over %d bytes, the reading bound of an input file; not read" % (path, MAX_INPUT_BYTES))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Usage("%s: not UTF-8 (%s)" % (path, error)) from None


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


# --- ED25519 KEY MATERIAL: one text in keys.py, verify_chain.py, bin/lab-verify and Requisition's log checker ---
# edwards25519 (RFC 8032 section 5.1): p, the prime group order L, d, and sqrt(-1) = 2^((p-1)/4)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1)


def _decode_canonical_point(raw: bytes) -> tuple[int, int] | None:
    """RFC 8032 section 5.1.3, strictly: None for y >= p (step 1), no square root (step 3), or x = 0 with
    the sign bit set (step 4)."""
    if len(raw) != 32:
        return None
    n = int.from_bytes(raw, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _P) % _P  # d is not a square, so d*y^2 + 1 is never 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    if x == 0 and sign:  # x = 0 only for y = 1 or p-1, both small order: kept for RFC 8032 conformance
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y


def _add(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    """a + b by the complete twisted Edwards addition law (a = -1; RFC 8032 section 5.1.4, affine); also the doubling."""
    (x1, y1), (x2, y2) = a, b
    t = _D * x1 * x2 * y1 * y2 % _P
    return (x1 * y2 + x2 * y1) * pow(1 + t, -1, _P) % _P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, _P) % _P


def _multiply(point: tuple[int, int], n: int) -> tuple[int, int]:
    result = _IDENTITY
    while n:
        if n & 1:
            result = _add(result, point)
        point = _add(point, point)
        n >>= 1
    return result


def ed25519_key_acceptable(raw: bytes) -> bool:
    """A canonical encoding (RFC 8032 5.1.3, strict) of a point of the PRIME-ORDER subgroup other than the identity:
    [L]P is the identity. That refuses the eight small-order points, every non-canonical encoding AND every mixed-order
    point (a prime-order point plus a torsion point), on which verifiers that reduce h mod L (OpenSSL) and verifiers that
    do not (verify_receipt.py) answer differently for the same signature. An honest key a*B is always prime order."""
    point = _decode_canonical_point(raw) if isinstance(raw, (bytes, bytearray)) else None
    return point is not None and point != _IDENTITY and _multiply(point, _L) == _IDENTITY


def ed25519_signature_canonical(signature: bytes) -> bool:
    """64 bytes, R a canonical point encoding (the same strict decode as a key) and S < L. Every verifier in this
    repository refuses a signature that fails this rule. The Python verifier of the published receipt-verification
    release r4 (verify_receipt.py) predates the rule (2026-11-13) and accepts a non-canonical R."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    return _decode_canonical_point(bytes(signature[:32])) is not None and int.from_bytes(signature[32:], "little") < _L


# --- the pinned vendored verifiers ---------------------------------------------------------------


def load_pinned(path, pinned, name):
    """Load a vendored file by path (python -I does not put this directory on sys.path), refusing it
    unless its bytes hash to the pinned SHA-256."""
    with open(path, "rb") as handle:
        source = handle.read()
    if hashlib.sha256(source).hexdigest() != pinned:
        raise Usage("%s is not the pinned file (sha256 %s)" % (os.path.relpath(path), pinned))
    module = types.ModuleType(name)
    module.__file__ = path
    sys.modules[name] = module  # dataclasses look the module up while the class is built
    exec(compile(source, path, "exec"), module.__dict__)
    return module


class Verifiers:
    def __init__(self, registry, accept_signers=None, registry_v1=None, floor=None, instant=None):
        self.registry = registry
        self.accept_signers = accept_signers
        # RECORD VERSION 1: its key file (--registry-v1), the relying party's floor (--floor) and the instant of
        # verification (--at, else this machine's clock read once), as the kit's verifier of version 1 takes them
        self.registry_v1, self.floor, self.instant = registry_v1, floor, instant
        # of every signature that verified: the record's signed signer and every key file entry that holds the key
        # (a lab pass unless each says kms)
        self.verified_by = []
        self._ed = None
        self._ml = None

    @property
    def ed(self):
        if self._ed is None:
            self._ed = load_pinned(ED25519_PATH, ED25519_SHA256, "requisition_vendored_ed25519")
        return self._ed

    @property
    def ml(self):
        if self._ml is None:
            self._ml = load_pinned(MLDSA_PATH, MLDSA_SHA256, "requisition_vendored_mldsa")
        return self._ml

    def entries_named(self, key_id):
        entries = self.registry.get("entries") if isinstance(self.registry, dict) else None
        return [e for e in entries if isinstance(e, dict) and e.get("key_id") == key_id] if isinstance(entries, list) else []

    def entry(self, key_id):
        found = self.entries_named(key_id)
        return found[0] if len(found) == 1 else None

    def other_entry_fault(self, entry):
        """THE KEY FILE IS ONE TRUST ROOT: None when every entry of the key file but ``entry`` passes its own form, else
        which one fails and how."""
        entries = self.registry.get("entries") if isinstance(self.registry, dict) else None
        for index, other in enumerate(entries if isinstance(entries, list) else []):
            fault = None if other is entry else entry_form_fault(other)
            if fault is not None:
                return "entry %d %s" % (index, fault)
        return None

    def same_key(self, entry):
        """The entry and every other entry of the key file that holds its public key and hashes to its own fingerprint
        (each other entry passed its own form: other_entry_fault)."""
        def raw_of(item):
            raw = _b64(item.get("public_key"))
            return raw if raw is not None and hashlib.sha256(raw).hexdigest() == item.get("public_key_fingerprint") else None

        mine = raw_of(entry)
        entries = self.registry.get("entries") if isinstance(self.registry, dict) else None
        others = [e for e in entries if isinstance(e, dict) and e is not entry and mine is not None
                  and raw_of(e) == mine] if isinstance(entries, list) else []
        return [entry] + others

    def check(self, envelope):
        """(ok, algorithm, why): the envelope's own hash, key entry and signature."""
        ok, algorithm, why, _code = self.check_ex(envelope)
        return ok, algorithm, why

    def check_ex(self, envelope):
        """(ok, algorithm, why, code): code is the KEY RULE's reason when the key (not the record) is refused."""
        if hashlib.sha256(envelope["signed_payload"].encode("utf-8")).hexdigest() != envelope["receipt_hash"]:
            return False, None, "receipt_hash is not the SHA-256 of signed_payload", None
        named = self.entries_named(envelope["key_id"])
        if len(named) > 1:
            return False, None, "key %r is named %d times in the key file: a registry fault, not a bad signature" % (
                envelope["key_id"], len(named)), "registry_duplicate_key"
        if not named:
            return False, None, "key %r is not in the key file" % envelope["key_id"], None
        entry = named[0]
        # THE KEY FILE IS ONE TRUST ROOT: every other entry passes its own form, or the key file is not used
        fault = self.other_entry_fault(entry)
        if fault is not None:
            return False, None, "the key file's %s: the key file is one trust root, refused as a whole" % fault, \
                "key_file_malformed"
        # ONE PUBLIC KEY, ONE STANDING: every entry of the key file that holds this entry's public key (and hashes to
        # its own fingerprint) is judged by the rule, and the strictest answer is the key's (key_standing_of_entries)
        reason = key_standing_of_entries(self.same_key(entry), self._occurred_at(envelope), self.accept_signers)
        if reason is not None:
            return False, None, "key %r is refused by the key rule: %s (status %r, signer %r)" % (
                envelope["key_id"], reason, entry.get("status"), entry.get("signer")), reason
        raw = _b64(entry.get("public_key"))
        if raw is None or hashlib.sha256(raw).hexdigest() != entry.get("public_key_fingerprint"):
            return (False, None, "key %r: public_key does not hash to its fingerprint" % envelope["key_id"],
                    "key_fingerprint_mismatch")
        signature = _b64(envelope["signature"])
        message = envelope["signed_payload"].encode("utf-8")
        algorithm = entry.get("algorithm")
        if algorithm in ("ed25519", "mldsa87") and (
                signature is None or len(signature) != (64 if algorithm == "ed25519" else MLDSA87_SIGNATURE_BYTES)):
            # no canonical bytes, or not the algorithm's length (the canonical base64 rule): malformed, judged before any curve
            return False, algorithm, "the %s signature has no canonical base64 bytes of its length" % algorithm, \
                "signature_malformed"
        if algorithm == "ed25519":
            if not ed25519_key_acceptable(raw):
                return False, algorithm, "key %r is not a canonical prime-order Ed25519 public key" % envelope["key_id"], "key_not_prime_order"
            ok = (signature is not None and ed25519_signature_canonical(signature)
                  and self.ed.ed25519_verify(signature, message, raw))
        elif algorithm == "mldsa87":
            ok = signature is not None and len(raw) == MLDSA87_PUBLIC_BYTES and len(signature) == MLDSA87_SIGNATURE_BYTES
            if ok:
                try:
                    self.ml.VerificationKey(raw, parameters=self.ml.ParameterSet.ML_DSA_87).verify(signature, message)
                except (self.ml.VerificationError, ValueError):
                    ok = False
        else:
            return False, algorithm, "key %r: algorithm %r is neither ed25519 nor mldsa87" % (envelope["key_id"], algorithm), None
        if ok:
            self.verified_by.append((self._signed_signer(envelope), self.same_key(entry)))
        return bool(ok), algorithm, None if ok else "the %s signature does not verify under %s" % (algorithm, envelope["key_id"]), None

    @staticmethod
    def _signed_signer(envelope):
        """The signed metadata.signer of the bytes this envelope signs (a co-signature signs the record's own), or
        None when they carry none."""
        try:
            signed = _json(envelope["signed_payload"])
        except ValueError:
            return None
        metadata = signed.get("metadata") if isinstance(signed, dict) else None
        return metadata.get("signer") if isinstance(metadata, dict) else None

    @staticmethod
    def _occurred_at(envelope):
        try:
            signed = _json(envelope["signed_payload"])
        except ValueError:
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


KEY_BYTES = {"ed25519": 32, "mldsa87": MLDSA87_PUBLIC_BYTES}


def entry_form_fault(item):
    """None when a key file entry passes its own form, else what fails, in words (the receipt verifiers' and
    bin/lab-verify's entry_form_fault, the same rule)."""
    if not isinstance(item, dict):
        return "is not an object"
    if not isinstance(item.get("key_id"), str):
        return "has no key_id that is text"
    raw = _b64(item.get("public_key"))
    if raw is None or len(raw) != KEY_BYTES.get(item.get("algorithm"), -1):
        return "has no public_key that is canonical base64 of its algorithm's length"
    if item.get("public_key_fingerprint") != hashlib.sha256(raw).hexdigest():
        return "does not hash to its own public_key_fingerprint"
    if not _is_instant(item.get("valid_from")):
        return "has no usable valid_from"
    if item.get("valid_to") is not None and not _is_instant(item.get("valid_to")):
        return "has an unreadable valid_to"
    return None


def pq_pinned(registry):
    """True when the pinned key file holds an object entry whose algorithm is mldsa87 (PQ-EXPECT step 2)."""
    entries = registry.get("entries") if isinstance(registry, dict) else None
    return isinstance(entries, list) and any(isinstance(e, dict) and e.get("algorithm") == "mldsa87" for e in entries)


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


# --- reading inputs ------------------------------------------------------------------------------


def _no_dupes(pairs):
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError("duplicate member %r" % k)
        seen[k] = v
    return seen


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


def _json(text):
    return loads_strict(text)


def _is_envelope(obj):
    return isinstance(obj, dict) and all(isinstance(obj.get(k), str) for k in ENVELOPE)


def _carried(envelope):
    """The member "cosignature" beside a record's four fields: the co-signature (its four fields) when it is a four-field
    envelope, else None (a member that is not one is no co-signature, as every reader of these records reads it)."""
    cos = envelope.get("cosignature")
    return {k: cos[k] for k in ENVELOPE} if _is_envelope(cos) else None


def _is_v1(obj):
    """A record of version 1: an object with a member signatures (the kit's verifier dispatches the same way)."""
    return isinstance(obj, dict) and "signatures" in obj


def _row_v1(envelope, beside=None):
    """A record of version 1 as a row: the record as given (every member: the judge reads the envelope whole, a member
    signature or key_id of version 0 beside it included), the members it displays beside its envelope, and whether a
    co-signature rides with it (none does: a record of version 1 carries its lines in itself)."""
    return {"record": envelope, "cosignature": None, "v1": True,
            "displayed": {k: v for k, v in envelope.items() if k not in V1_ENVELOPE + V1_V0_MEMBERS + ("cosignature",)},
            "cosignature_beside": "cosignature" in envelope or (beside is not None and "cosignature" in beside)}


def _row(obj):
    """A row/record form -> {"record", "cosignature", "displayed"} or None. "displayed" holds the record's members
    beside its four envelope fields, as the export displays them (DISPLAY-EVERY-PATH: each is compared below).
    ONE RECORD, ONE ANSWER: a co-signature beside the four fields of the record's own envelope (a bare row, or the
    envelope a wrapped row holds) is the row's co-signature, as one beside a wrapped record is (judged in Item._pq);
    a member there that is not a four-field envelope is none. A co-signature inside the wrapped envelope and a
    different one beside the wrapper are two: the row carries "cosignature_conflict" and is refused (never one of
    them judged in silence); the same bytes in both are one."""
    if _is_v1(obj):
        return _row_v1(obj)
    if _is_envelope(obj):
        return {"record": {k: obj[k] for k in ENVELOPE}, "cosignature": _carried(obj), "displayed": _displayed(obj)}
    if isinstance(obj, dict):
        for name in ("record", "statement", "decision"):
            if _is_v1(obj.get(name)):
                return _row_v1(obj[name], obj)
            if _is_envelope(obj.get(name)):
                inside, beside = _carried(obj[name]), _carried(obj)
                row = {"record": {k: obj[name][k] for k in ENVELOPE}, "cosignature": beside or inside,
                       "displayed": _displayed(obj[name])}
                if inside is not None and beside is not None and inside != beside:
                    row["cosignature_conflict"] = True
                return row
    return None


# DISPLAY-EVERY-PATH (the rule of every record checker: verify_receipt.py's `tagged`, requisition_aws/gate.py's
# `_tagged`): a member the record displays beside its envelope that the signed bytes also carry must equal the signed
# member by type and value, else displayed_field_mismatch (the signature is not judged a pass for a record that shows
# another value than it signs). public_key is ignored by name; a displayed member the signed bytes do not carry is no
# claim about them. The export CSV form carries no displayed member: its other columns are lookup copies, not read.
DISPLAY_IGNORED = ("public_key",)


def _displayed(envelope):
    return {k: v for k, v in envelope.items() if k not in ENVELOPE}


def _tagged(value):
    """Type-tagged form, so equality never merges an int with a float or a bool with 1, and -0.0 is not 0.0."""
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, float):
        return ("float", value.hex())
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, list):
        return ("list", [_tagged(v) for v in value])
    if isinstance(value, dict):
        return ("object", sorted((k, _tagged(v)) for k, v in value.items()))
    return ("other", repr(value))


def displayed_contradiction(displayed, signed):
    """The first displayed member (in the record's order) whose value differs from the signed member of its name, or
    None."""
    for name, shown in displayed.items():
        if name in DISPLAY_IGNORED or name not in signed:
            continue
        if _tagged(shown) != _tagged(signed[name]):
            return name
    return None


def _rows_of(obj, where, allow_evidence):
    if isinstance(obj, dict) and "records" in obj and isinstance(obj["records"], list):
        obj = obj["records"]
    elif allow_evidence and isinstance(obj, dict) and isinstance(obj.get("evidence"), list):
        obj = obj["evidence"]
    items = obj if isinstance(obj, list) else [obj]
    rows = []
    for item in items:
        if (allow_evidence and isinstance(item, dict) and (_is_envelope(item.get("held")) or _is_v1(item.get("held")))
                and (_is_envelope(item.get("presented")) or _is_v1(item.get("presented")))):
            rows += [_row(item["held"]), _row(item["presented"])]
            continue
        row = _row(item)
        if row is None:
            raise Usage("%s: an item is not a signed record form" % where)
        rows.append(row)
    return rows


def read_export(path):
    text = read_input(path)
    if text.lstrip().startswith(("{", "[")):
        try:
            return _rows_of(_json(text), path, allow_evidence=False)
        except ValueError as error:
            raise Usage("%s: not JSON (%s)" % (path, error)) from None
    reader = csv.DictReader(io.StringIO(text, newline=""))  # newlines inside quoted payloads kept
    need = {"signature", "key_id", "signed_payload", "receipt_hash"}
    if reader.fieldnames is None or not need <= set(reader.fieldnames):
        raise Usage("%s: neither the JSON form nor the export CSV (header %s)" % (path, ",".join(sorted(need))))
    rows = []
    for line in reader:
        if line.get("signatures"):
            # a record of version 1: the column signatures holds its lines as JSON (bin/export_chain.sh); a column that
            # is not JSON is kept as its text, and the judge refuses it envelope_malformed (it accuses the row)
            try:
                lines = _json(line["signatures"])
            except ValueError:
                lines = line["signatures"]
            rows.append(_row_v1({"signed_payload": line["signed_payload"], "receipt_hash": line["receipt_hash"],
                                 "signatures": lines}))
            continue
        record = {k: line[k] for k in ENVELOPE}
        cos = None
        if line.get("cosignature"):
            cos = {"signature": line["cosignature"], "key_id": line.get("cosignature_key_id") or "",
                   "signed_payload": record["signed_payload"], "receipt_hash": record["receipt_hash"]}
        rows.append({"record": record, "cosignature": cos})
    return rows


def read_held(path):
    try:
        return _rows_of(_json(read_input(path)), path, allow_evidence=True)
    except ValueError as error:
        raise Usage("%s: not JSON (%s)" % (path, error)) from None


# --- RECORD VERSION 1: the kit's verifier of version 1 (verify_receipt.py's judge_v1, VERDICTS.md "Record version 1"),
# ported to answer (code, why) for one row in place of exiting; tests/test_verify_chain_v1.py holds every vector of
# tests/vectors/record_v1_reader_vectors.v1.json to that verifier's answers. Its order: the envelope and its receipt
# hash; the key file's entries; each line in the order of the envelope (a key_id that is the empty text or one the key
# file does not name: not looked at; named twice; an algorithm this file does not know; not its key's algorithm; a key
# of another algorithm than version 1's; an algorithm the floor does not name: not looked at; the key rule of version
# 1; the public key, its fingerprint and its form; every other entry of the key file read; the signature's form; the
# bound on the signed bytes; the signature); then the lines the floor requires. The first refusal is the row's code.

FLOORS = {"nss": ("mldsa87",), "commercial": ("mldsa87", "ecdsa_p384")}
V1_ALGORITHMS = ("mldsa87", "ecdsa_p384")
V1_KNOWN = V1_ALGORITHMS + ("ed25519",)
V1_LINE = ("key_id", "algorithm", "signature")
V1_V0_MEMBERS = ("signature", "key_id")
V1_ENVELOPE = ("signed_payload", "receipt_hash", "signatures")
V1_SIGNED_BYTES_BOUND = 4096
V1_KEY_RULE = ("key_algorithm_not_v1", "key_revoked", "key_status_unusable", "key_window_unreadable",
               "signed_instant_unreadable", "key_not_valid_at_signing", "key_verification_ended")
# the chain scope a record of version 1 signs (the record format, section 5): requisition:account:<id>, the account
# the lab's requisition-lab:account:<id> names in a record of version 0
ACCOUNT_SCOPE_V1 = re.compile(r"\Arequisition:account:[A-Za-z0-9-]{1,64}\Z")

# ECDSA P-384 (FIPS 186-5, SHA-384): a byte copy of the arithmetic of verify_receipt.py (the kit's verifier of version
# 1); tests/test_verify_chain_v1.py pins the two texts equal
P384_P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P384_G = (0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
          0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F)


def p384_public_key(raw):
    """(x, y) when `raw` is the 97 bytes 0x04 || X || Y of a point on P-384 with X and Y below p, else None."""
    if not isinstance(raw, bytes) or len(raw) != 97 or raw[0] != 4:
        return None
    x, y = int.from_bytes(raw[1:49], "big"), int.from_bytes(raw[49:], "big")
    if x >= P384_P or y >= P384_P or (y * y - (x * x * x - 3 * x + P384_B)) % P384_P != 0:
        return None
    return x, y


def p384_signature(raw):
    """(r, s) when `raw` is the 96 bytes r || s, big-endian, with 1 <= r, s <= n - 1, else None."""
    if not isinstance(raw, bytes) or len(raw) != 96:
        return None
    r, s = int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")
    if not (1 <= r < P384_N and 1 <= s < P384_N):
        return None
    return r, s


def _p384_double(point):
    x1, y1, z1 = point
    if z1 == 0 or y1 == 0:
        return (1, 1, 0)
    delta = z1 * z1 % P384_P
    gamma = y1 * y1 % P384_P
    beta = x1 * gamma % P384_P
    alpha = 3 * (x1 - delta) * (x1 + delta) % P384_P
    x3 = (alpha * alpha - 8 * beta) % P384_P
    z3 = ((y1 + z1) * (y1 + z1) - gamma - delta) % P384_P
    y3 = (alpha * (4 * beta - x3) - 8 * gamma * gamma) % P384_P
    return (x3, y3, z3)


def _p384_add(p1, p2):
    """p1 + p2 for any two points: either at infinity, equal (a doubling) or opposite (the point at infinity)."""
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1z1, z2z2 = z1 * z1 % P384_P, z2 * z2 % P384_P
    u1, u2 = x1 * z2z2 % P384_P, x2 * z1z1 % P384_P
    s1, s2 = y1 * z2 * z2z2 % P384_P, y2 * z1 * z1z1 % P384_P
    if u1 == u2:
        return _p384_double(p1) if s1 == s2 else (1, 1, 0)
    h, r = (u2 - u1) % P384_P, (s2 - s1) % P384_P
    hh = h * h % P384_P
    hhh = h * hh % P384_P
    v = u1 * hh % P384_P
    x3 = (r * r - hhh - 2 * v) % P384_P
    y3 = (r * (v - x3) - s1 * hhh) % P384_P
    return (x3, y3, h * z1 * z2 % P384_P)


def p384_verify(signature, message, public_key):
    """True when `signature` (r || s) is a valid ECDSA P-384 signature with SHA-384 over `message` under `public_key`
    (0x04 || X || Y); False for every other input, a form refused before the arithmetic among them (FIPS 186-5 section
    6.4.2: e = SHA-384(M) as an integer, w = s^-1 mod n, R = (e w mod n) G + (r w mod n) Q, valid when R is not the
    point at infinity and its x mod n is r)."""
    point, pair = p384_public_key(public_key), p384_signature(signature)
    if point is None or pair is None:
        return False
    r, s = pair
    e = int.from_bytes(hashlib.sha384(message).digest(), "big")
    w = pow(s, -1, P384_N)
    u1, u2 = e * w % P384_N, r * w % P384_N
    g, q = (P384_G[0], P384_G[1], 1), (point[0], point[1], 1)
    both = _p384_add(g, q)
    total = (1, 1, 0)
    for bit in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        total = _p384_double(total)
        pick = ((u1 >> bit) & 1, (u2 >> bit) & 1)
        if pick == (1, 1):
            total = _p384_add(total, both)
        elif pick == (1, 0):
            total = _p384_add(total, g)
        elif pick == (0, 1):
            total = _p384_add(total, q)
    x, _, z = total
    if z == 0:
        return False
    return x * pow(z * z % P384_P, -1, P384_P) % P384_P % P384_N == r


def _member(obj, name):
    return obj.get(name) if isinstance(obj, dict) else None


def _v1_instant_of(value):
    """The instant as text that compares in time order, or None when it is not one (the one accepted form, a real
    date and time: _is_instant)."""
    return value if _is_instant(value) else None


def v1_key_standing(entry, occurred, instant):
    """None when the entry lets its key sign the record at ``occurred`` and be verified at ``instant``, else the first
    refusal in V1_KEY_RULE's order (the kit's v1_key_standing). A member written as null and an absent one are alike."""
    if _member(entry, "algorithm") not in V1_ALGORITHMS:
        return "key_algorithm_not_v1"
    status, sign_until, verify_until = (_member(entry, "status"), _member(entry, "sign_until"),
                                        _member(entry, "verify_until"))
    if status in ("compromised", "revoked"):
        return "key_revoked"
    if status not in ("active", "retired") or (status == "retired" and sign_until is None):
        return "key_status_unusable"
    valid_from = _v1_instant_of(_member(entry, "valid_from"))
    signs_until = None if sign_until is None else _v1_instant_of(sign_until)
    verifies_until = None if verify_until is None else _v1_instant_of(verify_until)
    if (valid_from is None or (sign_until is not None and signs_until is None)
            or (verify_until is not None and verifies_until is None) or (verify_until is not None and sign_until is None)
            or (verifies_until is not None and verifies_until < signs_until)):
        return "key_window_unreadable"
    if occurred is None:
        return "signed_instant_unreadable"
    if occurred < valid_from or (signs_until is not None and occurred >= signs_until):
        return "key_not_valid_at_signing"
    if verifies_until is not None and instant >= verifies_until:
        return "key_verification_ended"
    return None


def v1_entry_form_fault(item):
    """None when a key file entry of version 1 is one this file reads, else what fails (the kit's v1_entry_form_fault):
    an object whose key_id (not the empty text), algorithm and public_key_fingerprint are text, whose public_key is
    canonical base64, whose fingerprint is the SHA-384 of those bytes, and, for an algorithm this file knows, whose key
    is that algorithm's raw form."""
    if not isinstance(item, dict):
        return "is not an object"
    if not all(isinstance(_member(item, name), str) for name in ("key_id", "algorithm", "public_key_fingerprint")):
        return "has no key_id, algorithm or public_key_fingerprint that is text"
    if _member(item, "key_id") == "":
        return "has a key_id that is the empty text, which names no key"
    raw = _b64(_member(item, "public_key"))
    if raw is None:
        return "has no public_key that is canonical base64"
    if _member(item, "public_key_fingerprint") != hashlib.sha384(raw).hexdigest():
        return "does not hash to its own public_key_fingerprint (the SHA-384 of its public_key, lower-case hex)"
    algorithm = _member(item, "algorithm")
    if ((algorithm == "mldsa87" and len(raw) != MLDSA87_PUBLIC_BYTES)
            or (algorithm == "ecdsa_p384" and p384_public_key(raw) is None)
            or (algorithm == "ed25519" and len(raw) != KEY_BYTES["ed25519"])):
        return "does not hold the raw form of an %s key" % algorithm
    return None


def judge_v1(record, registry, floor, instant, mldsa):
    """(None, lines) when the record of version 1 verifies under ``floor`` and the key file ``registry`` at ``instant``
    (text, the one accepted form), else (code, why): the first refusal, in the kit's order. ``mldsa`` is a callable that
    returns the pinned vendored mldsa module (loaded only when an ML-DSA-87 line is checked). The floor is known."""
    payload, receipt_hash, lines = (_member(record, "signed_payload"), _member(record, "receipt_hash"),
                                    _member(record, "signatures"))
    if (not isinstance(payload, str) or not isinstance(receipt_hash, str) or not isinstance(lines, list)
            or sorted(record) != sorted(V1_ENVELOPE)
            or not all(isinstance(line, dict) and sorted(line) == sorted(V1_LINE)
                       and all(isinstance(_member(line, n), str) for n in V1_LINE) for line in lines)
            or len({(_member(line, "key_id"), _member(line, "algorithm")) for line in lines}) != len(lines)):
        return "envelope_malformed", ("not an envelope of exactly signed_payload (text), receipt_hash (text) and "
                                      "signatures (a list of lines whose key_id, algorithm and signature are text): "
                                      "the envelope is closed, and a member beside the three (%s) is no part of the "
                                      "record" % (", ".join(sorted(repr(n)[:64] for n in record
                                                                   if n not in V1_ENVELOPE)[:8]) or "none"))
    signed_bytes = payload.encode("utf-8")
    if hashlib.sha384(signed_bytes).hexdigest() != receipt_hash:
        return "receipt_hash_mismatch", "the receipt_hash is not the SHA-384 of the signed bytes"
    entries = _member(registry, "entries")
    if not isinstance(entries, list):
        return "registry_missing_key", "the key file of version 1 carries no entries list"
    try:
        signed = _json(payload)
    except ValueError:
        signed = None
    occurred = _v1_instant_of(_member(signed, "occurred_at"))
    required, verified, report = FLOORS[floor], [], []
    for number, line in enumerate(lines, 1):
        key_id, algorithm = line["key_id"], line["algorithm"]
        shown = "line %d (key_id %s, %s)" % (number, repr(key_id)[:128], repr(algorithm)[:64])
        named = [e for e in entries if _member(e, "key_id") == key_id] if key_id != "" else []
        if not named:
            report.append("%s: not looked at" % shown)
            continue
        if len(named) > 1:
            return "registry_duplicate_key", "%s: the key file names its key_id %d times" % (shown, len(named))
        entry = named[0]
        if algorithm not in V1_KNOWN:
            return "line_algorithm_unknown", "%s names an algorithm this verifier does not know" % shown
        if algorithm != _member(entry, "algorithm"):
            return "line_algorithm_mismatch", "%s names an algorithm that is not its key's" % shown
        if algorithm not in V1_ALGORITHMS:
            return "key_algorithm_not_v1", "%s is under a key of an algorithm that signs no record of version 1" % shown
        if algorithm not in required:
            report.append("%s: not looked at: the floor %s rests on %s" % (shown, floor, " and ".join(required)))
            continue
        raw_key = _b64(_member(entry, "public_key"))
        group = [entry] + [e for e in entries if isinstance(e, dict) and e is not entry and raw_key is not None
                           and _b64(_member(e, "public_key")) == raw_key]
        reasons = [reason for reason in (v1_key_standing(e, occurred, instant) for e in group) if reason is not None]
        if reasons:
            reason = min(reasons, key=V1_KEY_RULE.index)
            return reason, "%s: the key rule of version 1 refuses its key (%s)" % (shown, reason)
        if raw_key is None:
            return "public_key_malformed", "%s: the key's public_key is not canonical base64" % shown
        if _member(entry, "public_key_fingerprint") != hashlib.sha384(raw_key).hexdigest():
            return "key_fingerprint_mismatch", "%s: the key's public_key does not hash to its fingerprint" % shown
        if (len(raw_key) != MLDSA87_PUBLIC_BYTES if algorithm == "mldsa87" else p384_public_key(raw_key) is None):
            return "public_key_malformed", "%s: the key's public_key is not the raw form of %s" % (shown, algorithm)
        for index, other in enumerate(entries):
            fault = None if other is entry else v1_entry_form_fault(other)
            if fault is not None:
                return "key_file_malformed", ("%s: the key file's entry %d %s: the key file is one trust root, refused "
                                              "as a whole" % (shown, index, fault))
        raw_signature = _b64(line["signature"])
        if raw_signature is None or (len(raw_signature) != MLDSA87_SIGNATURE_BYTES if algorithm == "mldsa87"
                                     else p384_signature(raw_signature) is None):
            return "signature_malformed", "%s: the signature is not the form of %s" % (shown, algorithm)
        if len(signed_bytes) > V1_SIGNED_BYTES_BOUND:
            return "signed_bytes_over_bound", "%s: the signed bytes are %d bytes; a record of version 1 signs at most " \
                "%d" % (shown, len(signed_bytes), V1_SIGNED_BYTES_BOUND)
        if algorithm == "mldsa87":
            module = mldsa()
            try:
                module.VerificationKey(raw_key, parameters=module.ParameterSet.ML_DSA_87).verify(raw_signature,
                                                                                                  signed_bytes)
                valid = True
            except (module.VerificationError, ValueError):
                valid = False
        else:
            valid = p384_verify(raw_signature, signed_bytes, raw_key)
        if not valid:
            return "signature_invalid", "%s: the signature does not check out against the key file's public key" % shown
        verified.append(algorithm)
        report.append("%s: VALID" % shown)
    missing = [name for name in required if name not in verified]
    if missing:
        return "required_line_missing", ("the floor %s requires a line that verifies for each of %s, and the record has "
                                         "none for %s" % (floor, ", ".join(required), ", ".join(missing)))
    return None, report


# --- the checks ----------------------------------------------------------------------------------


class Item:
    """One record as read: its position from the signed bytes, its checks."""

    def __init__(self, row, source, verifiers, expected):
        self.v1 = bool(row.get("v1"))
        if self.v1:
            self._init_v1(row, source, verifiers)
            return
        self.record, self.cosignature, self.source = row["record"], row["cosignature"], source
        self.cosignature_conflict = bool(row.get("cosignature_conflict"))
        self.hash = self.record["receipt_hash"]
        self.payload = self.record["signed_payload"]
        self.actual_hash = hashlib.sha256(self.payload.encode("utf-8")).hexdigest()
        self.scope = self.sequence = self.previous_hash = None
        self.signed = None
        self.unread = "not a JSON object"
        try:
            signed = _json(self.record["signed_payload"])
            if isinstance(signed, dict):
                self.signed = signed
                self.scope = signed.get("chain_scope") if isinstance(signed.get("chain_scope"), str) else None
                seq = signed.get("sequence")
                self.sequence = seq if isinstance(seq, int) and not isinstance(seq, bool) else None
                self.previous_hash = signed.get("previous_hash")
        except ValueError as error:
            self.unread = str(error)
        self.valid, self.algorithm, self.why, self.refusal = verifiers.check_ex(self.record)
        if self.refusal == "signature_malformed":
            self.refusal = None  # a record's own malformed signature is reported as signature_invalid, as before
        shown = displayed_contradiction(row.get("displayed") or {}, self.signed) if self.signed is not None else None
        if self.valid and shown is not None:
            self.valid, self.refusal = False, "displayed_field_mismatch"
            self.why = ("the record displays %r with another value than its signed bytes carry: a displayed member "
                        "for part of the record, and no signature stands behind it" % shown[:128])
        if self.valid and self.signed is not None and not isinstance(self.signed.get("metadata"), dict):
            self.valid, self.refusal = False, "signed_metadata_missing"
            self.why = "the signed bytes carry no metadata object"
        if self.valid and (self.scope is None or self.sequence is None):
            self.valid, self.why = False, "the signed payload carries no chain position"
        md = self.signed.get("metadata") if self.signed and isinstance(self.signed.get("metadata"), dict) else {}
        if self.valid and "key_id" in md and md["key_id"] != self.record["key_id"]:
            # the key_id is outside the signed bytes; where the metadata signs one, it is the record's (key_id_mismatch)
            self.valid, self.refusal = False, "key_id_mismatch"
            self.why = "the signed metadata key_id is not the envelope's key_id"
        self.cosign = md.get("cosign") if isinstance(md.get("cosign"), dict) else None
        self.agent_tool = self.cosign is not None
        # PQ-EXPECT step 5: the records the expectation applies to are those that bind an act
        self.binds_act = ("act_hash" in md or self.cosign is not None
                          or (self.signed is not None and self.signed.get("subject_type") == "effector"))
        self.pq_code = "pq_missing"
        self.pq, self.pq_why = self._pq(verifiers, expected) if self.valid else (None, None)

    def _init_v1(self, row, source, verifiers):
        """A record of version 1: judged as the kit's verifier of version 1 judges it (judge_v1) under the key file of
        version 1 and the floor; then the checks of this file every row meets (DISPLAY-EVERY-PATH, a metadata object,
        a chain position). Its post-quantum expectation is the floor's ML-DSA-87 line; no co-signature rides with it."""
        self.record, self.cosignature, self.source = row["record"], None, source
        self.cosignature_conflict = False
        payload = self.record.get("signed_payload")
        self.payload = payload if isinstance(payload, str) else None
        self.hash = self.record.get("receipt_hash")
        self.actual_hash = None if self.payload is None else hashlib.sha384(self.payload.encode("utf-8")).hexdigest()
        self.scope = self.sequence = self.previous_hash = self.signed = None
        self.unread = "not a JSON object"
        if self.payload is not None:
            try:
                signed = _json(self.payload)
                if isinstance(signed, dict):
                    self.signed = signed
                    self.scope = signed.get("chain_scope") if isinstance(signed.get("chain_scope"), str) else None
                    seq = signed.get("sequence")
                    self.sequence = seq if isinstance(seq, int) and not isinstance(seq, bool) else None
                    self.previous_hash = signed.get("previous_hash")
            except ValueError as error:
                self.unread = str(error)
        self.algorithm, self.agent_tool, self.cosign, self.binds_act = None, False, None, False
        # an export row's member cosignature is the export's, not the record's: the record is judged without it (its
        # envelope is closed to every other member), and a co-signature riding with it is refused below by its own code
        judged = {k: v for k, v in self.record.items() if k != "cosignature"}
        self.refusal, why = judge_v1(judged, verifiers.registry_v1, verifiers.floor, verifiers.instant,
                                     lambda: verifiers.ml)
        self.valid = self.refusal is None
        self.why = None if self.valid else why
        if self.valid and row.get("cosignature_beside"):
            self.valid, self.refusal = False, "cosignature_invalid"
            self.why = ("a co-signature rides with a record of version 1, which carries its signature lines in itself: "
                        "it is not dropped in silence")
        shown = displayed_contradiction(row.get("displayed") or {}, self.signed) if self.signed is not None else None
        if self.valid and shown is not None:
            self.valid, self.refusal = False, "displayed_field_mismatch"
            self.why = ("the record displays %r with another value than its signed bytes carry: a displayed member "
                        "for part of the record, and no signature stands behind it" % shown[:128])
        if self.valid and self.signed is not None and not isinstance(self.signed.get("metadata"), dict):
            self.valid, self.refusal = False, "signed_metadata_missing"
            self.why = "the signed bytes carry no metadata object"
        if self.valid and (self.scope is None or self.sequence is None):
            self.valid, self.why = False, "the signed payload carries no chain position"
        # THE FAMILY and THE AUTHORITY GROUP (RECORD VERSION 1, the module docstring), as every reader of one holds them
        if self.valid:
            fault = v1_family_fault(self.signed, self.signed["metadata"])
            if fault is not None:
                self.valid, self.refusal, self.why = False, "lab_record_family_unsupported", fault
        if self.valid:
            fault = v1_authority_fault(self.signed, self.signed["metadata"])
            if fault is not None:
                self.valid, self.refusal = False, "lab_authority_group_inconsistent"
                self.why = "the record of version 1 does not hold to the authority group of the record format: %s" % fault
        self.pq_code = "pq_missing"
        self.pq, self.pq_why = (True, None) if self.valid else (None, None)

    def link_of(self, previous):
        """The previous_hash this row must sign for ``previous``, the row before it: a record of version 1 links by the
        SHA-384 of the previous row's signed bytes, whatever that row's version (the record format, N-3.17); a record
        of version 0 by the SHA-256 of them."""
        if previous.payload is None:
            return None
        digest = hashlib.sha384 if self.v1 else hashlib.sha256
        return digest(previous.payload.encode("utf-8")).hexdigest()

    def _pq(self, verifiers, expected):
        if self.cosignature_conflict:
            self.pq_code = "cosignature_invalid"
            return False, ("two co-signatures ride with the record, one inside its envelope and another beside it: "
                           "which one is meant is not read")
        if self.cosignature is not None:
            # A CO-SIGNATURE BESIDE THE RECORD IS JUDGED, whatever is expected and whatever the record's own algorithm:
            # one the signed bytes do not announce (cosign.status signed, naming its key) is refused as the gate and
            # bin/verify_offline.py refuse it, never dropped in silence
            status = self.cosign.get("status") if self.cosign is not None else None
            if status != "signed":
                self.pq_code = "cosignature_invalid"
                return False, ("a co-signature is beside the record and its signed bytes do not announce one (signed "
                               "cosign.status %r)" % (status,))
            return self._cosignature(verifiers)
        if self.algorithm == "mldsa87":
            return True, None
        if not self.binds_act:
            return None, "Ed25519 only (not a record that binds an act)" if expected else None
        status = self.cosign.get("status") if self.cosign is not None else None
        if status != "signed":
            if not expected:
                return None, None
            return False, "the signed cosign.status is %r: Ed25519 only" % status
        if self.cosignature is None:
            self.pq_code = "cosignature_stripped"
            return False, "the signed cosign.status is 'signed' but no co-signature came with the record (stripped)"
        return self._cosignature(verifiers)

    def _cosignature(self, verifiers):
        """The co-signature beside a record whose signed cosign.status is signed: (True, None) when it covers the
        record's bytes, carries the signed cosign.key_id and verifies under that mldsa87 key; else (False, why), with
        pq_code cosignature_invalid or cosignature_malformed."""
        cos = self.cosignature
        self.pq_code = "cosignature_invalid"
        if cos["signed_payload"] != self.record["signed_payload"] or cos["receipt_hash"] != self.record["receipt_hash"]:
            return False, "the co-signature does not cover the record's own bytes"
        if cos["key_id"] != self.cosign.get("key_id"):
            return False, "the co-signature's key_id is not the signed cosign.key_id"
        ok, algorithm, why, code = verifiers.check_ex(cos)
        if not ok or algorithm != "mldsa87":
            if code == "signature_malformed":
                self.pq_code = "cosignature_malformed"
            return False, why or "the co-signature's key is not an mldsa87 key"
        self.pq_code = "pq_missing"
        return True, None

    def brief(self):
        return {**self.record, **({"cosignature": self.cosignature} if self.cosignature else {}),
                "source": self.source}


class Report:
    def __init__(self):
        self.failures = []
        self.notes = []
        self._pairs = set()

    def fail(self, code, sequence, detail, items):
        self.failures.append({"code": code, "sequence": sequence, "detail": detail,
                              "records": [i.brief() for i in items]})

    def equivocation(self, sequence, a, b, where):
        key = frozenset((a.hash, b.hash))
        if key in self._pairs:
            return
        self._pairs.add(key)
        self.fail("equivocation", sequence, "two valid records signed at sequence %d (%s): the signer signed two "
                  "histories" % (sequence, where), [a, b])


def account_of(item):
    """The account a row's signed chain scope names, when that scope is an account chain of the row's version (a record
    of version 0: requisition-lab:account:<id>; of version 1: requisition:account:<id>), else None."""
    pattern = ACCOUNT_SCOPE_V1 if item.v1 else ACCOUNT_SCOPE
    return item.scope.rsplit(":", 1)[1] if isinstance(item.scope, str) and pattern.match(item.scope) else None


SEAT_APPROVAL_KIND = "requisition.approval.v1"
SEAT_ENROLMENT_KINDS = ("requisition.passkey_enrolment.v1", "requisition.lab.passkey_enrolment.v0")
# the seats each approval_rule requires (the record format's consistency table)
SEAT_COUNT = {"record_only": 0, "self_authorized": 1, "one_approver": 1, "two_person": 2}

# THE FAMILY of a record of version 1 (RECORD VERSION 1, the module docstring): the record kinds of version 1 the
# issuing system's record format table names (a closed list), the schema and the profile every one signs
V1_KINDS = (
    "requisition.act_type.v1",
    "requisition.approval.v1",
    "requisition.authenticator_allow_list.v1",
    "requisition.caller_grant.v1",
    "requisition.decision.v1",
    "requisition.log.key_transition.v1",
    "requisition.outcome.v1",
    "requisition.passkey_enrolment.v1",
    "requisition.refusal.v1",
    "requisition.statement.v1",
    "requisition.use.v1",
    "requisition.window_rule.v1",
)
V1_SCHEMA = "requisition.receipt.v1"
V1_PROFILE = "production"

# THE AUTHORITY GROUP of a record of version 1 (RECORD VERSION 1, the module docstring): the record format's consistency
# table, as lab-verify holds it (tests/test_record_v1_readers.py runs this rule and lab-verify's over one bank of
# groups, whose answers the issuing system gave)
V1_AUTHORITY_KINDS = ("requisition.statement.v1", "requisition.decision.v1")
# the verdicts each kind signs: a decision allow or deny, the window ledger's refusal refuse, no other kind one
V1_VERDICTS = {"requisition.decision.v1": ("allow", "deny"), "requisition.refusal.v1": ("refuse",)}
V1_GROUP = ("approval_rule", "authority_basis", "requester", "sanctioners", "approval_records",
            "approver_authenticators", "hands")
V1_RULE_HANDS = {
    "record_only": "no-person",
    "self_authorized": "one-person",
    "one_approver": "one-person",
    "two_person": "two-account, two-passkey",
}
V1_BASIS_KINDS = ("given", "assumed", "observation")
V1_PRINCIPAL_TYPES = ("human", "service", "device", "agent", "workload")
V1_AUTHENTICATOR_CLASSES = ("fips_attested", "attested", "unattested")


def _v1_id(value):
    """A lower-case UUID (8-4-4-4-12 hex)."""
    return (isinstance(value, str) and len(value) == 36
            and all((c == "-") if i in (8, 13, 18, 23) else (c in "0123456789abcdef") for i, c in enumerate(value)))


def _v1_hash(value):
    """A receipt hash of version 1: 96 lower-case hex (SHA-384)."""
    return isinstance(value, str) and len(value) == 96 and all(c in "0123456789abcdef" for c in value)


def _v1_ref(value):
    """An authority_basis ref: 1 to 128 printable ASCII characters."""
    return isinstance(value, str) and 1 <= len(value) <= 128 and all(" " <= c <= "~" for c in value)


def v1_group_fault(group):
    """None when the authority group in ``group`` (a dict holding its members) meets the consistency table, else what
    does not."""
    rule, basis, requester = group.get("approval_rule"), group.get("authority_basis"), group.get("requester")
    seats, records, classes = group.get("sanctioners"), group.get("approval_records"), \
        group.get("approver_authenticators")
    hands = group.get("hands")
    if not (isinstance(rule, str) and rule in V1_RULE_HANDS and isinstance(hands, str) and V1_RULE_HANDS[rule] == hands):
        return "its hands %r is not the hands its approval_rule %r requires" % (str(hands)[:64], str(rule)[:64])
    if not (isinstance(basis, dict) and sorted(basis) == ["kind", "ref"] and basis["kind"] in V1_BASIS_KINDS
            and _v1_ref(basis["ref"])):
        return "its authority_basis is not {kind, ref} of a known kind"
    if not (isinstance(requester, dict) and sorted(requester) == ["id", "type", "user_id"]
            and requester["type"] in V1_PRINCIPAL_TYPES and isinstance(requester["id"], str) and requester["id"] != ""
            and (requester["user_id"] is None or _v1_id(requester["user_id"]))):
        return "its requester is not {type, id, user_id} of a known type"
    if not (isinstance(seats, list) and isinstance(records, list) and isinstance(classes, list)
            and len(records) == len(seats) and len(classes) == len(seats) and all(_v1_id(s) for s in seats)
            and all(_v1_hash(r) for r in records) and all(c in V1_AUTHENTICATOR_CLASSES for c in classes)):
        return ("its sanctioners, approval_records and approver_authenticators are not one entry per seat, each of its "
                "form")
    if len(set(records)) != len(records):
        return "two of its seats name one approval record"
    user = requester["user_id"]
    seated = isinstance(user, str) and user in seats
    given = basis["kind"] == "given" and _v1_id(basis["ref"])
    if rule == "record_only":
        held = seats == [] and basis["kind"] in ("assumed", "observation")
    elif rule == "self_authorized":
        held = requester["type"] == "human" and isinstance(user, str) and seats == [user] and basis["kind"] == "assumed"
    elif rule == "one_approver":
        held = len(seats) == 1 and given and not seated
    else:
        held = len(seats) == 2 and seats[0] != seats[1] and given and not seated
    if not held:
        return "its seats and basis are not what its approval_rule %r requires" % rule
    return None


def v1_authority_fault(signed, metadata):
    """THE AUTHORITY GROUP of a record of version 1 of the family: None when it holds, else what does not."""
    if "hands_evidence" in metadata:
        return "it carries hands_evidence, a member no record signs"
    kind, verdict = signed.get("receipt_type"), metadata.get("verdict")
    # a member verdict is signed by its kind only (V1_VERDICTS): a refusal or an outcome that signs "allow" is no allow
    verdicts = V1_VERDICTS.get(kind, ())
    if verdicts and verdict not in verdicts:
        return "a %s signs the verdict %s, and it signs %r" % (kind, " or ".join(verdicts), str(verdict)[:64])
    if not verdicts and "verdict" in metadata:
        return "a %s signs no verdict (a decision and a refusal do), and it signs %r" % (str(kind)[:64], str(verdict)[:64])
    authority = kind == V1_AUTHORITY_KINDS[0] or (kind == V1_AUTHORITY_KINDS[1] and verdict == "allow")
    present = [name for name in V1_GROUP if name in metadata]
    if not authority:
        return None if not present else (
            "an evidence record (a %s%s) signs no member of the authority group, and it signs %s"
            % (str(kind)[:64], " whose verdict is deny" if verdict == "deny" else "", ", ".join(present)))
    missing = [name for name in V1_GROUP if name not in metadata]
    if missing:
        return "an authority record carries the whole authority group, and it lacks %s" % ", ".join(missing)
    return v1_group_fault(metadata)


def v1_family_fault(signed, metadata):
    """THE FAMILY of a record of version 1: None when it is of the family, else what is not."""
    if (signed.get("schema_version") != V1_SCHEMA or signed.get("receipt_type") not in V1_KINDS
            or metadata.get("profile") != V1_PROFILE):
        return ("the record of version 1 is of a family this release does not read (signed schema_version %r, "
                "receipt_type %r, profile %r): this release does not read it, so its chain is not ok"
                % (str(signed.get("schema_version"))[:64], str(signed.get("receipt_type"))[:128],
                   str(metadata.get("profile"))[:64]))
    return None


def _metadata(item):
    md = _member(item.signed, "metadata")
    return md if isinstance(md, dict) else {}


def seat_fault(item, placed):
    """THE SEATS OF A RECORD OF VERSION 1 (the module docstring) for one valid row of version 1: None when every seat its
    signed metadata.approval_records names holds, else (code, detail, the rows named) for the first that does not.
    `placed` is the chain's rows; only valid ones before the row (by signed sequence) are read."""
    records = _metadata(item).get("approval_records")
    if records is None:
        return None
    if not isinstance(records, list):
        return ("seat_record_absent", "the record at sequence %s signs approval_records that is not a list"
                % item.sequence, [])
    rule = _metadata(item).get("approval_rule")
    wanted = SEAT_COUNT.get(rule) if isinstance(rule, str) else None
    if wanted != len(records):
        return ("seat_record_absent", "the record at sequence %s names %d seat(s), and its signed approval_rule %r "
                "requires %s" % (item.sequence, len(records), str(rule)[:64],
                                 "a known number" if wanted is None else wanted), [])
    if len(set(map(json.dumps, records))) != len(records):
        return ("seat_record_shared", "two seats of the record at sequence %s name one approval" % item.sequence, [])
    before = lambda at: [i for i in placed if i.valid and i.sequence is not None and i.sequence < at]
    held = []
    for index, named in enumerate(records, 1):
        approval = next((i for i in before(item.sequence) if i.hash == named), None)
        if approval is None:
            return ("seat_record_absent", "seat %d of the record at sequence %s names %s, which this chain does not "
                    "hold before it" % (index, item.sequence, str(named)[:16] + "..."), [])
        if not approval.v1:
            return ("seat_record_version_0", "seat %d of the record at sequence %s names the record of version 0 at "
                    "sequence %s: a record of version 0 never counts as a seat of version 1"
                    % (index, item.sequence, approval.sequence), [approval])
        if _member(approval.signed, "receipt_type") != SEAT_APPROVAL_KIND:
            return ("seat_record_absent", "seat %d of the record at sequence %s names the record at sequence %s, which "
                    "is not an approval of version 1" % (index, item.sequence, approval.sequence), [approval])
        md = _metadata(approval)
        passkey = _member(md.get("credential"), "passkey_record_id")
        key = (_member(md.get("credential"), "public_key_sha256"),
               _member(md.get("approval_context"), "credential_id_sha256"))
        enrolments = [i for i in before(approval.sequence)
                      if _member(i.signed, "receipt_type") in SEAT_ENROLMENT_KINDS
                      and passkey is not None and _member(i.signed, "subject_id") == passkey
                      and (_metadata(i).get("public_key_sha256"), _metadata(i).get("credential_id_sha256")) == key]
        if any(i.v1 for i in enrolments):
            principal = _member(md.get("approval_context"), "principal_id")
            for other_index, other, other_passkey, other_key, other_principal in held:
                if (passkey == other_passkey or key[0] == other_key[0] or key[1] == other_key[1]
                        or (principal is not None and principal == other_principal)):
                    return ("seat_record_shared", "seats %d and %d of the record at sequence %s are the approvals at "
                            "sequences %s and %s, which rest on one key or are given by one approver: two seats are "
                            "two keys of two approvers" % (other_index, index, item.sequence, other.sequence,
                                                            approval.sequence), [other, approval])
            held.append((index, approval, passkey, key, principal))
            continue
        if enrolments:
            return ("seat_record_version_0", "seat %d of the record at sequence %s is the approval at sequence %s, whose "
                    "key this chain enrols under version 0 only (sequence %s): a key enrolled before the switch is "
                    "enrolled again" % (index, item.sequence, approval.sequence, enrolments[0].sequence),
                    [approval, enrolments[0]])
        return ("seat_record_absent", "seat %d of the record at sequence %s is the approval at sequence %s, whose key no "
                "enrolment of this chain before it holds" % (index, item.sequence, approval.sequence), [approval])
    return None


_SEAT_INSTANT = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?Z\Z")


def _seat_instant(value):
    """An approval context's instant (``YYYY-MM-DDTHH:MM:SS[.fraction]Z``, a real date and time): (its whole second as
    an instant, True when it has a fraction above zero), else None."""
    match = _SEAT_INSTANT.match(value) if isinstance(value, str) else None
    if match is None or not _is_instant(match.group(1) + "Z"):
        return None
    return match.group(1) + "Z", bool(match.group(2)) and match.group(2).strip(".0") != ""


def _is_int(value, wanted):
    return type(value) is int and value == wanted


def statement_of(item, placed):
    """The valid statement of version 1 of the chain before ``item`` that an allow decision's statement_id names (its
    SHA-384 receipt hash), else None."""
    named = _metadata(item).get("statement_id")
    return next((i for i in placed if i.valid and i.v1 and i.sequence is not None and i.sequence < item.sequence
                 and isinstance(named, str) and i.hash == named
                 and _member(i.signed, "receipt_type") == V1_AUTHORITY_KINDS[0]), None)


def statement_refused(item, placed):
    """True when an allow decision's statement_id names a row of version 1 of the chain before it that does not verify:
    that row is refused by its own code (the chain is a FAIL), and, as a row that does not verify holds no seat, it is
    no statement the decision is judged against: neither its group nor its seats' binding is judged through it."""
    named = _metadata(item).get("statement_id")
    return (_member(item.signed, "receipt_type") == V1_AUTHORITY_KINDS[1] and isinstance(named, str)
            and any(not i.valid and i.v1 and i.sequence is not None and i.sequence < item.sequence and i.hash == named
                    for i in placed))


def group_fault(item, placed):
    """THE SEATS OF A RECORD OF VERSION 1 (the module docstring), first: an allow decision's authority group is the one
    its statement signs. None when it is, or when the row is not an allow decision; else (code, detail, rows named)."""
    md = _metadata(item)
    if _member(item.signed, "receipt_type") != V1_AUTHORITY_KINDS[1] or md.get("verdict") != "allow":
        return None
    statement = statement_of(item, placed)
    if statement is None and statement_refused(item, placed):
        return None
    if statement is None:
        return ("authority_group_mismatch", "the allow decision at sequence %s names as its statement_id %s, which is "
                "no valid statement of version 1 of this chain before it" % (item.sequence,
                                                                             str(md.get("statement_id"))[:16] + "..."),
                [])
    theirs = _metadata(statement)
    same = lambda name: (name in md) == (name in theirs) and (
        json.dumps(md.get(name), sort_keys=True) == json.dumps(theirs.get(name), sort_keys=True))
    differs = [name for name in V1_GROUP if not same(name)]
    if differs:
        return ("authority_group_mismatch", "the allow decision at sequence %s signs another %s than its statement at "
                "sequence %s: a decision carries its statement's authority group" % (item.sequence,
                                                                                      ", ".join(differs),
                                                                                      statement.sequence),
                [statement])
    return None


def binding_fault(item, placed):
    """THE SEATS OF A RECORD OF VERSION 1 (the module docstring), last: for a row whose every seat holds (seat_fault is
    None), None when each seat is bound to it (seat_unbound), else (code, detail, the rows named) for the first that is
    not."""
    records = _metadata(item).get("approval_records")
    if not isinstance(records, list) or statement_refused(item, placed):
        return None
    before = lambda at: [i for i in placed if i.valid and i.sequence is not None and i.sequence < at]
    for index, named in enumerate(records, 1):
        approval = next(i for i in before(item.sequence) if i.hash == named)
        md = _metadata(approval)
        passkey = _member(md.get("credential"), "passkey_record_id")
        key = (_member(md.get("credential"), "public_key_sha256"),
               _member(md.get("approval_context"), "credential_id_sha256"))
        enrolments = [i for i in before(approval.sequence)
                      if i.v1 and _member(i.signed, "receipt_type") in SEAT_ENROLMENT_KINDS
                      and _member(i.signed, "subject_id") == passkey
                      and (_metadata(i).get("public_key_sha256"), _metadata(i).get("credential_id_sha256")) == key]
        unbound = seat_unbound(item, placed, index, len(records), approval, enrolments)
        if unbound is not None:
            return ("seat_record_unbound", "seat %d of the record at sequence %s is the approval at sequence %s, which "
                    "is not bound to it: %s" % (index, item.sequence, approval.sequence, unbound), [approval])
    return None


def seat_unbound(item, placed, index, seats, approval, enrolments):
    """THE SEATS OF A RECORD OF VERSION 1 (the module docstring), the binding of seat ``index`` (from 1) of ``seats``:
    None when the approval is bound to the record that seats it, else what is not. The record is a statement, or an
    allow decision held through its statement (its window is the statement's iat)."""
    md, seat = _metadata(item), _metadata(approval)
    context = seat.get("approval_context") if isinstance(seat.get("approval_context"), dict) else {}
    act_hash, request = md.get("act_hash"), md.get("approval_request_id")
    if not (isinstance(act_hash, str) and context.get("act_hash") == act_hash
            and context.get("act_hash_alg") == md.get("act_hash_alg")):
        return "its act_hash and act_hash_alg are not the record's"
    if not (isinstance(request, str) and context.get("act_id") == request):
        return "its act_id is not the record's approval_request_id"
    event = "approved" if index == 1 else "coapproved"
    if context.get("event_type") != event:
        return "its event_type is %r, and seat %d's is %r" % (str(context.get("event_type"))[:32], index, event)
    principal, sanctioners = context.get("principal_id"), md.get("sanctioners")
    if not (isinstance(principal, str) and isinstance(sanctioners, list) and len(sanctioners) >= index
            and sanctioners[index - 1] == principal):
        return "its principal_id is not the record's sanctioner of seat %d" % index
    if principal == _member(md.get("requester"), "user_id"):
        return "its principal_id is the record's requester's user_id"
    if not (_is_int(context.get("seat_index"), index) and _is_int(context.get("seats_required"), seats)):
        return "its seat_index and seats_required are not %d of %d" % (index, seats)
    kind = _member(item.signed, "receipt_type")
    statement = item if kind == V1_AUTHORITY_KINDS[0] else statement_of(item, placed)
    iat = _metadata(statement).get("iat") if statement is not None else None
    issued, expires = _seat_instant(context.get("issued_at")), _seat_instant(context.get("expires_at"))
    # the statement's iat is a whole second (the instant it was formed, cut to the second): the approval was issued
    # within or before that second, and it expires after the instant iat names
    if not (_is_instant(iat) and issued is not None and expires is not None and issued[0] <= iat
            and (iat < expires[0] or (iat == expires[0] and expires[1]))):
        return "its window (issued_at %r, expires_at %r) does not hold the statement's iat %r" % (
            str(context.get("issued_at"))[:40], str(context.get("expires_at"))[:40], str(iat)[:40])
    if not enrolments or any(_metadata(i).get("principal_id") != principal for i in enrolments):
        return "the enrolment of its passkey names another principal_id"
    return None


def _occurred_before(item, previous):
    """True when the row's signed occurred_at is an instant earlier than the previous row's (both instants)."""
    mine = _member(item.signed, "occurred_at")
    theirs = _member(previous.signed, "occurred_at")
    return _is_instant(mine) and _is_instant(theirs) and mine < theirs


def verify(export_rows, held_rows, verifiers, require_pq, allow_classical_only=False):
    report = Report()
    # PQ-EXPECT: from the pinned key file and the flags alone; --require-pq wins over --allow-classical-only
    require_pq = require_pq or (not allow_classical_only and pq_pinned(verifiers.registry))
    export = [Item(r, "export", verifiers, require_pq) for r in export_rows]
    if not export:
        raise Usage("the export holds no record")
    # a row whose signed bytes the reading rule does not read (its hash holding) is a FAIL naming it, never a usage
    # error: it accuses that row, and it carries no position to place it in the chain by
    unread = [i for i in export if i.signed is None and i.actual_hash == i.hash]
    for item in unread:
        report.fail("signed_payload_unreadable", None, "the signed bytes are not read by the reading rule as a JSON "
                    "object (%s)" % item.unread, [item])
    export = [i for i in export if i not in unread]
    scoped = [i for i in export if i.scope is not None]
    if not scoped and unread:
        return None, report
    for item in scoped:
        if account_of(item) is None:
            raise Usage("chain scope %r is not an account chain of a record of version %d (%s); permit chains may skip "
                        "sequences, so this check refuses them" % (item.scope, 1 if item.v1 else 0,
                                                                   "requisition:account:<id>" if item.v1
                                                                   else "requisition-lab:account:<id>"))
    accounts = {account_of(i) for i in scoped}
    if len(accounts) != 1:
        raise Usage("the export must hold exactly one chain scope (found %d)" % len(accounts))
    (account,) = accounts
    # the chain's scope as its records of version 0 sign it, else as its records of version 1 do
    scope = next((i.scope for i in scoped if not i.v1), None) or scoped[0].scope
    if any(i.v1 for i in scoped) and any(not i.v1 for i in scoped):
        report.notes.append("the chain holds records of version 0 (scope requisition-lab:account:%s) and of version 1 "
                            "(scope requisition:account:%s): one account's chain" % (account, account))

    for item in export:
        if not item.valid:
            report.fail(item.refusal or "signature_invalid", item.sequence, item.why, [item])
        elif item.pq is False:
            report.fail(item.pq_code, item.sequence, item.pq_why, [item])
        elif item.pq is None and item.pq_why:
            report.notes.append("sequence %s: %s" % (item.sequence, item.pq_why))

    placed = sorted((i for i in export if i.sequence is not None), key=lambda i: i.sequence)
    if not placed:
        raise Usage("no export row carries a signed chain position")
    by_seq = {}
    for item in placed:
        by_seq.setdefault(item.sequence, []).append(item)
    first = placed[0]
    if first.sequence != 1 or first.previous_hash is not None:
        report.fail("export_not_from_genesis", first.sequence,
                    "the export starts at sequence %s with previous_hash %s, not at 1 with null"
                    % (first.sequence, "null" if first.previous_hash is None else str(first.previous_hash)[:16] + "..."),
                    [first])
    sequences = sorted(by_seq)
    for before, seq in zip(sequences, sequences[1:]):
        if seq > before + 1:
            report.fail("sequence_gap", before + 1, "no record at sequence %d..%d" % (before + 1, seq - 1),
                        [by_seq[before][-1], by_seq[seq][0]])
    for seq in sequences:
        group = by_seq[seq]
        if len(group) > 1:
            report.fail("sequence_duplicate", seq, "%d rows at sequence %d" % (len(group), seq), group)
            valid = [i for i in group if i.valid]
            for a_index, a in enumerate(valid):
                for b in valid[a_index + 1:]:
                    if a.hash != b.hash:
                        report.equivocation(seq, a, b, "within the export")
        previous = by_seq.get(seq - 1)
        if previous:
            for item in group:
                if item.previous_hash not in {item.link_of(p) for p in previous}:
                    report.fail("link_broken", seq, "sequence %d names previous_hash %s, which is not the %s of "
                                "the row before it" % (seq, str(item.previous_hash)[:16] + "...",
                                                       "SHA-384" if item.v1 else "SHA-256"), previous + [item])
                elif item.v1 and any(_occurred_before(item, p) for p in previous):
                    report.fail("occurred_at_backwards", seq, "the record of version 1 at sequence %d is dated before "
                                "the row it follows" % seq, previous + [item])
    # A CHAIN NEVER GOES BACK FROM VERSION 1: its first record of version 1 is read from the chain itself; a record of
    # version 0 at any later sequence is a FAIL (the issuing system refuses to append one, and its own chain walk
    # refuses it: record_version_downgrade)
    first_v1 = next((i.sequence for i in placed if i.v1), None)
    for item in placed:
        if first_v1 is not None and not item.v1 and item.sequence > first_v1:
            report.fail("record_version_downgrade", item.sequence, "a record of version 0 at sequence %d, after the "
                        "chain's first record of version 1 at sequence %d" % (item.sequence, first_v1), [item])
    # THE SEATS OF A RECORD OF VERSION 1 (the module docstring): no record of version 0 counts as one
    for item in placed:
        if item.v1 and item.valid:
            fault = group_fault(item, placed) or seat_fault(item, placed) or binding_fault(item, placed)
            if fault is not None:
                code, detail, named = fault
                report.fail(code, item.sequence, detail, named + [item])

    held, seen = [], set()
    for path, rows in held_rows:
        for row in rows:
            same = json.dumps(row["record"], sort_keys=True)  # identical copies of one record are one
            if same in seen:
                continue
            seen.add(same)
            held.append(Item(row, "held:" + os.path.basename(path), verifiers, require_pq))
    good = []
    for item in held:
        if not item.valid:
            report.fail("held_record_invalid", item.sequence, item.why + " (it accuses nothing)", [item])
            continue
        if item.scope is None or account_of(item) != account:
            report.fail("held_other_scope", item.sequence, "held record of scope %r, not the export's %r"
                        % (item.scope, scope), [item])
            continue
        if item.pq is False:
            report.fail(item.pq_code, item.sequence, item.pq_why, [item])
        good.append(item)
    head = sequences[-1]
    for item in good:
        if item.sequence > head:
            report.fail("export_short", item.sequence, "the export ends at sequence %d, before this held record's %d"
                        % (head, item.sequence), [item])
            continue
        there = by_seq.get(item.sequence, [])
        if any(i.hash == item.hash and i.valid for i in there):
            continue
        report.fail("held_record_differs", item.sequence, "the export's record at sequence %d is not the held one"
                    % item.sequence if there else "the export has no record at held sequence %d" % item.sequence,
                    [item] + there)
        for other in there:
            if other.valid:
                report.equivocation(item.sequence, item, other, "held + export")
    for a_index, a in enumerate(good):
        for b in good[a_index + 1:]:
            if a.sequence == b.sequence and a.hash != b.hash:
                report.equivocation(a.sequence, a, b, "within held")
    return scope, report


# --- main ----------------------------------------------------------------------------------------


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


def _at(value):
    if not window_instant(value):
        raise argparse.ArgumentTypeError("--at takes one instant of the form YYYY-MM-DDTHH:MM:SSZ")
    return value


def _signer_label(value):
    if not value:
        raise argparse.ArgumentTypeError("an empty signer label is a configuration error")
    return value


def main(argv):
    # allow_abbrev=False: a flag is taken only by its whole name, as in every other Requisition verifier
    parser = argparse.ArgumentParser(prog="verify_chain.py", description=__doc__.split("\n\n")[0], allow_abbrev=False)
    parser.add_argument("--registry", default=None)
    parser.add_argument("--registry-v1", default=None)
    parser.add_argument("--floor", default=None)
    parser.add_argument("--export", required=True)
    parser.add_argument("--held", action="append", default=[])
    parser.add_argument("--require-pq", action="store_true")
    parser.add_argument("--allow-classical-only", action="store_true")
    parser.add_argument("--accept-signer", action="append", default=None, metavar="LABEL", type=_signer_label)
    parser.add_argument("--at", default=None, metavar="TIME", type=_at)
    parser.add_argument("--json", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_:
        return EXIT_USAGE if exit_.code else EXIT_OK
    try:
        if args.registry is None and args.registry_v1 is None:
            raise Usage("a key file is given: --registry (records of version 0), --registry-v1 (records of version "
                        "1), or both")
        registry = {"entries": []} if args.registry is None else _json(read_input(args.registry))
        form = key_file_form(registry)
        if form is not None:
            raise Usage(form, "key_algorithm_unknown")
        registry_v1 = None if args.registry_v1 is None else _json(read_input(args.registry_v1))
        if args.accept_signer is not None and "any" in args.accept_signer and len(set(args.accept_signer)) > 1:
            raise Usage("--accept-signer any is every signer: it is given alone, never beside a signer label")
        # ONE DEFAULT ACCEPT SET: no --accept-signer is kms alone; --accept-signer any is every signer (None)
        signers = (DEFAULT_ACCEPT_SIGNERS if args.accept_signer is None
                   else None if set(args.accept_signer) == {"any"} else frozenset(args.accept_signer))
        export_rows = read_export(args.export)
        held_rows = [(path, read_held(path)) for path in args.held]
        rows = export_rows + [row for _, held in held_rows for row in held]
        v1_rows = [row for row in rows if row.get("v1")]
        if args.registry is None and len(v1_rows) < len(rows):
            raise Usage("the export or a held file holds a record of version 0, and no --registry was given")
        if v1_rows and registry_v1 is None:
            raise Usage("the export or a held file holds a record of version 1, and no --registry-v1 was given")
        if v1_rows and args.floor is None:
            raise Usage("a record of version 1 is judged under the floor the relying party gives, and none was given: "
                        "--floor nss or --floor commercial", "floor_missing")
        if args.floor is not None and args.floor not in FLOORS:
            raise Usage("the floor %s is neither nss nor commercial" % repr(args.floor)[:64], "floor_unknown")
        instant = args.at or "%04d-%02d-%02dT%02d:%02d:%02dZ" % time.gmtime()[:6]
        verifiers = Verifiers(registry, signers, registry_v1, args.floor, instant)
        scope, report = verify(export_rows, held_rows, verifiers, args.require_pq, args.allow_classical_only)
    except (Usage, OSError, ValueError) as error:
        sys.stderr.write("verify_chain: %s\n" % error)
        if getattr(error, "code", None) is not None:
            print("verdict_code: " + error.code)
        return EXIT_USAGE
    except Exception as error:  # noqa: BLE001 - an input this file did not foresee: never exit 1 (FAIL) on it
        sys.stderr.write("verify_chain: unreadable input (%s: %s)\n" % (type(error).__name__, error))
        return EXIT_USAGE
    result = "ok" if not report.failures else "FAIL"
    # a LAB PASS unless, for every signature that verified, the record's signed signer and every key file entry that
    # holds its key say kms (A KMS PASS)
    lab = result == "ok" and any(signer != KMS_SIGNER or any(e.get("signer") != KMS_SIGNER for e in group)
                                 for signer, group in verifiers.verified_by)
    # WHAT A PASS SAYS: on "ok" every export row verified, so its signed bytes are read for the window they carry.
    windows = []
    if result == "ok":
        for row in export_rows:
            signed = _json(row["record"]["signed_payload"])
            lines = window_lines(signed, args.at)
            if lines:
                windows.append({"sequence": signed.get("sequence"), "receipt_hash": row["record"]["receipt_hash"],
                                "lines": lines})
    if args.accept_signer is not None and any(row.get("v1") for row in export_rows):
        report.notes.append("--accept-signer judges the records of version 0 only; a record of version 1 is "
                            "judged under --registry-v1 and the floor, as the kit's verifier of version 1 judges it")
    if args.json:
        sys.stdout.write(json.dumps({"result": result, "chain_scope": scope, "failures": report.failures,
                                     "notes": report.notes, "export_rows": len(export_rows),
                                     "held_records": sum(len(r) for _, r in held_rows),
                                     "require_pq": args.require_pq,
                                     "notice": PASS_LINE if result == "ok" else None, "at": args.at,
                                     "windows": windows, "lab": lab,
                                     "verdict_code": report.failures[0]["code"] if report.failures
                                     else "lab_dev_key" if lab else None},
                                    indent=1) + "\n")
    else:
        print("chain scope: %s (%d export rows, %d held records)" % (scope, len(export_rows),
                                                                      sum(len(r) for _, r in held_rows)))
        for note in report.notes:
            print("note: " + note)
        for f in report.failures:
            print("FAIL %s at sequence %s: %s" % (f["code"], f["sequence"], f["detail"]))
            for r in f["records"]:
                print("    %s receipt_hash %s (%s)" % (f["code"], r["receipt_hash"], r["source"]))
        for window in windows:
            for line in window["lines"]:
                print("sequence %s: %s" % (window["sequence"], line))
        if lab:
            print("LAB PASS: a signature verified under a key that is not a lab KMS key (an entry that holds it, or "
                  "the record's signed signer, is not kms): a lab key, never a trust root (exit 8)")
        print("RESULT " + result)
        if result == "ok":
            print(PASS_LINE)
            if lab:
                print("verdict_code: lab_dev_key")
        else:
            # the one code line every refusal of every Requisition verifier ends with: the first FAIL's code
            print("verdict_code: " + report.failures[0]["code"])
    return EXIT_FAIL if result != "ok" else EXIT_LAB_PASS if lab else EXIT_OK


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
