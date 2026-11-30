# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The gate's instant reader (``requisition_aws.client.parse_instant``) follows the key rule of section 1.3 of the
record format specification: exactly ``YYYY-MM-DDTHH:MM:SSZ`` in ASCII digits, naming a real date and time of the
proleptic Gregorian calendar. Anything else is not read: the answer is None, never an exception. The cases are
generated and compared with the key rule itself (``requisition_aws.keys._is_instant``), so the two cannot drift."""

import datetime as dt
import itertools
import json

import pytest

from requisition_aws import canonical
from requisition_aws.client import parse_instant
from requisition_aws.gate import RecordInvalid, StaleExecute, arguments_object
from requisition_aws.keys import _is_instant

from .conftest import ACT_TYPE, refund_args

UTC = dt.timezone.utc

YEARS = ["0000", "0001", "0004", "1900", "2000", "2026", "2027", "2028", "2100", "2400", "9999"]
MONTHS = ["%02d" % m for m in range(0, 14)] + ["99"]
DAYS = ["00", "01", "28", "29", "30", "31", "32", "99"]
TIMES = ["00:00:00", "12:34:56", "23:59:59", "24:00:00", "23:60:00", "23:59:60", "99:99:99"]
GENERATED = ["%s-%s-%sT%sZ" % parts for parts in itertools.product(YEARS, MONTHS, DAYS, TIMES)]

# Unicode decimal digits other than ASCII: Python's re ``\d`` and ``int()`` read every one of them as a digit
OTHER_ZEROS = [0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0E50, 0xFF10, 0x1D7CE, 0x1D7EC]
BASE = "2026-11-20T12:34:56Z"
FOREIGN_DIGITS = [BASE[:i] + chr(zero + int(BASE[i])) + BASE[i + 1:]
                  for i in range(len(BASE)) if BASE[i].isdigit() for zero in OTHER_ZEROS]

NOT_THE_FORM = [None, 0, 1.5, True, b"2026-11-20T12:34:56Z", [], {}, "", "2026-11-20T12:34:56z", "2026-11-20t12:34:56Z",
                "2026-11-20 12:34:56Z", "2026-11-20T12:34:56", "2026-11-20T12:34:56.0Z", "2026-11-20T12:34:56+00:00",
                "+2026-11-20T12:34:56Z", "20261-11-20T12:34:56Z", " 2026-11-20T12:34:56Z", "2026-11-20T12:34:56Z\n",
                "2026-1-20T12:34:56Z", "2026/11/20T12:34:56Z"]

NAMED = {
    "arabic_indic_digits": "٢٠٢٦-11-20T12:00:00Z",
    "fullwidth_digits": "２０２６-11-20T12:00:00Z",
    "november_31": "2026-11-31T12:00:00Z",
    "hour_24": "2026-11-20T24:00:00Z",
    "month_13": "2026-13-01T00:00:00Z",
    "leap_second": "2026-11-20T23:59:60Z",
    "february_29_2027": "2027-02-29T00:00:00Z",
    "february_29_1900": "1900-02-29T00:00:00Z",
}


@pytest.mark.parametrize("name", sorted(NAMED))
def test_a_text_that_is_not_an_instant_is_not_read(name):
    assert parse_instant(NAMED[name]) is None


def _answer(value):
    try:
        return parse_instant(value)
    except Exception as exc:  # noqa: BLE001 - an exception is the defect under test
        return exc


def test_the_reader_reads_exactly_what_the_key_rule_calls_an_instant():
    """Every generated text (years, months, days and times, each inside and outside its range): read when, and only
    when, the key rule calls it an instant, to the date and time it names; never an exception. Offenders are listed."""
    wrong = []
    for value in GENERATED:
        read = _answer(value)
        if isinstance(read, Exception) or (read is not None) is not _is_instant(value):
            wrong.append((value, read))
        elif read is not None and value[:4] != "0000":
            y, mo, d, h, mi, s = (int(value[a:b]) for a, b in ((0, 4), (5, 7), (8, 10), (11, 13), (14, 16), (17, 19)))
            if read != dt.datetime(y, mo, d, h, mi, s, tzinfo=UTC):
                wrong.append((value, read))
    assert wrong == [], "%d of %d: %r" % (len(wrong), len(GENERATED), wrong[:20])


def test_a_digit_that_is_not_ascii_is_not_read():
    """Each digit of an instant replaced in turn by the same digit of nine other scripts: never read."""
    wrong = [(ascii(v), _answer(v)) for v in FOREIGN_DIGITS if _answer(v) is not None]
    assert wrong == [], "%d of %d: %r" % (len(wrong), len(FOREIGN_DIGITS), wrong[:20])


@pytest.mark.parametrize("value", NOT_THE_FORM, ids=[ascii(v) for v in NOT_THE_FORM])
def test_a_value_not_of_the_form_is_not_read(value):
    assert parse_instant(value) is None


@pytest.mark.parametrize("value", ["0000-01-01T00:00:00Z", "0000-02-29T00:00:00Z", "0000-12-31T23:59:59Z"])
def test_year_0000_is_an_instant_and_is_before_every_later_year(value):
    """Year 0000 is a real year of the proleptic Gregorian calendar (a leap year), so the key rule reads it. A datetime
    holds no year before 1: the reader gives the earliest datetime, which no instant of a later year precedes. Each
    caller compares an instant only with the present, so it reads as long past, as the TypeScript gate's reader does."""
    read = parse_instant(value)
    assert read is not None
    assert read == dt.datetime.min.replace(tzinfo=UTC)
    assert read <= parse_instant("0001-01-01T00:00:00Z") < parse_instant("0001-01-01T00:00:01Z")


def test_the_execute_body_refuses_a_not_after_that_is_not_an_instant(client):
    args = arguments_object("refund-agent", "s-1", ACT_TYPE, refund_args())
    for value in NAMED.values():
        with pytest.raises(ValueError, match="not_after must be"):
            client.execute_body(ACT_TYPE, args, "ab" * 32, "n" * 10, value)


def _resign_exec_not_after(fake, value):
    """A test hook: the allow the fake signer writes carries ``exec_not_after: value``, signed with its key."""
    import base64
    import hashlib

    def tamper(answer):
        envelope = dict(answer["decision"])
        fields = json.loads(envelope["signed_payload"])
        fields["metadata"]["exec_not_after"] = value
        payload = canonical.encode(fields).decode()
        envelope["signed_payload"] = payload
        envelope["receipt_hash"] = hashlib.sha256(payload.encode()).hexdigest()
        envelope["signature"] = base64.b64encode(fake.key.sign(payload.encode())).decode()
        return {**answer, "decision": envelope, "receipt_hash": envelope["receipt_hash"], "exec_not_after": value}

    fake.response_tamper = tamper


@pytest.mark.parametrize("name", sorted(NAMED))
def test_a_signed_allow_whose_exec_not_after_is_not_an_instant_is_refused_with_its_code(gate, fake, name):
    """The signer wrote an allow whose exec_not_after names no instant: refused ``exec_not_after_absent``, never a bare
    exception, and nothing is runnable."""
    args = arguments_object("refund-agent", "s-1", ACT_TYPE, refund_args())
    s = gate.file_or_find(ACT_TYPE, args, caller="test-caller")
    fake.approve(s.request_id)
    s = gate.read(s, args)
    _resign_exec_not_after(fake, NAMED[name])
    with pytest.raises(RecordInvalid) as err:
        gate.execute(s, args, "k-" + name)
    assert err.value.code == "exec_not_after_absent"


@pytest.mark.parametrize("name", sorted(NAMED))
def test_a_stored_not_after_that_is_not_an_instant_fails_closed_unsent(gate, fake, name):
    args = arguments_object("refund-agent", "s-1", ACT_TYPE, refund_args())
    s = gate.file_or_find(ACT_TYPE, args, caller="test-caller")
    fake.approve(s.request_id)
    s = gate.read(s, args)
    body = gate.client.execute_body(ACT_TYPE, args, s.statement_id, "k", "2026-11-09T12:00:30Z")
    gate.store.claim_execute("k", s.request_id, body, NAMED[name])
    before = len(fake.calls)
    with pytest.raises(StaleExecute):
        gate.execute(s, args, "k")
    assert len(fake.calls) == before  # nothing was sent
