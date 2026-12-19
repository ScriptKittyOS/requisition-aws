# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Known-answer and refusal tests for requisition_aws.canonical (CanonicalPayload v3 port).

Sources of the known answers (all read from the Requisition version of 2026-10-26, never computed by
this port):
  * its canonical payload tests           the golden map's bytes (no float in our domain: the
                                          golden carries 2.5, so only its float-free half is used)
  * the same tests                        literals
  * the same tests                        the RFC 8785 Appendix B string, Jason's upper-case escape
  * the same tests                        the UTF-16 key order
  * its act hash vectors V1 and V2: never copied here (they are
                                          effector material); Requisition's own suite runs this package's
                                          act_hash over them.
"""

import hashlib
import json
import pathlib

import pytest

from requisition_aws import canonical
from requisition_aws.canonical import CanonicalRefusal, IntakeRefusal

# Requisition's bin/lab-verify and the verify_receipt.py it runs, committed byte for byte at the paths lab-verify
# expects (tests/fixtures/requisition/PROVENANCE.md); Requisition's suite checks they are still its own files.
REQ_TREE = pathlib.Path(__file__).resolve().parent / "fixtures" / "requisition"
SEED = pathlib.Path(__file__).resolve().parent / "fixtures" / "seed" / "aws_demo.v1.json"


# --- encoding ---------------------------------------------------------------------------------


def test_literals_known_answer():
    # literals, from Requisition's canonical payload tests
    assert canonical.encode({"c": False, "a": None, "b": True}) == b'{"a":null,"b":true,"c":false}'
    assert canonical.encode({"literals": [None, True, False]}) == b'{"literals":[null,true,false]}'


def test_rfc8785_appendix_b_string_with_jasons_upper_case_escape():
    # the RFC 8785 Appendix B string, from the same tests: Jason escapes U+000F as \u000F (upper-case), "/" is not
    # escaped, non-ASCII is raw UTF-8
    value = {"string": "€$\u000f\nA'B\"\\/"}
    expected = '{"string":"€$\\u000F\\nA\'B\\"\\\\/"}'.encode("utf-8")
    assert canonical.encode(value) == expected


def test_short_escapes_are_jasons():
    # Jason's encoder: \b \t \n \f \r \" \\ short; other C0 as \u00XX upper hex
    assert canonical.encode("\b\t\n\f\r\"\\\x01\x1f\x7f") == b'"\\b\\t\\n\\f\\r\\"\\\\\\u0001\\u001F\x7f"'


def test_keys_sort_by_utf16_code_units():
    # the RFC 8785 3.2.3 sort, from the same tests
    euro, ctrl, smiley, o_d, dalet = "€", "\u0080", "\U0001f602", "ö", "דּ"
    value = {
        euro: 1, "\r": 1, "\n": 1, "1": 1, ctrl: 1, smiley: 1, o_d: 1, dalet: 1, "</script>": 1,
    }
    decoded = json.loads(canonical.encode(value), object_pairs_hook=lambda pairs: [k for k, _ in pairs])
    assert decoded == ["\n", "\r", "1", "</script>", ctrl, o_d, euro, smiley, dalet]


def test_integers_and_nesting():
    assert canonical.encode({"b": [1, -2, {"z": 0, "a": "x"}], "a": 9007199254740991}) == (
        b'{"a":9007199254740991,"b":[1,-2,{"a":"x","z":0}]}'
    )


@pytest.mark.parametrize("bad", [1.0, 0.5, {"a": 2.5}, [1e30]])
def test_floats_are_refused(bad):
    with pytest.raises(CanonicalRefusal):
        canonical.encode(bad)


@pytest.mark.parametrize("bad", [{1: "x"}, (1, 2), {"a": object()}, b"bytes", {"a": "\ud800"}])
def test_outside_the_domain_is_refused(bad):
    with pytest.raises(CanonicalRefusal):
        canonical.encode(bad)


# --- act_hash: the repo's own vectors, read in place --------------------------------------------


def _vectors():
    index = VECTORS / "vectors.json"
    if not index.exists():
        return []
    return json.loads(index.read_text())["vectors"]


def test_act_hash_puts_act_type_inside_and_refuses_a_member_named_act_type():
    args = {"agent": "a", "args": {"amount_minor": 1}}
    pre = canonical.preimage("payments.refund_send", args)
    assert pre == b'{"act_type":"payments.refund_send","agent":"a","args":{"amount_minor":1}}'
    assert canonical.act_hash("payments.refund_send", args) == hashlib.sha384(pre).hexdigest()
    # Requisition refuses a top-level act_type at registration; the port refuses it too
    with pytest.raises(CanonicalRefusal):
        canonical.act_hash("x", {"act_type": "y"})


def test_display_digest_is_sha256_of_the_arguments_without_act_type():
    # an argument row's stored bytes and display_digest
    args = {"b": 1, "a": "x"}
    assert canonical.display_digest(args) == hashlib.sha256(b'{"a":"x","b":1}').hexdigest()


# --- intake ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, code",
    [
        ("line\nbreak", "forbidden_character"),  # Cc
        ("rtl‮override", "forbidden_character"),  # Cf
        ("zero​width", "forbidden_character"),  # Cf
        ("ls ", "forbidden_character"),  # Zl
        ("ps ", "forbidden_character"),  # Zp
        ("é", "string_not_nfc"),  # NFD
        ("disk-2 failed", "display_value_redactable"),  # sk- inside a word
        ("task-123", "display_value_redactable"),
        ("a secret", "display_value_redactable"),
        ("SECRET", "display_value_redactable"),
        ("Bearer abc.def", "display_value_redactable"),
        ("token=abc", "display_value_redactable"),
        ("password=hunter2", "display_value_redactable"),
        ("api_key: zzz", "display_value_redactable"),
        ("postgres://u:pw@host/db", "display_value_redactable"),
        ("ghp_abcdef", "display_value_redactable"),
        ("whsec_abc", "display_value_redactable"),
        ("AIzaABCDEFGHIJKLMNOPQRSTUV", "display_value_redactable"),
        ("cookie=abc", "display_value_redactable"),
    ],
)
def test_check_string_refusals(value, code):
    with pytest.raises(IntakeRefusal) as err:
        canonical.check_string(value)
    assert err.value.code == code


@pytest.mark.parametrize(
    "value",
    [
        "duplicate charge on order 4411",
        "acct-7781",
        "customer requested refund",
        "Résumé café",  # NFC non-ASCII
        "SecretStores.LocalFile",  # bare token glued to a dot: the redactor keeps it
        "integrations/secret_stores/",
        "token refresh failed",  # the redactor keeps prose
        "credential_isolation=server_side_only",  # a value the redactor keeps
    ],
)
def test_check_string_accepts(value):
    canonical.check_string(value)


def test_redaction_replays_the_pipeline_not_a_simple_match():
    # "token=[REDACTED]" is already in redacted form: the redactor leaves it unchanged, so
    # Requisition would accept it; the port answers the same (would_redact compares, it does not
    # merely match)
    assert canonical.would_redact("token=[REDACTED]") is False
    assert canonical.would_redact("token=abc") is True


def test_configured_secret_values_are_refused_when_known():
    # the redactor: a configured env secret of at least 8 characters anywhere in a value
    assert canonical.would_redact("pay acct ZZZZZZZZ1", configured_secrets=["ZZZZZZZZ1"]) is True
    assert canonical.would_redact("pay acct ZZZZ", configured_secrets=["ZZZZ"]) is False


@pytest.mark.parametrize(
    "args, code",
    [
        ({"a": 1.5}, "float_refused"),
        ({"a": None}, "missing_member"),
        ({"a": 2**53}, "malformed_member"),
        ({"a": -(2**53)}, "malformed_member"),
        ({"members": []}, "member_out_of_schema"),
        ({"membership_digest": "x"}, "member_out_of_schema"),
        ({"cue_ready_digest": "x"}, "member_out_of_schema"),
        ({"emitter_mode": "live"}, "member_out_of_schema"),
        ({"act_type": "x"}, "member_out_of_schema"),
        ({"a": {"b": ["ok", "line\n"]}}, "forbidden_character"),
        ({"a": b"x"}, "malformed_member"),
    ],
)
def test_check_arguments_refusals(args, code):
    with pytest.raises(IntakeRefusal) as err:
        canonical.check_arguments(args)
    assert err.value.code == code


def test_check_arguments_refuses_a_non_object():
    with pytest.raises(IntakeRefusal):
        canonical.check_arguments(["a"])


# A float member, at any depth, is refused float_refused with its path, before any other check: the server's name for
# it, and the encoder's. The walk takes members in sorted order and list items in order, so the first float of that
# walk is the one named. The arguments value itself, when it is not an object, stays malformed_member.
@pytest.mark.parametrize(
    "args, path",
    [
        ({"a": 1.5}, "a"),
        ({"a": -0.0}, "a"),
        ({"a": 0.0}, "a"),
        ({"a": json.loads("1e5")}, "a"),  # an exponent decodes as a float in Python
        ({"a": float("nan")}, "a"),
        ({"a": float("inf")}, "a"),
        ({"a": float("-inf")}, "a"),
        ({"a": [1, 2.5]}, "a.1"),
        ({"a": {"b": [0, {"c": -1.25}]}}, "a.b.1.c"),
        ({"a": "x\u0000", "b": 1.5}, "b"),  # before forbidden_character at an earlier member
        ({"a": 2**53, "b": 1.5}, "b"),  # before the integer bound (malformed_member) at an earlier member
        ({"a": None, "b": 0.5}, "b"),  # before missing_member
        ({"a": b"x", "b": 0.5}, "b"),  # before malformed_member for another type
        ({"act_type": 1.5}, "act_type"),  # before member_out_of_schema for a reserved name
        ({"b": 1.5, "a": 2.5}, "a"),  # the first in sorted order
    ],
)
def test_check_arguments_refuses_a_float_member_float_refused_with_its_path(args, path):
    with pytest.raises(IntakeRefusal) as err:
        canonical.check_arguments(args)
    assert (err.value.code, err.value.path) == ("float_refused", path)


def test_check_arguments_names_a_float_read_from_json_text_float_refused():
    from requisition_aws.client import loads_strict

    for text in ('{"a":1.0}', '{"a":1e5}', '{"a":1E5}', '{"a":1e-7}', '{"a":-0.0}', '{"a":{"b":[0,0.5]}}'):
        with pytest.raises(IntakeRefusal) as err:
            canonical.check_arguments(loads_strict(text))
        assert err.value.code == "float_refused", text


def test_check_arguments_a_float_as_the_whole_arguments_value_stays_malformed_member():
    for value in (1.5, -0.0, float("nan")):
        with pytest.raises(IntakeRefusal) as err:
            canonical.check_arguments(value)
        assert (err.value.code, err.value.path) == ("malformed_member", ""), value


# --- the args schema (Requisition's), the subset the demo seed uses ---------------------------

SEED_SCHEMA = [
    {"path": "agent", "type": "s", "required": True, "min_length": 1, "max_length": 64},
    {"path": "session", "type": "s", "required": True, "min_length": 1, "max_length": 64},
    {"path": "tool", "type": "enum", "required": True, "values": ["payments.refund_send"]},
    {"path": "args", "type": "obj", "required": True},
    {"path": "args.amount_minor", "type": "i", "required": True, "min": 1, "max": 100000000},
    {"path": "args.currency", "type": "enum", "required": True, "values": ["USD", "EUR", "GBP"]},
    {"path": "args.account", "type": "s", "required": True, "min_length": 1, "max_length": 64},
    {"path": "args.reason", "type": "s", "required": True, "min_length": 1, "max_length": 200},
]

GOOD = {
    "agent": "refund-agent",
    "session": "s-1",
    "tool": "payments.refund_send",
    "args": {"amount_minor": 1250, "currency": "USD", "account": "acct-7781", "reason": "duplicate charge"},
}


def test_schema_accepts_the_demo_arguments():
    schema = canonical.ArgsSchema(SEED_SCHEMA)
    schema.validate(GOOD)


@pytest.mark.parametrize(
    "mutate, code",
    [
        (lambda a: a["args"].update(amount_minor=0), "display_member_out_of_range"),
        (lambda a: a["args"].update(amount_minor=100000001), "display_member_out_of_range"),
        (lambda a: a["args"].update(amount_minor="10"), "malformed_member"),
        (lambda a: a["args"].update(currency="JPY"), "malformed_member"),
        (lambda a: a["args"].update(cc="someone"), "member_out_of_schema"),
        (lambda a: a["args"].pop("reason"), "missing_member"),
        (lambda a: a["args"].update(reason="x" * 201), "display_member_out_of_range"),
        (lambda a: a.update(tool="other.tool"), "malformed_member"),
        (lambda a: a.update(extra=1), "member_out_of_schema"),
        (lambda a: a["args"].update(account="sk-live"), "display_value_redactable"),
    ],
)
def test_schema_refusals_never_truncate(mutate, code):
    args = json.loads(json.dumps(GOOD))
    mutate(args)
    with pytest.raises(IntakeRefusal) as err:
        canonical.ArgsSchema(SEED_SCHEMA).validate(args)
    assert err.value.code == code


@pytest.mark.parametrize(
    "mutate, path",
    [
        (lambda a: a["args"].update(amount_minor=12.5), "args.amount_minor"),
        (lambda a: a["args"].update(amount_minor=-0.0), "args.amount_minor"),
        (lambda a: a["args"].update(amount_minor=1250.0), "args.amount_minor"),
        (lambda a: a["args"].update(account=1.5), "args.account"),  # a float where a string is declared
        (lambda a: a.update(tool=1.0), "tool"),  # where an enum is declared
        (lambda a: a["args"].update(cc=0.5), "args.cc"),  # before member_out_of_schema
        (lambda a: (a["args"].update(currency="JPY"), a["args"].update(reason=2.5)), "args.reason"),  # before the enum
    ],
)
def test_schema_refuses_a_float_member_float_refused_with_its_path(mutate, path):
    args = json.loads(json.dumps(GOOD))
    mutate(args)
    with pytest.raises(IntakeRefusal) as err:
        canonical.ArgsSchema(SEED_SCHEMA).validate(args)
    assert (err.value.code, err.value.path) == ("float_refused", path)


def test_schema_a_float_as_the_whole_arguments_value_stays_malformed_member():
    with pytest.raises(IntakeRefusal) as err:
        canonical.ArgsSchema(SEED_SCHEMA).validate(1.5)
    assert (err.value.code, err.value.path) == ("malformed_member", "")


def test_schema_with_an_unported_facet_is_refused_at_construction():
    with pytest.raises(ValueError):
        canonical.ArgsSchema([{"path": "n", "type": "i", "required": True, "length_of": "xs"}])


def test_seed_file_schema_matches_the_test_copy():
    rows = json.loads(SEED.read_text())["act_types"]
    assert rows[0]["registration"]["display_schema"] == SEED_SCHEMA


# --- the secret scan is linear in the length of a string -----------------------------------------


def _grows_linearly(make, call, small=20000):
    """``call(make(n))`` must not cost time quadratic in ``n``: four times the length may cost about four times the
    time (a quadratic step costs sixteen times); the bound is a ratio, so a loaded machine does not flake it."""
    import time

    def best(n):
        text = make(n)
        times = []
        for _ in range(2):
            started = time.perf_counter()
            call(text)
            times.append(time.perf_counter() - started)
        return min(times)

    t_small, t_big = best(small), best(small * 4)
    assert t_big < 8 * t_small + 0.1, (small, t_small, t_big)


GROWTH_INPUTS = {
    "a-run then secret": lambda n: "a-" * (n // 2) + "secret.",
    "dashes then secret": lambda n: "-" * n + "secret.",
    "secret-run": lambda n: "secret-" * (n // 7),
    "token-run": lambda n: "token-" * (n // 6),
    "Secret-run": lambda n: "Secret-" * (n // 7),
    "SECRET-run": lambda n: "SECRET-" * (n // 7),
    "secret_run": lambda n: "secret_" * (n // 7),
    "a-run": lambda n: "a-" * (n // 2),
    "dashes": lambda n: "-" * n,
    "dashes then x": lambda n: "-" * n + "x",
    "sk- run": lambda n: "sk-" * (n // 3),
    "ya29. run": lambda n: "ya29." * (n // 5),
    "xoxb- run": lambda n: "xoxb-" * (n // 5),
    "scheme separators": lambda n: "x://" * (n // 4),
    "scheme and user": lambda n: "a://a:" * (n // 6),
    "scheme and a long user": lambda n: "http://" + "a" * n,
    "scheme and a long password": lambda n: "http://u:" + "p" * n,
    "key begins": lambda n: "-----BEGIN RSA KEY-----" * (n // 23),
    "one key begin, long tail": lambda n: "-----BEGIN RSA KEY-----" + "x" * n,
    "bearer and spaces": lambda n: "Bearer" + " " * n,
    "cookie and spaces": lambda n: "cookie" + " " * n,
    "cookie quotes": lambda n: 'cookie="' * (n // 8),
    "token assignments": lambda n: "token= " * (n // 7),
    "token and spaces": lambda n: "token" + " " * n,
    "token and escapes": lambda n: 'token="' + "\\a" * (n // 2),
    "legacy assignments": lambda n: "token=" * (n // 6),
    "a key that does not fit its run": lambda n: "credentialsx=" * (n // 13),
    "a key no start of which is allowed": lambda n: "/token:" * (n // 7),
    "short runs then a long value": lambda n: "x:" * (n // 2),
    "an unclosed quote": lambda n: 'token="\\' * (n // 8),
    "a long prefix then secret": lambda n: "a" * n + "secret.",
}


@pytest.mark.parametrize("name", sorted(GROWTH_INPUTS))
def test_the_redactor_costs_time_linear_in_the_length_of_its_input(name):
    """Every step of ``redact_text``: a string built to make a step retry its start at every position."""
    _grows_linearly(GROWTH_INPUTS[name], canonical.redact_text)


@pytest.mark.parametrize("name", ["dashes", "a-run", "dashes then x", "token-run"])
def test_secret_scan_of_a_long_run_is_linear(name):
    """A run of key-class characters with no key word used to cost time quadratic in its length."""
    _grows_linearly(GROWTH_INPUTS[name], lambda text: canonical.check_arguments({"reason": text}))


@pytest.mark.parametrize("tail", ["token=abc", " secret", " SECRET"])
def test_secret_scan_of_a_long_run_holding_a_key_word_is_refused_linearly(tail):
    def refuse(text):
        with pytest.raises(IntakeRefusal) as err:
            canonical.check_arguments({"reason": text})
        assert err.value.code == "display_value_redactable"

    _grows_linearly(lambda n: "-" * n + tail, refuse, small=50000)


def test_secret_scan_keeps_its_answer_for_a_key_with_a_long_prefix():
    prefix = "x" * 80
    assert canonical.redact_text(prefix + "token=abc") == prefix + "token=[REDACTED]"
    assert canonical.redact_text("/" + "a-" * 40 + "secret: v") == "/" + "a-" * 40 + "secret: [REDACTED]"


def test_linear_redactor_equals_the_pattern_it_replaces_on_generated_strings():
    """Differential: ``_redact_assignments`` against the plain ``sub`` of the same pattern, on strings built from
    the pieces a key, a separator and a value are made of (every piece may follow every other)."""
    import itertools
    import random

    pieces = ["token", "secret", "Password", "api_key", "credentials", "credentials_value", "x", "-", "_", "a1",
              "=", ":", ": ", " = ", "=>", '"', "'", ",", " ", "/", ":", "[REDACTED]", "Bearer ", "abc", ".", ")", "\n"]
    rng = random.Random(20261213)
    plain = canonical._SECRET_ASSIGNMENT
    for _ in range(40000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 14))).encode()
        want = plain.sub(lambda m: m.group("key") + m.group("sep") + canonical._REDACTED, text)
        assert canonical._redact_assignments(text) == want, text


def test_the_url_userinfo_step_equals_the_pattern_it_replaces_on_generated_strings():
    """Differential: ``_redact_url_userinfo`` against the plain ``sub`` of ``_URL_USERINFO``."""
    import random

    pieces = ["http", "x", "A", "a-", "-", ".", "+", "1", "_", "://", ":", "/", "//", "@", "u", "pw", " ", "\n", "secret",
              "ftp://", "s3+x://", "user:pass@", "[REDACTED]", ":::", "@@"]
    rng = random.Random(20261214)
    for _ in range(60000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 12))).encode()
        want = canonical._URL_USERINFO.sub(lambda m: m.group(1) + b":[REDACTED]@", text)
        assert canonical._redact_url_userinfo(text) == want, text


def test_the_key_block_step_equals_the_pattern_it_replaces_on_generated_strings():
    """Differential: ``_redact_key_blocks`` against the plain lazy pattern."""
    import random
    import re

    plain = re.compile(
        rb"-----BEGIN (RSA|OPENSSH|EC|PRIVATE) KEY-----.*?-----END (RSA|OPENSSH|EC|PRIVATE) KEY-----",
        re.I | re.DOTALL,
    )
    pieces = ["-----BEGIN RSA KEY-----", "-----END RSA KEY-----", "-----begin ec key-----", "-----END PRIVATE KEY-----",
              "-----BEGIN DSA KEY-----", "-----end ec key-----", "-----END", "-----", "x", "\n", " ", "BEGIN", "KEY"]
    rng = random.Random(20261214)
    for _ in range(60000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 12))).encode()
        assert canonical._redact_key_blocks(text) == plain.sub(canonical._REDACTED, text), text


def test_a_begin_line_whose_end_shares_its_trailing_dashes_is_not_a_key_block():
    """``-----END`` is searched for after the whole BEGIN line: the dashes that close the BEGIN line cannot open the END."""
    text = "-----BEGIN RSA KEY-----END RSA KEY-----"
    assert canonical.redact_text(text) == text
    assert canonical._redact_key_blocks(text.encode()) == text.encode()
    assert canonical.redact_text("-----BEGIN RSA KEY----------END RSA KEY-----") == "[REDACTED]"
    assert canonical.redact_text("a-----BEGIN RSA KEY-----x-----END RSA KEY-----b") == "a[REDACTED]b"


@pytest.mark.parametrize("length", [64, 65, 69, 70])
def test_a_run_of_65_or_more_key_characters_holding_secret_is_redacted_whole(length):
    """Requisition's pattern leaves a run that a ``.`` or ``/`` follows; this port redacts such a run when it has 65
    or more characters (a tightening: more is redacted, never less). A run of 64 or fewer is answered as before."""
    for run, word in (("a" * (length - 6) + "secret", "secret"), ("A" * (length - 6) + "SECRET", "SECRET"),
                      ("aB" * ((length - 6) // 2) + "a" * ((length - 6) % 2) + "secret", "secret")):
        assert len(run) == length
        want = "[REDACTED].x" if length >= 65 else run + ".x"
        assert canonical.redact_text(run + ".x") == want, (length, word)


def test_a_long_run_holding_secret_is_redacted_in_either_case():
    assert canonical.redact_text("A" * 70 + "SECRET") == "[REDACTED]"
    assert canonical.redact_text("a" * 66 + "secret") == "[REDACTED]"
    assert canonical.redact_text("A" * 70 + "secret.x") == "[REDACTED].x"


@pytest.mark.parametrize("prefix", [33, 40, 64])
def test_a_bare_secret_with_a_long_prefix_is_redacted(prefix):
    assert canonical.redact_text("a" * prefix + "secret") == "[REDACTED]"
    assert canonical.redact_text("A" * prefix + "SECRET") == "[REDACTED]"


def test_a_long_run_followed_by_an_assignment_is_cut_at_its_last_dash_as_the_pattern_cuts_it():
    """A key of 65 or more characters that holds ``secret`` and ends in a dash: Requisition's pattern redacts the key up
    to its last dash (the value after it is redacted by the assignment step); the key is not left whole."""
    key = "ab" * 40 + "secret-"
    assert canonical.redact_text(key + ":v") == "[REDACTED]-:[REDACTED]"
    assert canonical.redact_text("A" * 70 + "SECRET-x-" + ":v") == "[REDACTED]-:[REDACTED]"
    assert canonical.redact_text("A" * 70 + "SECRET" + ":v") == "A" * 70 + "SECRET:[REDACTED]"


def test_what_the_pattern_would_redact_is_not_left_in_the_output_on_generated_strings():
    """Differential against Requisition's bare-secret pattern (unbounded prefix): after this port's redaction, that
    pattern finds nothing left to redact, whatever the lengths of the runs (more may be redacted, never less)."""
    import random
    import re

    old = re.compile(
        rb"(?<![\w./])(?:[a-z0-9_\-]*secret[a-z0-9_\-]*|[A-Z0-9_\-]*SECRET[A-Z0-9_\-]*)"
        rb"(?![\w./])(?!\"?\s*(?:=>|:=|[:=])\s*\"?\[REDACTED\])"
    )
    toks = ["secret", "SECRET", "Secret", "token", "password", "api_key", "=", ":", ": ", "=>", '"', " ", "a", "b", "A",
            "Z", "0", "-", "_", ".", "/", "[REDACTED]", "x-", "-x", "cookie", "\n", ",", "ab" * 20, "AB" * 20, "a" * 30]
    rng = random.Random(20261214)
    for _ in range(60000):
        text = "".join(rng.choice(toks) for _ in range(rng.randint(1, 14)))
        out = canonical.redact_text(text)
        assert old.sub(b"X", out.encode()) == out.encode(), (text, out)


def test_a_long_key_holding_both_words_is_cut_at_the_last_dash_after_the_first_word():
    key = "A" * 70 + "SECRET-" + "a" * 30 + "secret"
    assert canonical.redact_text(key + ":v") == "[REDACTED]-" + "a" * 30 + "secret:[REDACTED]"
