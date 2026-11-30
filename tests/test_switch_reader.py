# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The settings the finding's table still showed open after the first switch fix.

The finding's table (rerun on this tree with the single-instance opt-in): the switches, the
seconds and the caller source refuse every garbled value, but

* ``REQUISITION_ACCEPT_SIGNERS`` was trimmed and split leniently: ``' any '`` read as ``any`` (every signer accepted:
  the loosest setting, from a padded value), ``'kms, lab'`` as ``{kms, lab}``, ``'kms,any'`` as the labels
  ``{kms, any}``, ``'ANY'`` and ``'*'`` as labels;
* ``REQUISITION_GATEWAY_ID`` took ``' '`` (it is part of every call key and catalog mark), and the target's
  ``REQUISITION_TARGET_ID`` took any text;
* ``MCP_PORT`` was read with ``int()``, which takes ``' 8000'``, ``'+8000'``, ``'8_000'`` and other scripts' digits.

Now each goes through one reader in ``settings.py`` with a closed set; anything else refuses to start, naming the
variable (never its value: the log rule of settings.py)."""

import pytest

from requisition_aws.keys import KeyRegistry

from .test_setting_values import BUILDERS, accepted, assert_every_value_refused, case_variants, padded

BAD_SIGNERS = sorted({"", " ", ",", "kms,", ",kms", "kms,,dev", "kms, dev", "kms ,dev", "*", "kms;dev",
                      "kms dev", "ANY", "Any", "aNY", "kms,any", "any,kms", "any,any", "KMS", "Kms", "kés",
                      "ｋｍｓ", "kms​", '"kms"', "-kms", ".kms"}
                     | set(padded("any")) | set(padded("kms")) | set(padded("dev,kms")))
BAD_IDS = sorted({"", " ", "\t", "gw 1", "gw\n1", "gw 1", "gw-é", "x" * 257} | set(padded("gw-1")))
BAD_PORTS = sorted({"", "0", "00", "65536", "99999", "-1", "+8000", "8_000", "8e3", "0x1f40", "8000.0", "80 00",
                    "२०००", "８０００", "port"} | set(padded("8000")))


@pytest.mark.parametrize("entry", sorted(BUILDERS))
def test_the_accepted_signers_refuse_anything_but_any_or_a_plain_list_of_labels(fake, tmp_path, entry):
    assert_every_value_refused(fake, tmp_path, entry, "REQUISITION_ACCEPT_SIGNERS", BAD_SIGNERS)


def test_a_padded_any_never_accepts_every_signer(fake, tmp_path):
    # the finding's row: REQUISITION_ACCEPT_SIGNERS = ' any ' -> accept_signers=None (the loosest)
    make, build = BUILDERS["interceptor"]
    for value in (" any ", "any ", " any", "any\n", "\tany"):
        result = accepted(build, make(fake, tmp_path, REQUISITION_ACCEPT_SIGNERS=value))
        assert isinstance(result, Exception), (value, "started")


def test_the_accepted_signers_take_any_and_plain_label_lists(fake, tmp_path):
    # the positive control, through KeyRegistry.from_env (the one reader both entry points use)
    path = tmp_path / "keys.json"
    path.write_text('{"entries": []}')
    read = lambda v: KeyRegistry.from_env({"REQUISITION_KEYS_FILE": str(path), "REQUISITION_ACCEPT_SIGNERS": v})  # noqa: E731
    assert KeyRegistry.from_env({"REQUISITION_KEYS_FILE": str(path)}).accept_signers == frozenset({"kms"})
    assert read("kms").accept_signers == frozenset({"kms"})
    assert read("dev,kms").accept_signers == frozenset({"dev", "kms"})
    assert read("kms.prod_1,lab-2").accept_signers == frozenset({"kms.prod_1", "lab-2"})
    assert read("any").accept_signers is None


def test_the_gateway_id_refuses_blank_padded_or_spaced_text(fake, tmp_path):
    assert_every_value_refused(fake, tmp_path, "interceptor", "REQUISITION_GATEWAY_ID", BAD_IDS)


def test_the_target_id_refuses_blank_padded_or_spaced_text(fake, tmp_path):
    assert_every_value_refused(fake, tmp_path, "mcp_target", "REQUISITION_TARGET_ID", BAD_IDS)


def test_the_ids_take_plain_printable_text(fake, tmp_path):
    make, build = BUILDERS["interceptor"]
    arn = "arn:aws:bedrock-agentcore:us-west-2:123456789012:gateway/gw-abc123"
    for value in ("gw-1", arn, "x" * 256):
        assert build(make(fake, tmp_path, REQUISITION_GATEWAY_ID=value)).gateway_id == value
    make, build = BUILDERS["mcp_target"]
    assert build(make(fake, tmp_path))[0].target_id == "requisition-target-local"
    assert build(make(fake, tmp_path, REQUISITION_TARGET_ID=arn))[0].target_id == arn


def test_the_target_port_refuses_anything_but_plain_digits_in_range(fake, tmp_path):
    assert_every_value_refused(fake, tmp_path, "mcp_target", "MCP_PORT", BAD_PORTS)


def test_the_target_port_takes_plain_digits_and_defaults_to_8000(fake, tmp_path):
    make, build = BUILDERS["mcp_target"]
    assert build(make(fake, tmp_path))[1]["port"] == 8000
    for value, port in (("8123", 8123), ("1", 1), ("65535", 65535)):
        assert build(make(fake, tmp_path, MCP_PORT=value))[1]["port"] == port


def test_case_variants_of_any_are_refused_not_read_as_labels(fake, tmp_path):
    make, build = BUILDERS["mcp_target"]
    for value in sorted(case_variants("any") - {"any"}):
        result = accepted(build, make(fake, tmp_path, REQUISITION_ACCEPT_SIGNERS=value))
        assert isinstance(result, Exception) and str(result).startswith("REQUISITION_ACCEPT_SIGNERS "), (value, result)
