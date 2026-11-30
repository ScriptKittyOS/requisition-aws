# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""An entry point refuses to start on a REQUISITION_* variable this package does not read (parity with TypeScript).

The round-2 review: TypeScript refuses a configuration member it does not read; Python ignored an unknown or
misspelled ``REQUISITION_*`` variable (``REQUISITION_REQUIRE_PQQ=0`` was silently ignored). Now
``interceptor.from_env`` and ``mcp_target.from_env`` refuse to start on any ``REQUISITION_*`` name outside the
package-wide set of names it reads (``settings.KNOWN_SETTINGS``: every form, the Lambda entry, the demos, the
Dockerfile), naming it. The set is package-wide, not per form, so one environment shared by the interceptor, the
target and the demos does not break: a name read only by another form of this package is accepted. When both
``REQUISITION_TARGET_CALLER_HEADER`` (the interceptor) and ``REQUISITION_CALLER_HEADER`` (the target) are set and
name different headers, each entry point warns at start (the target would refuse every call)."""

import pathlib
import re

import pytest

from requisition_aws import settings

from .test_setting_values import BUILDERS

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("entry", sorted(BUILDERS))
@pytest.mark.parametrize("name", ["REQUISITION_REQUIRE_PQQ", "REQUISITION_URLS", "REQUISITION_ALLOW_ANYTHING",
                                  "REQUISITION_"])
def test_an_unknown_requisition_variable_refuses_to_start_naming_it(fake, tmp_path, entry, name):
    make, build = BUILDERS[entry]
    with pytest.raises(settings.SettingError) as error:
        build(make(fake, tmp_path, **{name: "1"}))
    assert str(error.value).startswith(name + " ")


@pytest.mark.parametrize("entry", sorted(BUILDERS))
def test_a_variable_another_form_of_this_package_reads_is_accepted(fake, tmp_path, entry):
    # the positive control: one environment shared by the forms and the demos
    make, build = BUILDERS[entry]
    shared = {"REQUISITION_GATEWAY_ID": "gw-1", "REQUISITION_TARGET_ID": "t-1", "REQUISITION_LEDGER": str(tmp_path / "l"),
              "REQUISITION_DEMO_DIR": str(tmp_path), "REQUISITION_LAB_KEY_FILE": "k", "REQUISITION_SECRET_ARN": "arn",
              "OTHER_TOOL_SETTING": "x"}
    build(make(fake, tmp_path, **shared))


def test_every_requisition_name_the_package_reads_or_documents_is_known():
    files = [p for d in ("requisition_aws", "deploy", "demo", "bin") for p in (ROOT / d).rglob("*")
             if p.is_file() and p.suffix in (".py", ".sh", "") and "__pycache__" not in p.parts and "vendor" not in p.parts]
    names = set()
    for path in files:
        names |= set(re.findall(r"REQUISITION_[A-Z0-9_]*[A-Z0-9]", path.read_text(errors="replace")))
    names -= {"REQUISITION_JWT"}  # "REQUISITION_JWT_*" in a docstring
    assert names - settings.KNOWN_SETTINGS == set()


@pytest.mark.parametrize("entry", sorted(BUILDERS))
def test_two_caller_header_names_that_differ_warn_at_start(fake, tmp_path, entry, caplog):
    make, build = BUILDERS[entry]
    with caplog.at_level("WARNING"):
        build(make(fake, tmp_path, REQUISITION_TARGET_CALLER_HEADER="X-Other-Caller",
                   REQUISITION_CALLER_HEADER="X-Requisition-Caller"))
    assert any("REQUISITION_TARGET_CALLER_HEADER" in r.getMessage() and "REQUISITION_CALLER_HEADER" in r.getMessage()
               for r in caplog.records if r.levelname == "WARNING")
    caplog.clear()
    with caplog.at_level("WARNING"):
        build(make(fake, tmp_path, REQUISITION_TARGET_CALLER_HEADER="x-requisition-caller",
                   REQUISITION_CALLER_HEADER="X-Requisition-Caller"))  # the same header (names are case-insensitive)
    assert not any("REQUISITION_TARGET_CALLER_HEADER" in r.getMessage() for r in caplog.records)
