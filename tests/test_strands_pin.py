# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The Strands version the hook trusts is the version the package installs.

The Strands hook reads Strands' private middleware registry and trusts it on ``SUPPORTED_STRANDS`` only: any other
installed version cancels every registered tool call (strands_hook.py). So the ``strands`` extra and the ``dev``
group pin exactly that version, ``uv.lock`` records the same pin and resolves it, and the README says so; this test
keeps the four from drifting apart."""

import pathlib
import tomllib

from requisition_aws.strands_hook import SUPPORTED_STRANDS

ROOT = pathlib.Path(__file__).resolve().parent.parent
PIN = f"strands-agents=={SUPPORTED_STRANDS}"


def strands_entries(requirements):
    return [r for r in requirements if r.split("=")[0].split("[")[0].split(">")[0].split("<")[0].strip() == "strands-agents"]


def test_the_extra_and_the_dev_group_pin_the_supported_strands():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert strands_entries(config["project"]["optional-dependencies"]["strands"]) == [PIN]
    assert strands_entries(config["dependency-groups"]["dev"]) == [PIN]


def test_the_lock_records_the_pin_and_resolves_the_supported_strands():
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    (project,) = [p for p in lock["package"] if p["name"] == "requisition-aws"]
    specs = [d for d in project["metadata"]["requires-dist"] if d["name"] == "strands-agents"]
    dev_specs = [d for d in project["metadata"]["requires-dev"]["dev"] if d["name"] == "strands-agents"]
    assert [d.get("specifier") for d in specs] == [f"=={SUPPORTED_STRANDS}"]
    assert [d.get("specifier") for d in dev_specs] == [f"=={SUPPORTED_STRANDS}"]
    assert [p["version"] for p in lock["package"] if p["name"] == "strands-agents"] == [SUPPORTED_STRANDS]


def test_the_readme_says_the_hook_requires_exactly_that_version():
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert f"requires exactly `strands-agents` {SUPPORTED_STRANDS}" in text
