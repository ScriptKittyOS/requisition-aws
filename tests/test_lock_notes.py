# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""LOCK-NOTES.md lists every package name uv.lock holds: a new name in the lock (a new dependency, or a new dependency
of a dependency) fails here until it is looked at and written there."""
import pathlib
import re
import tomllib

REPO = pathlib.Path(__file__).resolve().parent.parent


def _lock():
    return tomllib.loads((REPO / "uv.lock").read_text(encoding="utf-8"))["package"]


def _noted():
    text = (REPO / "LOCK-NOTES.md").read_text(encoding="utf-8")
    block = text.split("## Every package name in uv.lock\n", 1)[1]
    body = re.search(r"^```text\n(.*?)^```$", block, flags=re.M | re.S).group(1)
    names = [line.split()[0] for line in body.splitlines() if line.strip()]
    assert len(names) == len(set(names)), "a name is listed twice in LOCK-NOTES.md"
    return names


def test_every_package_name_in_the_lock_has_a_line_in_the_lock_notes_and_no_other():
    locked = {package["name"] for package in _lock()}
    noted = set(_noted())
    assert sorted(locked - noted) == [], "names in uv.lock with no line in LOCK-NOTES.md"
    assert sorted(noted - locked) == [], "names in LOCK-NOTES.md that uv.lock no longer holds"


def test_every_locked_package_comes_from_pypi_or_is_this_project():
    for package in _lock():
        source = package.get("source", {})
        if package["name"] == "requisition-aws":
            assert source == {"virtual": "."}
        else:
            assert source == {"registry": "https://pypi.org/simple"}, package["name"]


def test_the_lookalike_names_have_their_checked_entry():
    text = (REPO / "LOCK-NOTES.md").read_text(encoding="utf-8").split("## Every package name in uv.lock\n", 1)[0]
    for name in ("httpx2", "httpcore2", "mcp-types", "httpx2-jsfetch"):
        assert f"- `{name}` " in text, name
