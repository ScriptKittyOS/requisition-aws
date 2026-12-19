# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The byte copy of the offline verifier kit's files (tests/fixtures/kit-verifier/) is the one its PROVENANCE.md records:
every file the provenance lists has the listed SHA-256, and no other file is in the folder. The conformance corpus and
the held-state tests run through this copy, so a one-line change to one of its files must fail here."""

import hashlib
import pathlib
import re
import shutil

FOLDER = pathlib.Path(__file__).resolve().parent / "fixtures" / "kit-verifier"
LINE = re.compile(r"^([0-9a-f]{64})  (\S+)$", re.M)


def faults(folder):
    """What differs between the files of ``folder`` and the sums its PROVENANCE.md lists (an empty list: nothing)."""
    recorded = dict((name, digest) for digest, name in LINE.findall((folder / "PROVENANCE.md").read_text(encoding="utf-8")))
    found = {}
    for path in sorted(folder.rglob("*")):
        if path.is_file() and path.name != "PROVENANCE.md":
            found[path.relative_to(folder).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    out = ["no file is listed in PROVENANCE.md"] if not recorded else []
    out += ["%s: listed but not in the folder" % name for name in sorted(set(recorded) - set(found))]
    out += ["%s: in the folder but not listed" % name for name in sorted(set(found) - set(recorded))]
    out += ["%s: sha256 %s, listed %s" % (name, found[name], recorded[name]) for name in sorted(set(found) & set(recorded))
            if found[name] != recorded[name]]
    return out


def test_the_kit_verifier_copy_is_the_one_its_provenance_records():
    assert faults(FOLDER) == []


def test_the_check_refuses_a_changed_a_missing_and_an_added_file(tmp_path):
    for change, expected in [
        (lambda f: (f / "lab-verify").write_bytes((f / "lab-verify").read_bytes() + b"#\n"), "lab-verify: sha256"),
        (lambda f: (f / "vendor" / "mldsa.py").unlink(), "vendor/mldsa.py: listed but not in the folder"),
        (lambda f: (f / "extra.py").write_bytes(b"x"), "extra.py: in the folder but not listed"),
        (lambda f: (f / "PROVENANCE.md").write_text("no sums\n", encoding="utf-8"), "no file is listed"),
    ]:
        copy = tmp_path / expected.split(":")[0].replace(" ", "-").replace("/", "-")
        shutil.copytree(FOLDER, copy)
        change(copy)
        assert any(expected in fault for fault in faults(copy)), (expected, faults(copy))
