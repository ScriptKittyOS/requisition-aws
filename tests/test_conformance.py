# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The offline verifiers' conformance corpus (tests/vectors/conformance/, a byte copy of the corpus every public
verifier runs; its README.md states the format and its tools/build.py --check regenerates it), run through this
package's three record checkers: the `offline` rows through bin/verify_offline.py with the offline verifier kit's lab-verify
(the committed copy, tests/fixtures/kit-verifier/), the `chain` rows through bin/verify_chain.py, and the `record` rows
through the gate's record path (gate._signed, the binding, KeyRegistry.check, Gate._cosigned).

The runner is tests/conformance_run.py (the same file Requisition runs its Python verifiers with). It exits 0 only when
the corpus is the one its MANIFEST.sha256 describes, every row of the surfaces asked for ran, and every row answered as
cases.json says: the verdict class, the code on a refusal or a usage error (a `lab_` code of bin/lab-verify answers the
row's code when the corpus's code table, codes.json, names that code as its `same_as`), the exit of the one exit table,
and the held-state file afterwards where the row names one.

One test per defect class, each added with the change that makes its rows answer; the last runs every row."""

import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CORPUS = ROOT / "tests" / "vectors" / "conformance"
RUNNER = ROOT / "tests" / "conformance_run.py"
# the offline verifier kit's lab-verify (with its verify_receipt.py): the verifier a relying party pairs with bin/verify_offline.py
LAB_VERIFY = ROOT / "tests" / "fixtures" / "kit-verifier" / "lab-verify"
SURFACES = ["--offline", str(ROOT / "bin" / "verify_offline.py"), "--offline-lab", str(LAB_VERIFY),
            "--chain", str(ROOT / "bin" / "verify_chain.py"), "--record-aws", str(ROOT)]

# the classes whose offline, chain and record rows this package answers as cases.json says
CLASSES = ("hands", "C14", "C8", "C7", "C5", "C4", "C10", "F", "C1", "W", "K", "R", "Q", "D", "V1D", "LK")


def run(out, *args, corpus=CORPUS):
    return subprocess.run([sys.executable, str(RUNNER), "--corpus", str(corpus), "--out", str(out), *args],
                          capture_output=True, text=True, timeout=3600)


def test_the_runner_gives_no_verdict_on_a_changed_corpus_nor_on_zero_rows(tmp_path):
    copy = tmp_path / "corpus"
    shutil.copytree(CORPUS, copy)
    (copy / "cases" / "args.json").write_bytes((copy / "cases" / "args.json").read_bytes() + b" ")
    done = run(tmp_path / "a", *SURFACES, corpus=copy)
    assert done.returncode == 4 and "differs: cases/args.json" in done.stdout, done.stdout + done.stderr
    done = run(tmp_path / "b", "--class", "no-such-class", *SURFACES)
    assert done.returncode == 1 and "no row ran: no verdict" in done.stdout, done.stdout + done.stderr


@pytest.mark.parametrize("name", CLASSES)
def test_every_offline_chain_and_record_row_of_the_class_answers_as_cases_json_says(tmp_path, name):
    done = run(tmp_path / "out", "--class", name, *SURFACES)
    assert done.returncode == 0 and "every row answered as cases.json says" in done.stdout, done.stdout[-6000:]


def test_every_offline_chain_and_record_row_of_the_corpus_answers_as_cases_json_says(tmp_path):
    """The whole corpus for this package's three surfaces, no class named: every row ran and answered."""
    done = run(tmp_path / "out", *SURFACES)
    assert done.returncode == 0 and "every row answered as cases.json says" in done.stdout, done.stdout[-6000:]
    assert "rows run: 1834 (chain 587, offline 653, record 594)" in done.stdout, done.stdout[-600:]


def test_every_class_of_the_corpus_has_one_definition_in_its_readme():
    """Every value of `class` in cases.json is a row of the corpus README's table "The classes", and every row of it is a
    class some row has: a new class cannot go undefined, and no label is defined that no row tests."""
    import json

    rows = json.loads((CORPUS / "cases.json").read_text(encoding="utf-8"))["cases"]
    section = (CORPUS / "README.md").read_text(encoding="utf-8").split("\n## The classes\n", 1)
    assert len(section) == 2, "the corpus README has no section \"The classes\""
    lines = [line for line in section[1].split("\n## ", 1)[0].splitlines() if line.startswith("| `")]
    defined = [line.split("`")[1] for line in lines]
    assert len(defined) == len(set(defined)), "a class defined twice: %s" % defined
    assert all(line.split("|")[2].strip() for line in lines), "a class row with no definition"
    used = {row["class"] for row in rows}
    assert used == set(defined), (sorted(used - set(defined)), sorted(set(defined) - used))


def test_every_count_of_the_corpus_in_the_changelog_and_readme_is_the_count_of_cases_json():
    """COUNTS IN PROSE: every count of the corpus CHANGELOG.md and README.md state (a count whose line names the
    conformance corpus: "N cases" is every row, "N `record` rows" the rows of the record surface) is the corpus's. Of
    CHANGELOG.md the newest section alone is read: an entry of a published release stays as it was published."""
    import json
    import re

    rows = json.loads((CORPUS / "cases.json").read_text(encoding="utf-8"))["cases"]
    want = {"cases": len(rows), "record": sum(1 for row in rows if row["surface"] == "record")}
    found, wrong = [], []
    for name in ("CHANGELOG.md", "README.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        if name == "CHANGELOG.md":
            first = text.find("\n## ")
            later = text.find("\n## ", first + 1)
            text = text if later == -1 else text[:later]
        for m in re.finditer(r"(\d[\d,]*)\s+(cases|`record`\s+rows)\b", text):
            end = text.find("\n", m.start())
            line = text[text.rfind("\n", 0, m.start()) + 1:len(text) if end == -1 else end]
            if "conformance corpus" not in line:
                continue
            kind = "cases" if m.group(2) == "cases" else "record"
            found.append(m.group(0))
            if int(m.group(1).replace(",", "")) != want[kind]:
                wrong.append("%s: %r (the corpus has %d)" % (name, " ".join(m.group(0).split()), want[kind]))
    assert found, "no count of the corpus found: the pattern no longer reads the text"
    assert wrong == []
