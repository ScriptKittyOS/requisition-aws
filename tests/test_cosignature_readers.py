# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""ONE RECORD, ONE ANSWER has one reader per program: the library's (requisition_aws/gate.py: cosignature_of,
read_record_file, the answer's co-signature) and the two command-line verifiers' own (bin/verify_offline.py,
bin/verify_chain.py, which read record files by the same rule). Every other module, script and demo of this package
takes the co-signature the library read (``Decision.cosignature``, or a record of ``Gate.outcome_records``, named
``rec``), never the member ``cosignature`` of an answer or a record file as it was sent: a raw read would keep a value
that is no co-signature, or a second co-signature, as given."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
READERS = {"requisition_aws/gate.py", "bin/verify_offline.py", "bin/verify_chain.py"}
# a read of the member "cosignature": .get("cosignature" ...) or ["cosignature"], with the name read from
READ = re.compile(r"""([A-Za-z_][A-Za-z0-9_.]*)\s*(?:\.get\(\s*|\[\s*)["']cosignature["']""")


def reads():
    out = []
    for folder in ("requisition_aws", "bin", "deploy", "demo"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            if rel in READERS:
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for match in READ.finditer(line):
                    out.append((rel, number, match.group(1)))
    return out


def test_no_module_outside_the_readers_reads_the_raw_cosignature_member():
    found = reads()
    raw = [r for r in found if r[2] != "rec"]
    assert raw == [], raw
    # the census sees the reads it allows (a regex that matched nothing would pass in silence)
    assert {r[0] for r in found} >= {"requisition_aws/demo_flow.py", "requisition_aws/strands_hook.py",
                                     "requisition_aws/target_flow.py"}, found


def test_the_census_finds_a_raw_read():
    assert READ.search('"cosignature": d.response.get("cosignature")}').group(1) == "d.response"
    assert READ.search("x = answer['cosignature']").group(1) == "answer"
    assert READ.search('rec["cosignature"]').group(1) == "rec"
