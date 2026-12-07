# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The files this package trusts (the idempotency store, its lock file, the target's refund ledger) live in a folder
of this account that no other account may write, and are never read or written through a link.

Another account of a shared host could otherwise make the folder first (the defaults are under /tmp) and plant a store
row (a ``ran`` claim refuses a call; a planted position makes a genuine record read as equivocation evidence) or a
link at the ledger, which an append then writes through. Another account is played here by the folder's mode, by a
link, and by the account the folder's owner is compared with (``os.getuid`` answering another uid)."""

import json
import os
import stat

import pytest

from requisition_aws.mcp_target import Ledger
from requisition_aws.store import Store


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def refused(call):
    with pytest.raises(OSError) as raised:
        call()
    return str(raised.value)


def test_a_folder_made_for_the_store_and_its_files_are_this_accounts_alone(tmp_path):
    folder = tmp_path / "state"
    store = Store(str(folder / "store.json"))
    with store._transaction() as data:
        data["ran"]["x"] = 1
    assert mode(folder) == 0o700
    assert mode(folder / "store.json") == 0o600
    assert mode(folder / "store.json.lock") == 0o600
    ledger = Ledger(str(tmp_path / "ledger" / "refund-ledger.jsonl"))
    assert ledger.append({"event": "REFUND SENT"}) == 1
    assert mode(tmp_path / "ledger") == 0o700 and mode(tmp_path / "ledger" / "refund-ledger.jsonl") == 0o600


@pytest.mark.parametrize("folder_mode", [0o777, 0o757])
def test_a_folder_every_account_may_write_is_refused(tmp_path, folder_mode):
    folder = tmp_path / "shared"
    folder.mkdir()
    folder.chmod(folder_mode)
    assert "every account may write" in refused(lambda: Store(str(folder / "store.json")))
    assert "every account may write" in refused(lambda: Ledger(str(folder / "refund-ledger.jsonl")))
    assert sorted(os.listdir(folder)) == []


def test_a_folder_another_account_owns_is_refused_and_its_rows_are_never_read(tmp_path, monkeypatch):
    folder = tmp_path / "requisition-aws"
    folder.mkdir(mode=0o700)
    (folder / "store.json").write_text(json.dumps({"ran": {"statement-1": {"at": 1}}}))
    os.chmod(folder / "store.json", 0o600)
    monkeypatch.setattr(os, "getuid", lambda: os.stat(folder).st_uid + 1)
    assert "owned by another account" in refused(lambda: Store(str(folder / "store.json")))
    assert "owned by another account" in refused(lambda: Ledger(str(folder / "refund-ledger.jsonl")))


def test_a_link_at_the_ledger_is_never_written_through(tmp_path):
    folder = tmp_path / "state"
    folder.mkdir(mode=0o700)
    victim = tmp_path / "victim.txt"
    victim.write_text("original line\n")
    os.symlink(victim, folder / "refund-ledger.jsonl")
    ledger = Ledger(str(folder / "refund-ledger.jsonl"))
    assert "a link" in refused(lambda: ledger.append({"event": "REFUND SENT"}))
    assert victim.read_text() == "original line\n"


def test_a_link_at_the_store_or_its_lock_is_refused(tmp_path):
    folder = tmp_path / "state"
    folder.mkdir(mode=0o700)
    victim = tmp_path / "victim.json"
    victim.write_text(json.dumps({"ran": {"statement-1": {"at": 1}}}))
    os.chmod(victim, 0o600)
    os.symlink(victim, folder / "store.json")
    store = Store(str(folder / "store.json"))

    def write():
        with store._transaction() as data:
            data["ran"]["x"] = 1

    assert "a link" in refused(write)
    os.unlink(folder / "store.json")
    os.unlink(folder / "store.json.lock")  # made, this account's own, by the refused write's lock
    os.symlink(victim, folder / "store.json.lock")
    assert "a link" in refused(write)
    assert json.loads(victim.read_text()) == {"ran": {"statement-1": {"at": 1}}}


def test_a_store_file_others_may_read_or_write_is_refused(tmp_path):
    folder = tmp_path / "state"
    folder.mkdir(mode=0o700)
    (folder / "store.json").write_text("{}")
    os.chmod(folder / "store.json", 0o664)
    store = Store(str(folder / "store.json"))

    def read():
        with store._transaction():
            pass

    assert "wider than 600" in refused(read)


def test_a_link_at_the_folder_is_refused(tmp_path):
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    os.symlink(private, tmp_path / "state")
    assert "a link, not a folder" in refused(lambda: Store(str(tmp_path / "state" / "store.json")))
    assert "a link, not a folder" in refused(lambda: Ledger(str(tmp_path / "state" / "refund-ledger.jsonl")))
    assert os.listdir(private) == []


def test_a_folder_another_group_may_write_is_refused(tmp_path, monkeypatch):
    folder = tmp_path / "grouped"
    folder.mkdir()
    folder.chmod(0o770)
    Store(str(folder / "store.json"))  # its own group: trusted to that group
    monkeypatch.setattr(os, "getgid", lambda: os.stat(folder).st_gid + 1)
    assert "not this process's own" in refused(lambda: Store(str(folder / "store.json")))


def test_a_file_another_account_owns_is_refused_on_its_descriptor(tmp_path, monkeypatch):
    from requisition_aws import safefile

    path = tmp_path / "store.json"
    path.write_text("{}")
    os.chmod(path, 0o600)
    assert safefile.read_bytes(str(path)) == b"{}"
    monkeypatch.setattr(os, "getuid", lambda: os.stat(path).st_uid + 1)
    assert "owned by another account" in refused(lambda: safefile.read_bytes(str(path)))


def test_a_store_name_that_is_not_a_regular_file_is_refused(tmp_path):
    folder = tmp_path / "state"
    folder.mkdir(mode=0o700)
    (folder / "store.json").mkdir(mode=0o700)
    store = Store(str(folder / "store.json"))

    def read():
        with store._transaction():
            pass

    assert "not a regular file" in refused(read)
