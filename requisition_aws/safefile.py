# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The one way this package reads and writes a file it later trusts: the idempotency store, its lock file and the
target's refund ledger.

The folder: ``private_folder`` makes it (mode 0700) when it is absent, and refuses one that is a link, is not a
folder, is owned by another account, or may be written by another account: by every account (unless the sticky bit is
set), or by a group other than this process's own. A folder another account made first (``/tmp/requisition-aws``
made by someone else, with their files in it) is refused by name, never trusted.

The files: every open is ``O_NOFOLLOW`` (a link at the name is refused, never followed), and the file opened is
checked on its descriptor: a regular file, owned by this account, readable and writable by this account alone (mode
0600, set at its creation, never after). A file of another form, owner or mode is refused. A whole file is replaced
by a new file of a random name in the same folder (``O_CREAT | O_EXCL | O_NOFOLLOW``, mode 0600), written, synced and
renamed over it; the folder is then synced.

Every refusal is ``UnsafeFile`` (an ``OSError``), naming the path and the reason.
"""

from __future__ import annotations

import errno
import os
import stat

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class UnsafeFile(OSError):
    """A folder or file this package refuses to trust (its form, owner or mode)."""

    def __init__(self, path: str, reason: str):
        OSError.__init__(self, errno.EPERM, "%s: %s; refused" % (path, reason))
        self.path = path
        self.reason = reason


def _folder_refusal(info: os.stat_result) -> str | None:
    if not stat.S_ISDIR(info.st_mode):
        return "not a folder"
    if info.st_uid != os.getuid():
        return "owned by another account (uid %d)" % info.st_uid
    if info.st_mode & stat.S_IWOTH and not info.st_mode & stat.S_ISVTX:
        return "every account may write in it (mode %o)" % stat.S_IMODE(info.st_mode)
    if info.st_mode & stat.S_IWGRP and info.st_gid != os.getgid():
        return "the group %d, not this process's own, may write in it (mode %o)" % (info.st_gid,
                                                                                   stat.S_IMODE(info.st_mode))
    return None


def private_folder(path: str) -> str:
    """The folder ``path``, made with mode 0700 (and its missing parents with the process's default) when absent;
    refused (``UnsafeFile``) when it is a link or not a folder of this account that no other account may write."""
    path = os.path.abspath(path)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode):
        raise UnsafeFile(path, "a link, not a folder")
    refusal = _folder_refusal(info)
    if refusal is not None:
        raise UnsafeFile(path, refusal)
    return path


def _checked(descriptor: int, path: str) -> int:
    info = os.fstat(descriptor)
    refusal = None
    if not stat.S_ISREG(info.st_mode):
        refusal = "not a regular file"
    elif info.st_uid != os.getuid():
        refusal = "owned by another account (uid %d)" % info.st_uid
    elif stat.S_IMODE(info.st_mode) & 0o077:
        refusal = "mode %o, wider than 600" % stat.S_IMODE(info.st_mode)
    if refusal is not None:
        os.close(descriptor)
        raise UnsafeFile(path, refusal)
    return descriptor


def open_file(path: str, flags: int) -> int:
    """A descriptor of ``path`` opened with ``flags`` (``O_CREAT`` makes it with mode 0600), never through a link, and
    checked on the descriptor (above). ``FileNotFoundError`` when it is absent and not created; ``UnsafeFile`` for a
    link (``ELOOP``) or a file of another form, owner or mode."""
    try:
        descriptor = os.open(path, flags | NOFOLLOW | CLOEXEC, 0o600)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise UnsafeFile(path, "a link, never followed") from None
        raise
    return _checked(descriptor, path)


def read_bytes(path: str) -> bytes:
    """The bytes of ``path`` (``open_file`` with ``O_RDONLY``); ``FileNotFoundError`` when it is absent."""
    descriptor = open_file(path, os.O_RDONLY)
    with os.fdopen(descriptor, "rb") as handle:
        return handle.read()


def replace_bytes(path: str, data: bytes) -> None:
    """``path`` replaced, whole, by ``data``: a new file of a random name in its folder (``O_CREAT | O_EXCL |
    O_NOFOLLOW``, mode 0600), written, synced and renamed over it; then the folder is synced. A refusal removes the new
    file and leaves ``path`` as it was."""
    folder = os.path.dirname(os.path.abspath(path))
    temporary = os.path.join(folder, ".%s.%s.tmp" % (os.path.basename(path), os.urandom(8).hex()))
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | NOFOLLOW | CLOEXEC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    folder_descriptor = os.open(folder, os.O_RDONLY | CLOEXEC)
    try:
        os.fsync(folder_descriptor)
    finally:
        os.close(folder_descriptor)
