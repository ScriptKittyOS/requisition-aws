#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Compares the files a release build wrote with the reviewed digests committed in RELEASE-SHA256SUMS. Fails closed:
# exit 0 only when DIR holds exactly the files RELEASE-SHA256SUMS names (no file missing, no other file) and each
# file's SHA-256 is the committed one. RELEASE-SHA256SUMS is in the format of `sha256sum` (one "<64 hex>  <name>" line
# per file, names without a folder), so a user can check downloaded files with `sha256sum -c RELEASE-SHA256SUMS`.
# Usage: check-sums.sh SUMS_FILE DIR
set -euo pipefail
[ "$#" = 2 ] || { echo "usage: check-sums.sh SUMS_FILE DIR" >&2; exit 2; }
sums=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
dir=$2
fail() { echo "check-sums: FAIL: $*" >&2; exit 1; }
[ -f "$sums" ] || fail "$1 is missing"
[ -d "$dir" ] || fail "$dir is not a folder"

expected=$(awk '{print $2}' "$sums" | LC_ALL=C sort)
while IFS= read -r line; do
  [[ "$line" =~ ^[0-9a-f]{64}\ \ [A-Za-z0-9._+-]+$ ]] || fail "$1: line is not '<64 hex>  <file name>': $line"
done < "$sums"
[ -n "$expected" ] || fail "$1 names no file"
[ "$(printf '%s\n' "$expected" | uniq -d)" = "" ] || fail "$1 names a file twice"
actual=$(cd "$dir" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | LC_ALL=C sort)
if [ -n "$(cd "$dir" && find . -mindepth 1 ! -type f -print -quit)" ]; then
  fail "$dir holds something that is not a plain file"
fi
if [ "$expected" != "$actual" ]; then
  diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
  fail "the built files are not the files $1 names (< named only, > built only)"
fi
(cd "$dir" && sha256sum --strict --check "$sums") || fail "a built file's SHA-256 is not the reviewed one"
echo "check-sums: PASS: $(printf '%s\n' "$expected" | wc -l) files, each equal to the reviewed SHA-256 in $(basename "$1")"
