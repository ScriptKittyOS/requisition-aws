#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
# Builds the release files of COMMIT into OUT (a new folder): the source distribution and the wheel. The sources are
# `git archive COMMIT`, unpacked into a new folder beside OUT, so nothing in the working tree (a virtual environment,
# caches, files git ignores) can reach the build. The build backend is hatchling 1.29.0 (pyproject.toml), with its own
# dependencies pinned by version and SHA-256 in build-constraints.txt; the frontend is uv 0.13.4. The build is
# reproducible: hatchling writes fixed timestamps, sorted entries and fixed permissions unless SOURCE_DATE_EPOCH says
# otherwise, so SOURCE_DATE_EPOCH is removed from the environment here.
# RELEASE_BUILD_OFFLINE=1 builds from uv's cache without the hash check (a local rehearsal on a machine that already
# holds those exact versions); the release workflow never sets it.
# Usage: build.sh COMMIT OUT
set -euo pipefail
# a file's permissions can reach the package (npm pack keeps them as they are on disk): the same for every build
umask 022
[ "$#" = 2 ] || { echo "usage: build.sh COMMIT OUT" >&2; exit 2; }
commit=$1
out=$2
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
[ ! -e "$out" ] || { echo "build.sh: $out already exists" >&2; exit 2; }
# `uv --version` adds the target ("uv 0.13.4 (x86_64-unknown-linux-gnu)"); `uv self version --short` is the number alone
uv_version=$(uv self version --short)
[ "$uv_version" = "0.13.4" ] || { echo "build.sh: uv $uv_version, the release is built with uv 0.13.4" >&2; exit 1; }
unset SOURCE_DATE_EPOCH
mkdir -p "$out"
out=$(cd "$out" && pwd)
src="$out.src"
mkdir "$src"
git -C "$root" archive "$commit" | tar -x -C "$src"
mode=(--build-constraints "$here/build-constraints.txt" --require-hashes)
if [ "${RELEASE_BUILD_OFFLINE:-}" = 1 ]; then
  mode=(--offline)
fi
(cd "$src" && uv build --no-config "${mode[@]}" --out-dir "$out" .)
# uv writes a .gitignore into the output folder; it is not a release file
rm -f "$out/.gitignore"
(cd "$out" && sha256sum -- *)
