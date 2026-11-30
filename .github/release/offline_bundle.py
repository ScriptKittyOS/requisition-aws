# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Writes the release's offline bundles, one per platform in offline-bundle.list:
requisition_aws-VERSION-offline-PLATFORM.tar.gz holds the package wheel, the wheel of every dependency, a
requirements.txt that pins each of them by SHA-256, a SHA256SUMS of the bundle's files and a README.md that says how to
check and install it. Standard library only.

Every dependency wheel is named in offline-bundle.list and found in uv.lock, which gives its URL and SHA-256; a
download whose SHA-256 differs is refused. So the inputs are fixed by digest, and the archive is written reproducibly
(entries in a fixed order, the time 1980-01-01, owner 0/0 without names, permissions 0644, a gzip header without name
or time): the same tree gives the same bundle bytes.

  python3 -I offline_bundle.py VERSION PACKAGE_WHEEL OUT_DIR [--wheel-dir DIR] [--dry-run]

--wheel-dir reads the dependency wheels from DIR instead of downloading them (still checked by SHA-256); --dry-run
prints the selection with its digests and writes nothing. The only network use is the download from the URLs in
uv.lock (files.pythonhosted.org)."""

import argparse
import gzip
import hashlib
import io
import pathlib
import re
import sys
import tarfile
import tomllib
import urllib.request

FIXED_TIME = 315532800  # 1980-01-01T00:00:00Z
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def lock_files():
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    files = {}
    for package in lock["package"]:
        for wheel in package.get("wheels", []):
            name = wheel["url"].rsplit("/", 1)[1]
            algorithm, _, digest = wheel["hash"].partition(":")
            if algorithm != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise SystemExit(f"uv.lock: {name}: not a sha256 hash")
            files[name] = (package["name"], package["version"], wheel["url"], digest)
    return files


def selection():
    bundles = {}
    for line in (HERE / "offline-bundle.list").read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        platform, name = line.split()
        bundles.setdefault(platform, []).append(name)
    return bundles


def fetch(url, digest, wheel_dir):
    name = url.rsplit("/", 1)[1]
    if wheel_dir:
        data = (pathlib.Path(wheel_dir) / name).read_bytes()
    else:
        if not url.startswith("https://files.pythonhosted.org/"):
            raise SystemExit(f"{name}: refusing to download from {url}")
        with urllib.request.urlopen(url, timeout=120) as answer:
            data = answer.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"{name}: SHA-256 {hashlib.sha256(data).hexdigest()} is not uv.lock's {digest}")
    return data


def readme(version, platform, python_tags):
    return f"""# requisition-aws {version}: offline bundle for {platform}

Everything needed to install requisition-aws {version} without network access on Linux ({platform}, glibc 2.17 or
later) with CPython {", ".join(python_tags)}: the package wheel, the wheel of each dependency (cryptography and,
through it, cffi and pycparser), and `requirements.txt`, which pins each of them by SHA-256.

## Check the bundle

1. The bundle file itself: its SHA-256 is listed in `RELEASE-SHA256SUMS` of the release, which is signed with
   ML-DSA-87 by the release key and covered by the release's build provenance attestation (`SECURITY.md` of the
   repository, "Verify this release").
2. The files inside it, here:

       sha256sum --strict -c SHA256SUMS

## Install

    python3 -m venv .venv
    .venv/bin/pip install --no-index --find-links wheels --require-hashes -r requirements.txt

pip installs only files whose SHA-256 `requirements.txt` lists, and `--no-index` keeps it off the network.

Each wheel carries its own licence in its metadata and licence files. requisition-aws is Apache-2.0 AND (CC0-1.0 OR
0BSD) for the vendored ML-DSA verifier (its wheel carries `LICENSE`, `NOTICE` and `LICENSE.mldsa`).
"""


def write_tar(path, prefix, members):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in members:
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size, info.mtime, info.mode = len(data), FIXED_TIME, 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    with open(path, "wb") as handle:
        with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=handle, mtime=0) as gz:
            gz.write(raw.getvalue())


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("version")
    parser.add_argument("package_wheel")
    parser.add_argument("out_dir")
    parser.add_argument("--wheel-dir")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    files = lock_files()
    package_wheel = pathlib.Path(args.package_wheel)
    package_data = package_wheel.read_bytes()
    for platform, names in selection().items():
        chosen = []
        for name in names:
            if name not in files:
                raise SystemExit(f"offline-bundle.list: {name} is not a wheel in uv.lock")
            chosen.append((name,) + files[name])
        python_tags = sorted({m.group(1) for n, *_ in chosen for m in [re.search(r"-cp3(1[0-9])-cp3\1-", n)] if m},
                             key=int)
        python_tags = [f"3.{t}" for t in python_tags]
        if args.dry_run:
            for name, package, version, url, digest in chosen:
                print(f"{platform} {package}=={version} {name} {digest}")
            continue
        wheels = [(f"wheels/{package_wheel.name}", package_data)]
        pins = {"requisition-aws": (args.version, [hashlib.sha256(package_data).hexdigest()])}
        for name, package, version, url, digest in chosen:
            wheels.append((f"wheels/{name}", fetch(url, digest, args.wheel_dir)))
            pins.setdefault(package, (version, []))[1].append(digest)
        requirements = "".join(
            f"{package}=={version} " + " ".join(f"--hash=sha256:{d}" for d in sorted(digests)) + "\n"
            for package, (version, digests) in sorted(pins.items()))
        members = sorted(wheels) + [("README.md", readme(args.version, platform, python_tags).encode()),
                                    ("requirements.txt", requirements.encode())]
        sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(members))
        members = sorted(members + [("SHA256SUMS", sums.encode())])
        prefix = f"requisition_aws-{args.version}-offline-{platform}"
        write_tar(pathlib.Path(args.out_dir) / f"{prefix}.tar.gz", prefix, members)
        print(f"wrote {prefix}.tar.gz ({len(wheels)} wheels)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
