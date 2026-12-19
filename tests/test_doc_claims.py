# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""The documents of this repository agree with the files that decide what they state. Standard library only; reads
files, writes nothing. Each failure names the document and line. The rules are over text, not a reading of meaning:

R1  Keys. Every OpenPGP fingerprint (40 hexadecimal digits, joined or in the spaced form) and every SHA-256 or
    8-digit prefix (in backticks) of a key in RELEASE-KEYS.json, in either of its two forms (the SHA-256 of the raw
    public key, which must equal the file's key_sha256, and the SHA-256 of its DER SubjectPublicKeyInfo; upper or
    lower case) that a top-level document names is a key listed in
    RELEASE-SIGNERS or RELEASE-KEYS.json, or is in HISTORY_KEYS below. The unit that names a key is one paragraph, one
    list item, one table row or one code block. For a key listed as retired or standby the unit must contain that
    word; for a key listed as release, the sentence that names it must not call it retired; a status quoted in
    backticks after the word "status" must equal the status the file gives every key named in the same sentence (or,
    when that sentence names none, the sentence before it).
R2  The statuses present in RELEASE-KEYS.json, and in RELEASE-SIGNERS, are each named in the row or sentence of
    SECURITY.md that describes that file.
R3  The release file names the documents give (the table "What the release holds", and every file name in the
    documents that carries a version) are the names the release workflow attaches, derived from .github/workflows/
    release.yml and the scripts it calls; each attached name is in the table.
R4  The version of the package (pyproject.toml) is the version of every use of the current release in README.md,
    SECURITY.md and RELEASING.md (file names, tags, install lines, "The examples are for"), of the newest heading of
    CHANGELOG.md, and VERSIONS lists the versions published before this release, newest first, each version older
    than the package that CHANGELOG.md headed. In a table row or sentence that holds a registry address with a
    version (pypi.org, npmjs.com, hex.pm), every other version printed there equals the address's. Known limit:
    whether a version is already published cannot be known offline, so the VERSIONS rows are checked for form,
    order and completeness against CHANGELOG.md only.
R5  Each SHA-256 that SECURITY.md gives for a file of the checker (step 0) is the SHA-256 of that file here.
R6  Every relative link and anchor of the top-level documents resolves.
R7  Every SHA-256 (64 hexadecimal digits) a prose document prints in the same paragraph, list item or table row as the
    path of a file of this tree is the SHA-256 of one of those files. A digest beside no path of this tree is not
    judged; it is named in the test's output.
R8  No document holds a placeholder of the form @@DIGEST:name@@ (a release must not carry one).
"""

import base64
import hashlib
import json
import os
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent
NAME = "aws"
VERSION_FILE = "pyproject.toml"
VERSION_RE = re.compile(r'^version\s*=\s*"(\d+\.\d+\.\d+)"', re.M)
# the names this repository's own files and packages carry in a release file name, an install line or a registry address
OWN_NAMES = ["requisition_aws", "requisition-aws"]
# the address of this repository on GitHub (the part after github.com/)
OWN_SLUG = "ScriptKittyOS/requisition-aws"
# documents read for the uses of the current version
VERSION_DOCS = ["README.md", "SECURITY.md", "RELEASING.md"]
# files of other packages that the documents give names or digests for; none are files of this repository's release
COMPANION_FILES = {}
# Keys that the files do not list because they never signed a release of this package family; each with its reason.
HISTORY_KEYS = {
    "24FE4F05E3E8EC261462A0C782A67035D6287F15": "the personal key that signed the commits and tags up to release 0.2.0",
}
# DER SubjectPublicKeyInfo prefix of an ML-DSA-87 public key (the constant of .github/release/wrap_release_signature.py)
SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
SKIP_FOLDERS = {".git", "node_modules", ".venv", "__pycache__", "_build", "deps", "dist"}
STATUS_WORDS = ("release", "retired", "standby", "test")
HEX40 = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
HEX40_SPACED = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{4} ){9}[0-9A-Fa-f]{4}(?![0-9A-Fa-f])")
HEX64 = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
HEX8_QUOTED = re.compile(r"`([0-9A-Fa-f]{8})`")
SEMVER = r"\d+\.\d+\.\d+"
ASSET_EXT = r"(?:tar\.gz|tar|whl|tgz|cdx\.json)"


class Failures:
    def __init__(self):
        self.items = []

    def add(self, path, line, message):
        item = "%s:%d: %s" % (path, line, message)
        if item not in self.items:
            self.items.append(item)


def read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8") as handle:
        return handle.read()


def top_level_docs(root):
    return sorted(name for name in os.listdir(root) if name.endswith(".md") and os.path.isfile(os.path.join(root, name)))


# ---------------------------------------------------------------------------------------------------------------
# text units: a paragraph, a list item, a table row, or a fenced code block, each with its first line number

def units(text, code_lines=False):
    lines = text.split("\n")
    out = []
    i = 0
    item_start = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s")
    while i < len(lines):
        line = lines[i]
        if line.lstrip().startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].lstrip().startswith("```"):
                j += 1
            if code_lines:
                out.extend((n + 1, lines[n].strip()) for n in range(i + 1, j) if lines[n].strip())
            else:
                out.append((i + 1, " ".join(x.strip() for x in lines[i:j + 1])))
            i = j + 1
        elif not line.strip():
            i += 1
        elif line.lstrip().startswith("|"):
            out.append((i + 1, line.strip()))
            i += 1
        else:
            start = i
            j = i + 1
            while j < len(lines) and lines[j].strip() and not item_start.match(lines[j]) \
                    and not lines[j].lstrip().startswith(("```", "|")):
                j += 1
            out.append((start + 1, " ".join(x.strip() for x in lines[start:j])))
            i = j
    return out


def sentences(unit_text):
    return [s for s in re.split(r"(?<=[.!?])\s+(?=[A-Z`(])", unit_text) if s]


def collapse(text):
    return re.sub(r" {2,}", " ", text)


def key_refs(text, fprs, sha_map):
    """The keys a text names, as a list of (start, end, kind, canonical id)."""
    text = collapse(text)
    found = []
    for rx in (HEX40_SPACED, HEX40):
        for m in rx.finditer(text):
            found.append((m.start(), m.end(), "fpr", m.group(0).replace(" ", "").upper()))
    for m in HEX64.finditer(text):
        if m.group(0).lower() in sha_map:
            found.append((m.start(), m.end(), "sha", m.group(0).lower()))
    for m in HEX8_QUOTED.finditer(text):
        owners = [k for k in sha_map if k.startswith(m.group(1).lower())]
        if len(owners) == 1:
            found.append((m.start(), m.end(), "sha", owners[0]))
    return found


# ---------------------------------------------------------------------------------------------------------------

def load_keys(root, fail):
    """fingerprint -> status (RELEASE-SIGNERS) and key_sha256 -> status (RELEASE-KEYS.json)."""
    fprs, shas = {}, {}
    for number, line in enumerate(read(root, "RELEASE-SIGNERS").split("\n"), 1):
        if line.startswith("openpgp "):
            parts = line.split(None, 3)
            if len(parts) < 3 or not re.fullmatch(r"[0-9A-F]{40}", parts[1]):
                fail.add("RELEASE-SIGNERS", number, "a line that is not 'openpgp <fingerprint> <status> <label>'")
                continue
            fprs[parts[1]] = parts[2]
    data = json.loads(read(root, "RELEASE-KEYS.json"))
    for entry in data["keys"]:
        raw = base64.b64decode(entry["public_key"])
        if hashlib.sha256(raw).hexdigest() != entry["key_sha256"]:
            fail.add("RELEASE-KEYS.json", 1, "the key_sha256 %s is not the SHA-256 of the public_key it sits beside"
                     % entry["key_sha256"])
        # both forms of a key's SHA-256 are references to the key: the raw public key and its DER SubjectPublicKeyInfo
        shas[entry["key_sha256"]] = entry["status"]
        shas[hashlib.sha256(SPKI_PREFIX + raw).hexdigest()] = entry["status"]
    return fprs, shas


def check_keys(root, docs, fprs, shas, fail):
    word = {s: re.compile(r"\b%s\b" % s, re.I) for s in STATUS_WORDS}
    for doc in docs:
        text = read(root, doc)
        if doc == "VERSIONS":
            continue
        for line_no, unit in units(text):
            refs = key_refs(unit, fprs, shas)
            if not refs:
                continue
            for _, _, kind, ident in refs:
                status = fprs.get(ident) if kind == "fpr" else shas.get(ident)
                if kind == "fpr" and status is None:
                    if ident not in HISTORY_KEYS:
                        fail.add(doc, line_no, "names the key %s, which RELEASE-SIGNERS does not list and the test's "
                                 "history table does not hold" % ident)
                    continue
                if status in ("retired", "standby", "test") and not word[status].search(unit):
                    fail.add(doc, line_no, "names the key %s, which the file lists as %s, in a text that does not say "
                             "'%s'" % (ident[:12], status, status))
            if unit.startswith("```"):
                continue
            # sentences: what a sentence says of the keys it names
            sents = sentences(unit)
            sent_keys = [key_refs(s, fprs, shas) for s in sents]
            for idx, sentence in enumerate(sents):
                flat = collapse(sentence)
                for pos, end, kind, ident in sent_keys[idx]:
                    status = fprs.get(ident) if kind == "fpr" else shas.get(ident)
                    if status != "release":
                        continue
                    # "retired" just before the key ("the retired key `...`") or just after it ("`...` is retired",
                    # with no other noun "key" between them)
                    before = flat[max(0, pos - 30):pos]
                    later = [p for p, _, _, _ in sent_keys[idx] if p > pos]
                    tail = flat[end:(min(later) if later else len(flat))][:45]
                    called = word["retired"].search(before) or (
                        word["retired"].search(tail) and not re.search(r"\bkeys?\b", tail.split("retired")[0]))
                    if called:
                        fail.add(doc, line_no, "the sentence calls the release key %s retired: %s"
                                 % (ident[:12], sentence[:110]))
                for m in re.finditer(r"status\s+`(release|retired|standby|test)`", flat):
                    scope = sent_keys[idx] if sent_keys[idx] else (sent_keys[idx - 1] if idx > 0 else [])
                    own = idx if sent_keys[idx] else idx - 1
                    for _, kend, kind, ident in scope:
                        status = fprs.get(ident) if kind == "fpr" else shas.get(ident)
                        # the quote belongs to the key when no other key is named between them ("the retired key
                        # with the status `retired`" names another one)
                        between = flat[kend:m.start()] if own == idx else ""
                        if re.search(r"\bkeys?\b", re.sub(r"`[^`]*`", "", between)):
                            continue
                        if status is not None and status != m.group(1):
                            fail.add(doc, line_no, "quotes the status `%s` for the key %s, which the file lists as %s"
                                     % (m.group(1), ident[:12], status))


def check_key_file_rows(root, fprs, shas, fail):
    text = read(root, "SECURITY.md")
    row_keys = None
    row_signers = None
    for line_no, unit in units(text):
        if unit.startswith("| `RELEASE-KEYS.json`"):
            row_keys = (line_no, unit)
        if re.search(r"`RELEASE-SIGNERS` lists the OpenPGP keys", unit):
            row_signers = (line_no, [s for s in sentences(unit) if "`RELEASE-SIGNERS` lists the OpenPGP keys" in s][0])
    for label, found, statuses in (("RELEASE-KEYS.json", row_keys, set(shas.values())),
                                   ("RELEASE-SIGNERS", row_signers, set(fprs.values()))):
        if found is None:
            fail.add("SECURITY.md", 1, "no row or sentence that describes %s was found" % label)
            continue
        for status in sorted(statuses):
            if not re.search(r"\b%s\b" % status, found[1], re.I):
                fail.add("SECURITY.md", found[0], "describes %s without naming its status '%s' (the file lists "
                         "%s)" % (label, status, ", ".join(sorted(statuses))))


# ---------------------------------------------------------------------------------------------------------------
# R3: the release files

def asset_templates(root, version):
    """The file names (version replaced by {V}) the release workflow attaches to the GitHub release."""
    workflow = read(root, ".github/workflows/release.yml")
    lines = workflow.split("\n")
    start = next((i for i, l in enumerate(lines) if 'assets="$RUNNER_TEMP/assets"' in l), None)
    end = next((i for i, l in enumerate(lines) if "gh release create" in l and i > (start or 0)), None)
    if start is None or end is None:
        raise SystemExit("check-doc-claims: the release step that fills the assets folder was not found in release.yml")
    step = re.sub(r"\\\n\s*", " ", "\n".join(lines[start:end + 1]))
    fixed, folders = set(), set()
    for command in re.findall(r"\b(?:cp|mv)\s+[^\n;&|()]+", step):
        tokens = [t.strip('"') for t in command.split()[1:] if not t.startswith("-")]
        if not tokens or "$assets" not in tokens[-1]:
            continue
        target = tokens[-1].replace("${assets}", "$assets")
        sources = tokens[:-1]
        named = target.split("$assets/", 1)[1] if "$assets/" in target else ""
        for source in sources:
            base = os.path.basename(source)
            if base == "*":
                folders.add(os.path.basename(os.path.dirname(source)))
            elif named:
                fixed.add(named)
            else:
                fixed.add(base)
    fixed = {n.replace("$TAG", "v{V}") for n in fixed}
    # names the build steps and scripts write into those folders: file name templates that carry the version
    produced = set()
    scripts = [".github/workflows/release.yml"] + [".github/release/" + n for n in sorted(os.listdir(os.path.join(
        root, ".github/release"))) if n.endswith((".sh", ".py")) and not n.startswith(("test-", "check_workflow", "verify"))]
    placeholder = r"(?:\$\{?(?:VERSION|version)\}?|\{(?:args\.)?version\})"
    for rel in scripts:
        source = read(root, rel)
        for m in re.finditer(r"(?<![\w.$-])([A-Za-z][\w.-]*%s[\w.-]*\.%s)\b" % (placeholder, ASSET_EXT), source):
            produced.add(re.sub(placeholder, "{V}", m.group(1)))
        # a name built in a variable and used with its extension: name="Requisition-...-$version", "$name.tar.gz"
        for var, value in re.findall(r"^\s*(\w+)=\"?([^\s\"]*%s[^\s\"]*)\"?\s*$" % placeholder, source, re.M):
            for ext in re.findall(r"[{$]\{?%s\}?(\.%s)\b" % (var, ASSET_EXT), source):
                produced.add(re.sub(placeholder, "{V}", value) + ext)
    # only the files this repository's own packages carry the names of (not a tool the build downloads)
    produced = {n for n in produced if any(n.startswith(o + "-") for o in OWN_NAMES)}
    # a name built in a Python f-string variable and used with its extension: prefix = f"x-{args.version}-{platform}"
    for source in (read(root, rel) for rel in scripts):
        for var, value in re.findall(r'^\s*(\w+) = f"([^"]*\{(?:args\.)?version\}[^"]*)"', source, re.M):
            for ext in re.findall(r'f"\{%s\}(\.%s)"' % (var, ASSET_EXT), source):
                produced.add(re.sub(placeholder, "{V}", value) + ext)
    # a platform placeholder stands for each platform the offline bundle list names
    platforms = set()
    for name in sorted(os.listdir(os.path.join(root, ".github/release"))):
        if name.endswith(".list"):
            for line in read(root, ".github/release/" + name).split("\n"):
                if line.strip() and not line.startswith("#"):
                    platforms.add(line.split()[0])
    expanded = set()
    for name in produced:
        if "{platform}" in name:
            expanded |= {name.replace("{platform}", p) for p in platforms}
        else:
            expanded.add(name)
    produced = expanded
    if not any(f in folders for f in ("dist", "archive", "sbom")):
        raise SystemExit("check-doc-claims: the release step attaches none of the build folders")
    return fixed | produced


def norm_name(name, version):
    name = name.replace("<version>", "{V}").replace("<VERSION>", "{V}")
    name = re.sub(r"(?<![\d.])%s(?![\d])" % SEMVER, "{V}", name)
    return name


def doc_names(root, version):
    """(table names with line, other documented names with line and document)."""
    table = {}
    other = []
    text = read(root, "SECURITY.md")
    lines = text.split("\n")
    in_table = False
    for number, line in enumerate(lines, 1):
        if line.startswith("What the release holds"):
            in_table = True
            continue
        if in_table and line.startswith("|"):
            first = line.split("|")[1]
            for name in re.findall(r"`([^`]+)`", first):
                if name != "File":
                    table[norm_name(name, version)] = number
        elif in_table and table and not line.startswith("|"):
            in_table = False
    version_name = re.compile(r"(?<![\w.<>{}$/-])([A-Za-z0-9_][\w.-]*(?:<version>|%s)[\w.<>-]*\.%s|v(?:<version>|%s)\.provenance\.sigstore\.json)(?![\w])"
                              % (SEMVER, ASSET_EXT, SEMVER))
    for doc in ("README.md", "SECURITY.md", "RELEASING.md"):
        for number, line in enumerate(read(root, doc).split("\n"), 1):
            for m in version_name.finditer(line):
                other.append((norm_name(m.group(1), version), doc, number))
    # the install text of README.md: release files by their suffix (a detached signature, a bundle) too
    section = False
    for number, line in enumerate(read(root, "README.md").split("\n"), 1):
        if line.startswith("## "):
            section = line.startswith("## Install")
        if section:
            for m in re.finditer(r"`?([A-Za-z0-9_][\w.-]*\.(?:asc|sigstore\.json|mldsa87\.json|cdx\.json|sha256))`?", line):
                other.append((norm_name(m.group(1), version), "README.md", number))
    return table, other


def check_assets(root, version, fail):
    attached = asset_templates(root, version)
    table, other = doc_names(root, version)
    companions = set(COMPANION_FILES)
    tracked_docs = {n for n in os.listdir(root)}
    for name, number in sorted(table.items(), key=lambda kv: kv[1]):
        if name not in attached:
            fail.add("SECURITY.md", number, "the table lists %s, which the release workflow does not attach" % name)
    for name in sorted(attached):
        if name not in table:
            fail.add("SECURITY.md", 1, "the release workflow attaches %s, which the table 'What the release holds' "
                     "does not list" % name)
    for name, doc, number in other:
        if name in attached or name in companions or name in tracked_docs:
            continue
        fail.add(doc, number, "names the release file %s, which the release workflow does not attach" % name)


# ---------------------------------------------------------------------------------------------------------------
# R4: versions

def semver_key(v):
    return tuple(int(x) for x in v.split("."))


REGISTRY_ADDRESS = re.compile(r"(?:pypi\.org/project|npmjs\.com/package|hex\.pm/packages)/(@?[\w.-]+(?:/[\w.-]+)?)/(?:v/)?(%s)\b" % SEMVER)


def check_registry_versions(root, docs, fail):
    """In a table row or sentence that holds a registry address with a version, every other version printed in that
    row or sentence equals the address's version."""
    for doc in docs:
        for line_no, unit in units(read(root, doc)):
            scopes = [unit] if unit.startswith("|") else sentences(unit)
            for scope in scopes:
                addresses = list(REGISTRY_ADDRESS.finditer(scope))
                if not addresses:
                    continue
                wanted = {m.group(2) for m in addresses}
                for m in re.finditer(r"(?<![\w.-])v?(%s)(?![\w.-]*\w)" % SEMVER, scope):
                    if m.group(1) not in wanted:
                        fail.add(doc, line_no, "prints the version %s beside a registry address for %s: %s"
                                 % (m.group(1), ", ".join(sorted(wanted)), scope.strip()[:90]))
                if len(wanted) > 1:
                    fail.add(doc, line_no, "holds registry addresses for different versions: %s"
                             % ", ".join(sorted(wanted)))


def check_versions(root, version, fail):
    names = "|".join(re.escape(n) for n in OWN_NAMES)
    patterns = [
        (re.compile(r"(?<![\w.-])(?:%s)-(%s)(?:-[\w.]+)?\.%s\b" % (names, SEMVER, ASSET_EXT)), "file name"),
        (re.compile(r"(?<![\w.-])(?:%s)(?:==|@|/|/v/)(%s)\b" % (names, SEMVER)), "install line or registry address"),
        (re.compile(r"(?:hex\.info|hex\.package fetch) (?:%s) (%s)\b" % (names, SEMVER)), "registry command"),
        (re.compile(r"%s/(?:releases/tag|tree|releases/download)/v(%s)\b" % (re.escape(OWN_SLUG), SEMVER)), "release address"),
        (re.compile(r"[Tt]he examples are for (%s)\b" % SEMVER), "'the examples are for'"),
        (re.compile(r"\bv(%s)\.provenance\.sigstore\.json" % SEMVER), "attestation file name"),
        (re.compile(r"(?<![\w.-])v(%s) %s\b" % (SEMVER, SEMVER)), "tag and version"),
        (re.compile(r"(?<![\w.-])v%s (%s)\b" % (SEMVER, SEMVER)), "tag and version"),
    ]
    for doc in VERSION_DOCS:
        for number, line in enumerate(read(root, doc).split("\n"), 1):
            found = []
            for rx, what in patterns:
                for m in rx.finditer(line):
                    found.append((m.group(1), what))
            if doc == "SECURITY.md":
                for m in re.finditer(r"(?<![\w.-])v(%s)\b" % SEMVER, line):
                    found.append((m.group(1), "tag"))
            for value, what in found:
                if value != version:
                    fail.add(doc, number, "%s names %s, the package's own version is %s" % (what, value, version))
    check_registry_versions(root, VERSION_DOCS, fail)
    # CHANGELOG
    changelog = read(root, "CHANGELOG.md").split("\n")
    headings = [(n, m.group(1)) for n, l in enumerate(changelog, 1) for m in [re.match(r"## v?(%s)\b" % SEMVER, l)] if m]
    if not headings:
        fail.add("CHANGELOG.md", 1, "no release heading")
    elif headings[0][1] != version:
        fail.add("CHANGELOG.md", headings[0][0], "the newest heading is %s, the package's own version is %s"
                 % (headings[0][1], version))
    # VERSIONS
    rows, header = [], []
    for number, line in enumerate(read(root, "VERSIONS").split("\n"), 1):
        if line.startswith("#"):
            header.append((number, line))
        elif line.strip():
            m = re.match(r"(\d+\.\d+\.\d+(?:-\w+)?)\s*\|", line)
            if m:
                rows.append((number, m.group(1)))
    head_text = " ".join(l for _, l in header)
    if not re.search(r"published before the release that carries this file", head_text):
        fail.add("VERSIONS", header[0][0] if header else 1, "the header does not say that the rows are the versions "
                 "published before the release that carries the file")
    if re.search(r"\bevery (?:\w+ )?(?:published )?version\b(?! published before)", head_text) and \
            not re.search(r"published before", head_text):
        fail.add("VERSIONS", header[0][0] if header else 1, "the header says 'every published version' without 'before'")
    numeric = [(n, v) for n, v in rows if re.fullmatch(SEMVER, v)]
    if numeric and semver_key(numeric[0][1]) >= semver_key(version):
        fail.add("VERSIONS", numeric[0][0], "the top row %s is not older than the package's own version %s"
                 % (numeric[0][1], version))
    for (n1, v1), (n2, v2) in zip(numeric, numeric[1:]):
        if semver_key(v2) > semver_key(v1):
            fail.add("VERSIONS", n2, "row %s comes after %s: rows run newest first" % (v2, v1))
    listed = {v for _, v in numeric}
    for number, heading in headings:
        if heading != version and semver_key(heading) < semver_key(version) and heading not in listed:
            fail.add("CHANGELOG.md", number, "the release %s has a heading and no row in VERSIONS" % heading)


# ---------------------------------------------------------------------------------------------------------------
# R5: digests

def check_digests(root, fail):
    tracked = []
    for folder, folders, names in os.walk(root):
        folders[:] = [f for f in folders if f not in SKIP_FOLDERS]
        for n in names:
            tracked.append(os.path.relpath(os.path.join(folder, n), root))
    by_base = {}
    for rel in tracked:
        by_base.setdefault(os.path.basename(rel), []).append(rel)
    for number, line in enumerate(read(root, "SECURITY.md").split("\n"), 1):
        m = re.match(r'echo "([0-9A-Fa-f]{64})  <kit>/([^"]+)"', line)
        if not m:
            continue
        digest, path = m.group(1).lower(), m.group(2)
        candidates = [path] if os.path.isfile(os.path.join(root, path)) else by_base.get(os.path.basename(path), [])
        if not candidates:
            print("check-doc-claims: not checked: SECURITY.md:%d gives the SHA-256 of %s, a file this tree does not hold"
                  % (number, path))
            continue
        actual = {hashlib.sha256(open(os.path.join(root, c), "rb").read()).hexdigest() for c in candidates}
        if digest not in actual:
            fail.add("SECURITY.md", number, "gives %s for %s; the file here has %s" % (digest, path, sorted(actual)[0]))


# ---------------------------------------------------------------------------------------------------------------
# R6: links

def slug(heading):
    heading = re.sub(r"`", "", heading.strip().lower())
    heading = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    heading = re.sub(r"[^\w\- ]", "", heading, flags=re.U)
    return heading.replace(" ", "-")


def anchors_of(text):
    seen, out = {}, set()
    infence = False
    for line in text.split("\n"):
        if line.lstrip().startswith("```"):
            infence = not infence
        m = None if infence else re.match(r"#{1,6}\s+(.*?)\s*#*\s*$", line)
        if m:
            base = slug(m.group(1))
            count = seen.get(base, 0)
            out.add(base if count == 0 else "%s-%d" % (base, count))
            seen[base] = count + 1
    return out


def check_links(root, docs, fail):
    cache = {}
    for doc in docs:
        infence = False
        for number, line in enumerate(read(root, doc).split("\n"), 1):
            if line.lstrip().startswith("```"):
                infence = not infence
            if infence:
                continue
            for target in re.findall(r"\]\(([^)\s]+)\)", re.sub(r"`[^`]*`", "", line)):
                if re.match(r"[a-z][a-z0-9+.-]*:", target):
                    continue
                path, _, anchor = target.partition("#")
                full = os.path.join(root, os.path.dirname(doc), path) if path else os.path.join(root, doc)
                if path and not os.path.exists(full):
                    fail.add(doc, number, "the link %s points at a file that does not exist" % target)
                    continue
                if anchor and (not path or path.endswith(".md")):
                    if full not in cache:
                        cache[full] = anchors_of(open(full, encoding="utf-8").read())
                    if anchor not in cache[full]:
                        fail.add(doc, number, "the link %s points at a heading that does not exist" % target)


# ---------------------------------------------------------------------------------------------------------------
# R7: SHA-256 values printed beside the path of a file of this tree

def prose_docs(root):
    out = []
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(f for f in folders if f not in SKIP_FOLDERS)
        out += [os.path.relpath(os.path.join(folder, n), root) for n in sorted(names) if n.endswith(".md")]
    return out


def check_printed_digests(root, shas, fail, notes):
    cache = {}

    def digest_of(rel):
        if rel not in cache:
            with open(os.path.join(root, rel), "rb") as handle:
                cache[rel] = hashlib.sha256(handle.read()).hexdigest()
        return cache[rel]

    for doc in prose_docs(root):
        for line_no, unit in units(read(root, doc), True):
            digests = [d.lower() for d in HEX64.findall(unit) if d.lower() not in shas]
            if not digests:
                continue
            tokens = [t.strip(".,;:").lstrip("/") for t in re.findall(r"[\w./+-]+", unit)]
            folders_named = [t for t in tokens if t.endswith("/") and os.path.isdir(os.path.join(root, t))]
            paths = []
            for token in tokens:
                if "/" not in token and "." not in token:
                    continue
                tries = [token, os.path.normpath(os.path.join(os.path.dirname(doc), token))]
                tries += [os.path.join(f, token) for f in folders_named]
                for base in tries:
                    if os.path.isfile(os.path.join(root, base)):
                        if base not in paths:
                            paths.append(base)
                        break
            raw = read(root, doc).split("\n")
            for digest in dict.fromkeys(digests):
                at = next((n for n in range(line_no, len(raw) + 1) if digest in raw[n - 1].lower()), line_no)
                if not paths:
                    notes.append("not judged: %s:%d prints %s beside no path of this tree" % (doc, at, digest))
                    continue
                actual = [digest_of(p) for p in paths]
                if digest not in actual:
                    fail.add(doc, at, "prints %s beside %s; the SHA-256 of %s is %s"
                             % (digest, ", ".join(paths[:3]), paths[0], actual[0]))


def check_placeholders(root, docs, fail):
    for doc in docs:
        for number, line in enumerate(read(root, doc).split("\n"), 1):
            for m in re.finditer(r"@@DIGEST:[^@\s]+@@", line):
                fail.add(doc, number, "holds the placeholder %s: a release must not carry one" % m.group(0))


def collect(rule, notes):
    """Run one rule over this repository; the list of failure lines."""
    root = str(REPO)
    fail = Failures()
    version = VERSION_RE.search(read(root, VERSION_FILE)).group(1)
    docs = top_level_docs(root) + ["VERSIONS"]
    fprs, shas = load_keys(root, fail)
    if rule == "R1":
        check_keys(root, docs, fprs, shas, fail)
    elif rule == "R2":
        check_key_file_rows(root, fprs, shas, fail)
    elif rule == "R3":
        check_assets(root, version, fail)
    elif rule == "R4":
        check_versions(root, version, fail)
    elif rule == "R5":
        check_digests(root, fail)
    elif rule == "R6":
        check_links(root, top_level_docs(root), fail)
    elif rule == "R7":
        check_printed_digests(root, load_keys(root, fail)[1], fail, notes)
    elif rule == "R8":
        check_placeholders(root, docs, fail)
    return fail.items


@pytest.mark.parametrize("rule", ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"])
def test_documents_agree_with_the_files_that_decide_them(rule, capsys):
    notes = []
    problems = collect(rule, notes)
    for note in notes:
        print(note)
    assert not problems, "\n" + "\n".join(problems)
