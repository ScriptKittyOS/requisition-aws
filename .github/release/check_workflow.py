# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Sudo Apt Holdings LLC (Script Kitty OS & Labs)
"""Judges the release workflow, .github/workflows/release.yml, before its publish job runs anything the tag chooses.

  python3 -I check_workflow.py WORKFLOW

Exit 0: admitted. Exit 1: refused; each reason is printed on its own line, "refused: ...". Exit 2: usage.

The publish job is the only job that can obtain an OIDC token, read a publish secret or write anything, and the workflow
that runs is the one at the tag. This file is one of the checkers the publish job copies out of the checkout and checks
against the manifest pinned outside the repository (CHECKERS.sha256 and the release environment's variable
RELEASE_CHECKERS_SHA256), and that step runs the copy on the workflow; the release script tests run it too. It reads:

- the YAML with a parser of the subset the workflow is written in: block mappings with plain keys, block sequences,
  scalars on one line (plain, single-quoted, double-quoted without escapes), the literal block `|`, `{}` and a flow
  sequence of double-quoted scalars. Any other form (a quoted or spaced key, a flow mapping, an anchor, an alias, a tag,
  a merge key, a folded or chomped block, a plain scalar on two lines, a tab, a carriage return, a byte outside printable
  ASCII, a key given twice) is refused, never skipped;
- each run block with a lexer of the shell forms it is written in. A parameter expansion is read by its grammar: only
  $NAME, ${NAME}, ${NAME[@]} and ${NAME#word}, ${NAME##word}, ${NAME%word}, ${NAME%%word} with a literal word are
  admitted; every other form (a default, an assignment, an alternative, a substitution, a subscript, an indirection, a
  length, a transformation such as @P), arithmetic, a backquote, a process substitution, a here-document or
  here-string, ANSI-C or locale quoting, a background job and the compound commands it does not know are refused.

Then:

- the workflow: the keys name, on, permissions, concurrency and jobs only; started by a pushed tag v*; no permission at
  the top; the jobs build, judge and publish only; build may only read the repository, holds no secret, no token
  expression and no environment; all run on ubuntu-24.04;
- the judge job, which the publish job needs: it runs on a runner of its own that holds no write permission, no secret and
  no environment, and has exactly two steps, the pinned checkout and the step that pins the checkers and judges the
  workflow (the same step the publish job has), as written here. A step planted in the publish job before its own check
  of the checkers never ran on the runner that refuses it;
- the publish job: the keys and permissions it has now, the environment "release", and its steps:
  - first the checkout, pinned by its commit, with exactly persist-credentials false and fetch-depth 0;
  - then, up to Gate 1, exactly the steps of PRE_GATE (the checkers pinned and the workflow judged, the tag resolved
    once, and for requisition-ts the pinned Node.js and npm and the checker's dependencies), in one of the orders of
    SEQUENCES: each step's keys, environment and working directory as written there, and its run block, read by the
    lexer, the same words and operators (comments, blank lines and spacing aside). A line added before Gate 1, whatever
    its form, is refused;
  - from Gate 1 on: actions only of PINNED_ACTIONS, with the inputs named there; run steps of the keys name, env, run
    and working-directory; environment variables of POST_ENV only, each value one expression of EXPRESSIONS; a secret
    only in a step that runs nothing but pinned copies; no expression in a run block; every command one of POST_RULES,
    with the arguments its rule admits, or a pinned copy ($CHECKER/<path>) run in one of the forms of PINNED_FORMS
    (the program and every argument as the steps write them: any other argument, option or path is refused); an
    assignment only with a name and a value of POST_ASSIGN; a tool that reads its configuration from
    the folder it runs in (npm) runs only from the runner's temporary folder, with empty user and global configuration
    files and the registry named; no word names a file of the runner that later steps read ($GITHUB_ENV, $GITHUB_PATH,
    ...), and an output redirection writes only a new file of the runner's temporary folder.
"""
import re
import sys


class Refused(Exception):
    pass


# ---- YAML ------------------------------------------------------------------------------------------------------------
KEY = re.compile(r"([A-Za-z_][A-Za-z0-9_-]*):(?: (.*))?")
FLOW_SEQ = re.compile(r'\[ *"[^"\\]*"(?: *, *"[^"\\]*")* *\]')


def parse_yaml(text):
    """The workflow as dicts, lists and strings; Refused for any form outside the subset."""
    if not text.endswith("\n"):
        raise Refused("the workflow does not end with a newline")
    bad = sorted({c for c in text if not (" " <= c <= "~" or c == "\n")})
    if bad:
        raise Refused("a character this reader does not read: %s" % ", ".join(repr(c) for c in bad))
    lines = text.split("\n")[:-1]
    spaced = [n + 1 for n, line in enumerate(lines) if line.endswith(" ")]
    if spaced:
        raise Refused("line %d: a line that ends with a space" % spaced[0])
    pos = [0]

    def significant(i):
        while i < len(lines) and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
            i += 1
        return i

    def indent(line):
        return len(line) - len(line.lstrip(" "))

    def where(i):
        return "line %d" % (i + 1)

    def scalar(value, i):
        if value.startswith('"'):
            m = re.fullmatch(r'"([^"\\]*)"(?: +#.*)?', value)
            if not m:
                raise Refused("%s: a double-quoted scalar this reader does not read (an escape, or text after it)" % where(i))
            return m.group(1)
        if value.startswith("'"):
            m = re.fullmatch(r"'((?:[^']|'')*)'(?: +#.*)?", value)
            if not m:
                raise Refused("%s: a single-quoted scalar that does not end on its line" % where(i))
            return m.group(1).replace("''", "'")
        if value.startswith("["):
            m = re.fullmatch(r"(%s)(?: +#.*)?" % FLOW_SEQ.pattern, value)
            if not m:
                raise Refused("%s: a flow sequence this reader does not read" % where(i))
            return re.findall(r'"([^"\\]*)"', m.group(1))
        if re.fullmatch(r"\{\}(?: +#.*)?", value):
            return {}
        if value[:1] in tuple("{}]&*!|>%@`#,?:-") and not (value[:1] == "-" and value[1:2] not in ("", " ")):
            raise Refused("%s: a value this reader does not read: %s" % (where(i), value))
        plain = re.split(r" +#", value, maxsplit=1)[0].rstrip(" ")
        if ": " in plain or plain.endswith(":") or not plain:
            raise Refused("%s: a plain scalar this reader does not read: %s" % (where(i), value))
        return plain

    def literal(i, parent):
        # the lines of a `|` block after line i; parent is the indentation of its key
        j = i + 1
        if j >= len(lines) or not lines[j].strip():
            raise Refused("%s: a literal block that starts with an empty line, or is empty" % where(i))
        n = indent(lines[j])
        if n <= parent:
            raise Refused("%s: a literal block with no line indented under its key" % where(i))
        out = []
        while j < len(lines):
            line = lines[j]
            if line.strip() and indent(line) < n:
                break
            out.append(line[n:] if len(line) > n else "")
            j += 1
        while out and out[-1] == "":
            out.pop()
        return "\n".join(out) + "\n", j

    def node(i, parent):
        # the block node of the lines after a key at indentation parent (line i is its first significant line)
        n = indent(lines[i])
        if n <= parent:
            raise Refused("%s: a key with no value" % where(i - 1))
        if lines[i][n:].startswith("- ") or lines[i][n:] == "-":
            return sequence(i, n)
        return mapping(i, n, lines[i][n:])

    def mapping(i, n, first):
        # a block mapping at indentation n; first is the text of its first line after the indentation
        out, text = {}, first
        while True:
            m = KEY.fullmatch(text)
            if not m:
                raise Refused("%s: not a key this reader reads (`key:` or `key: value`, a plain key): %s" % (where(i), text))
            key, value = m.group(1), m.group(2)
            if key in out:
                raise Refused("%s: the key %s twice" % (where(i), key))
            if value is not None and value.startswith(" "):
                raise Refused("%s: two spaces after the key %s" % (where(i), key))
            if value is None or re.fullmatch(r"#.*", value):
                j = significant(i + 1)
                if j >= len(lines):
                    raise Refused("%s: the key %s with no value" % (where(i), key))
                out[key] = node(j, n)
                i = pos[0]
            elif value == "|":
                out[key], i = literal(i, n)
            elif value[:1] in "|>":
                raise Refused("%s: a block scalar this reader does not read: %s" % (where(i), value))
            else:
                out[key] = scalar(value, i)
                i += 1
            i = significant(i)
            if i >= len(lines) or indent(lines[i]) < n:
                pos[0] = i
                return out
            if indent(lines[i]) > n:
                raise Refused("%s: a line indented under a value that is complete (a plain scalar on two lines?)" % where(i))
            text = lines[i][n:]
            if text.startswith("- ") or text == "-":
                pos[0] = i
                return out

    def sequence(i, n):
        out = []
        while True:
            text = lines[i][n:]
            if text == "-" or not text.startswith("- ") or text.startswith("-  "):
                raise Refused("%s: a sequence item this reader does not read" % where(i))
            rest = text[2:]
            if KEY.fullmatch(rest):
                out.append(mapping(i, n + 2, rest))
                i = pos[0]
            else:
                out.append(scalar(rest, i))
                i = significant(i + 1)
            if i >= len(lines) or indent(lines[i]) < n:
                pos[0] = i
                return out
            text = lines[i][n:]
            if indent(lines[i]) > n or not (text.startswith("- ") or text == "-"):
                raise Refused("%s: a line this reader does not read in a sequence" % where(i))

    i = significant(0)
    if i >= len(lines) or indent(lines[i]) != 0:
        raise Refused("the workflow is not a mapping at the left margin")
    doc = mapping(i, 0, lines[i])
    if pos[0] < len(lines):
        raise Refused("%s: text after the workflow" % where(pos[0]))
    return doc


# ---- shell -----------------------------------------------------------------------------------------------------------
NAME = r"[A-Za-z_][A-Za-z0-9_]*"
SAFE_BRACE = re.compile(r"(%s)(?:\[@\]|(?:##?|%%%%?)[A-Za-z0-9._/:+=,-]*)?" % NAME)
RESERVED = {"case", "esac", "select", "function", "coproc", "time", "for", "while", "until", "do", "done", "in",
            "[[", "]]", "eval", "exec", "source", ".", "trap", "alias", "export", "declare", "typeset", "readonly",
            "local", "let", "builtin", "command", "enable", "shopt", "unset", "hash", "printf", "read",
            "mapfile", "readarray", "env", "xargs", "nohup", "timeout", "sh", "bash"}
KEYWORDS = {"if", "then", "else", "elif", "fi", "{", "}", "!"}


class Word:
    def __init__(self):
        self.raw, self.subs = "", []


def lex(src):
    """The tokens of a run block: ("w", Word), ("op", text) or ("redir", op, Word); Refused for any other form.
    A command substitution's tokens are in its word's subs. Separators are one token ";" (a newline or ;), dropped
    where bash reads a newline as a space (after && || | ( then do else {) and at the ends."""
    toks, i = _lex(src, 0, False)
    return toks


def _lex(src, i, in_sub):
    toks, word = [], None
    pending_redir = [None]

    def end_word():
        nonlocal word
        if word is not None:
            if pending_redir[0]:
                toks.append(("redir", pending_redir[0], word))
                pending_redir[0] = None
            else:
                toks.append(("w", word))
        word = None

    def op(text):
        end_word()
        if pending_redir[0]:
            raise Refused("a redirection with no target")
        if text == ";":
            if not toks or (toks[-1][0] == "op" and toks[-1][1] in (";", "&&", "||", "|", "(")) or \
                    (toks[-1][0] == "w" and toks[-1][1].raw in ("then", "do", "else", "{")):
                return
        toks.append(("op", text))

    def cur():
        nonlocal word
        if word is None:
            word = Word()
        return word

    def dollar(j, w, dq=False):
        # an expansion at src[j] == "$" into word w (dq: inside double quotes); returns the index after it
        nxt = src[j + 1:j + 2]
        if dq and nxt in ("'", '"'):
            w.raw += "$"
            return j + 1
        if src.startswith("$((", j):
            raise Refused("arithmetic $(( ))")
        if nxt == "(":
            inner, k = _lex(src, j + 2, True)
            w.raw += src[j:k]
            w.subs.append(inner)
            return k
        if nxt == "{":
            k = src.find("}", j)
            if k < 0:
                raise Refused("an unclosed ${")
            body = src[j + 2:k]
            if not SAFE_BRACE.fullmatch(body):
                raise Refused("a parameter expansion this check does not admit: ${%s}" % body)
            w.raw += src[j:k + 1]
            return k + 1
        if nxt in ("'", '"'):
            raise Refused("ANSI-C or locale quoting $%s" % nxt)
        if nxt == "[":
            raise Refused("arithmetic $[ ]")
        m = re.match(r"\$(%s|[0-9#?@])" % NAME, src[j:])
        if m:
            w.raw += m.group(0)
            return j + len(m.group(0))
        if nxt in ("", " ", "\n", '"', ";", ")", "|", "&"):
            w.raw += "$"
            return j + 1
        raise Refused("an expansion this check does not admit: %s" % src[j:j + 2])

    n = len(src)
    while i < n:
        c = src[i]
        if c == "\\":
            if i + 1 >= n:
                raise Refused("a backslash at the end of the run block")
            if src[i + 1] == "\n":
                i += 2
                continue
            w = cur()
            w.raw += src[i:i + 2]
            i += 2
        elif c == "'":
            k = src.find("'", i + 1)
            if k < 0:
                raise Refused("an unclosed quote")
            w = cur()
            w.raw += src[i:k + 1]
            i = k + 1
        elif c == '"':
            w = cur()
            w.raw += '"'
            i += 1
            while True:
                if i >= n:
                    raise Refused("an unclosed quote")
                d = src[i]
                if d == '"':
                    w.raw += '"'
                    i += 1
                    break
                if d == "\\":
                    if i + 1 >= n:
                        raise Refused("an unclosed quote")
                    w.raw += src[i:i + 2]
                    i += 2
                elif d == "$":
                    i = dollar(i, w, True)
                elif d == "`":
                    raise Refused("a backquote command substitution")
                else:
                    w.raw += d
                    i += 1
        elif c == "$":
            i = dollar(i, cur())
        elif c == "`":
            raise Refused("a backquote command substitution")
        elif c == "#" and word is None:
            k = src.find("\n", i)
            i = n if k < 0 else k
        elif c == " ":
            end_word()
            i += 1
        elif c == "\n" or c == ";":
            if src.startswith(";;", i) or src.startswith(";&", i):
                raise Refused("a case terminator")
            op(";")
            i += 1
        elif c == "&":
            if src.startswith("&&", i):
                op("&&")
                i += 2
            else:
                raise Refused("a background job or &> redirection (&)")
        elif c == "|":
            if src.startswith("||", i):
                op("||")
                i += 2
            elif src.startswith("|&", i):
                raise Refused("a |& pipe")
            else:
                op("|")
                i += 1
        elif c == "(":
            if word is not None:
                m = re.fullmatch(r"(%s)=" % NAME, word.raw)
                if not m:
                    raise Refused("a ( inside a word (a function definition or an array subscript)")
                k = src.find(")", i)
                if k < 0:
                    raise Refused("an unclosed array assignment")
                inner, _ = _lex(src[i + 1:k], 0, False)
                if any(t[0] != "w" or t[1].subs for t in inner):
                    raise Refused("an array assignment that holds more than plain words")
                word.raw += src[i:k + 1]
                i = k + 1
                continue
            op("(")
            i += 1
        elif c == ")":
            if in_sub and depth_zero(toks):
                end_word()
                if pending_redir[0]:
                    raise Refused("a redirection with no target")
                while toks and toks[-1] == ("op", ";"):
                    toks.pop()
                return toks, i + 1
            op(")")
            i += 1
        elif c in "<>":
            if src.startswith("<<", i):
                raise Refused("a here-document or here-string")
            if src.startswith("<(", i) or src.startswith(">(", i):
                raise Refused("a process substitution")
            if src.startswith(">|", i):
                raise Refused("a >| redirection")
            fd = ""
            if word is not None:
                if re.fullmatch(r"[0-9]", word.raw):
                    fd = word.raw
                    word = None
                else:
                    end_word()
            j = i + 1
            if src.startswith(">>", i):
                j = i + 2
            opr = fd + src[i:j]
            if src[j:j + 1] == "&":
                m = re.match(r"&([0-9])", src[j:])
                if not m:
                    raise Refused("a redirection this check does not read: %s" % src[i:j + 2])
                end_word()
                toks.append(("redir", opr + "&", _plain(m.group(1))))
                i = j + 2
                continue
            if pending_redir[0]:
                raise Refused("a redirection with no target")
            pending_redir[0] = opr
            i = j
        elif c == "\t" or c == "\r":
            raise Refused("a tab or carriage return in a run block")
        else:
            w = cur()
            w.raw += c
            i += 1
    if in_sub:
        raise Refused("an unclosed command substitution")
    end_word()
    if pending_redir[0]:
        raise Refused("a redirection with no target")
    while toks and toks[-1] == ("op", ";"):
        toks.pop()
    return toks, i


def depth_zero(toks):
    return sum(1 if t == ("op", "(") else -1 if t == ("op", ")") else 0 for t in toks) == 0


def _plain(text):
    w = Word()
    w.raw = text
    return w


def signature(toks):
    """The tokens of a run block as comparable values: each word by its source text (command substitutions' tokens
    included), each operator and redirection as written."""
    out = []
    for t in toks:
        if t[0] == "w":
            out.append(("w", t[1].raw))
        elif t[0] == "op":
            out.append(("op", t[1]))
        else:
            out.append(("redir", t[1], t[2].raw))
    return out


def commands(toks):
    """The simple commands of a token list (command substitutions' commands too): (assignments, words, redirections),
    keywords removed from the command position; Refused for a reserved word in the command position."""
    out, cmd, redirs, assigns = [], [], [], []

    def flush():
        nonlocal cmd, redirs, assigns
        if cmd or redirs or assigns:
            out.append((assigns, cmd, redirs))
        cmd, redirs, assigns = [], [], []
    for t in toks:
        if t[0] == "op":
            flush()
            continue
        w = t[1] if t[0] == "w" else t[2]
        for sub in w.subs:
            out.extend(commands(sub))
        if t[0] == "redir":
            redirs.append((t[1], w))
            continue
        if not cmd:
            if w.raw in KEYWORDS:
                flush()
                continue
            if re.fullmatch(r"(%s)=.*" % NAME, w.raw, flags=re.S):
                assigns.append(w)
                continue
            if w.raw in RESERVED:
                raise Refused("the word %s, which this check does not admit as a command" % w.raw)
        cmd.append(w)
    flush()
    return out


# ---- the publish job's steps before Gate 1: exactly these ----------------------------------------------------------
PIN = "The checkers: copied out of the checkout, each pinned by the manifest held outside the repository"
RESOLVE = "Resolve the tag once: the tag object the build job resolved"
NODE = "Install Node.js 22.23.2 (pinned by SHA-256)"
NPM = "Install npm 12.2.0 (pinned by SHA-512)"
DEPS = "The checker's dependencies: the locked @noble/post-quantum, pinned by the same manifest"
PRE_GATE = {
    PIN: {"env": {"RELEASE_CHECKERS_SHA256": "${{ vars.RELEASE_CHECKERS_SHA256 }}"}, "run": r"""
checker="$RUNNER_TEMP/checker"
manifest="$RUNNER_TEMP/CHECKERS.sha256"
mkdir "$checker"
cp --dereference -- .github/release/CHECKERS.sha256 "$manifest"
have=$(sha256sum < "$manifest" | cut -d' ' -f1)
if [ "$have" != "$RELEASE_CHECKERS_SHA256" ]; then
  echo "the checkers' manifest has the SHA-256 $have, not RELEASE_CHECKERS_SHA256 ('$RELEASE_CHECKERS_SHA256')" >&2
  exit 1
fi
if grep -q -v -E '^[0-9a-f]{64}  [A-Za-z0-9._@+-][A-Za-z0-9._@+/-]*$' "$manifest" ||
   grep -q -E '(  |/)\.\.?(/|$)' "$manifest"; then
  echo "the checkers' manifest holds a line that is not '<64 hex>  <relative path>'" >&2
  exit 1
fi
grep -v -E '^[0-9a-f]{64}  node_modules/' "$manifest" > "$RUNNER_TEMP/CHECKERS.files"
cut -c67- "$RUNNER_TEMP/CHECKERS.files" | xargs cp --dereference --parents -t "$checker" --
(cd "$checker" && sha256sum --strict --quiet --check "$RUNNER_TEMP/CHECKERS.files")
python3 -I "$checker/.github/release/check_workflow.py" .github/workflows/release.yml
echo "CHECKER=$checker" >> "$GITHUB_ENV"
"""},
    RESOLVE: {"env": {"TAG": "${{ github.ref_name }}", "BUILD_TAG_OBJECT": "${{ needs.build.outputs.tag_object }}"},
              "run": r"""
git fetch --no-tags --force origin "+refs/tags/$TAG:refs/tags/$TAG" \
  "+refs/notes/release-mldsa87:refs/notes/release-mldsa87"
tag_object=$(git rev-parse --verify "refs/tags/$TAG")
if [ "$tag_object" != "$BUILD_TAG_OBJECT" ]; then
  echo "refs/tags/$TAG names the tag object $tag_object here, the build job resolved '$BUILD_TAG_OBJECT'" >&2
  exit 1
fi
echo "TAG_OBJECT=$tag_object" >> "$GITHUB_ENV"
"""},
    NODE: {"working-directory": "${{ runner.temp }}",
           "run": '"$CHECKER/.github/release/install-node.sh" "$RUNNER_TEMP"'},
    NPM: {"working-directory": "${{ runner.temp }}",
          "run": '"$CHECKER/.github/release/install-npm.sh" "$RUNNER_TEMP"'},
    DEPS: {"run": r"""
deps="$RUNNER_TEMP/checker-deps"
mkdir "$deps"
cp -- "$CHECKER/.github/release/checker-deps/package.json" "$CHECKER/.github/release/checker-deps/package-lock.json" "$deps/"
: > "$RUNNER_TEMP/npm-userconfig"
: > "$RUNNER_TEMP/npm-globalconfig"
(cd "$deps" && env -u ACTIONS_ID_TOKEN_REQUEST_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_URL \
  npm_config_userconfig="$RUNNER_TEMP/npm-userconfig" npm_config_globalconfig="$RUNNER_TEMP/npm-globalconfig" \
  npm ci --ignore-scripts --allow-git=none --allow-remote=none --allow-file=none --allow-directory=none \
  --no-audit --no-fund)
grep -E '^[0-9a-f]{64}  node_modules/' "$RUNNER_TEMP/CHECKERS.sha256" > "$RUNNER_TEMP/CHECKERS.modules"
(cd "$deps" && cut -c67- "$RUNNER_TEMP/CHECKERS.modules" | xargs cp --dereference --parents -t "$CHECKER" --)
(cd "$CHECKER" && sha256sum --strict --quiet --check "$RUNNER_TEMP/CHECKERS.modules")
"""},
}
SEQUENCES = [[PIN, RESOLVE], [PIN, NODE, NPM, RESOLVE, DEPS]]

def exact_step(s, spec, where):
    """The reasons the step s is not the step written in spec (its keys, environment, working directory and run block, the
    run block read by the lexer: the same words and operators, comments, blank lines and spacing aside); where names
    the place for the messages."""
    want_keys = {"name", "run"} | {k for k in ("env", "working-directory") if k in spec}
    if set(s) != want_keys:
        return ["%s, the step %r has the keys %s, not %s" % (where, s.get("name"), sorted(s), sorted(want_keys))]
    bad = []
    if s.get("env", None) != spec.get("env", None) or s.get("working-directory") != spec.get("working-directory"):
        bad.append("%s, the step %r has another environment or working directory" % (where, s["name"]))
    try:
        got, exp = signature(lex(s["run"])), signature(lex(spec["run"]))
    except Refused as e:
        return bad + ["%s, in the step %r: %s" % (where, s["name"], e)]
    if got != exp:
        n = next((k for k in range(min(len(got), len(exp))) if got[k] != exp[k]), min(len(got), len(exp)))
        bad.append("%s, the step %r runs other than written; first difference at token %d: %r, written %r"
                   % (where, s["name"], n, got[n] if n < len(got) else "(end)", exp[n] if n < len(exp) else "(end)"))
    return bad


def judge_job(job):
    """The reasons the judge job is not the one written (an empty list: it is)."""
    if not isinstance(job, dict) or set(job) != {"needs", "runs-on", "permissions", "timeout-minutes", "steps"} \
            or job.get("needs") != "build" or job.get("runs-on") != "ubuntu-24.04" \
            or job.get("permissions") != {"contents": "read"} or not re.fullmatch(r"[0-9]+", str(job.get("timeout-minutes"))):
        return ["the judge job: its keys, needs, runner or permissions (contents: read only, no environment) are not the ones written"]
    steps = job["steps"]
    if not isinstance(steps, list) or len(steps) != 2 or not all(isinstance(s, dict) for s in steps):
        return ["the judge job: its steps are not the pinned checkout and the step that pins the checkers"]
    bad = []
    if steps[0] != {"uses": CHECKOUT, "with": {"persist-credentials": "false", "fetch-depth": "0"}}:
        bad.append("the judge job: its first step is not the pinned checkout with persist-credentials false and fetch-depth 0")
    if steps[1].get("name") != PIN:
        return bad + ["the judge job: its second step is not the step that pins the checkers"]
    return bad + exact_step(steps[1], PRE_GATE[PIN], "the judge job")


# ---- the publish job from Gate 1 on ----------------------------------------------------------------------------------
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
PINNED_ACTIONS = {  # an action, pinned by the full commit of its release tag, and the inputs it may be given
    "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333": {"name", "path"},
    "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6": {"subject-path"},
    "pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086": {"packages-dir"},
}
POST_ENV = {"TAG", "EXPECT_COMMIT", "GH_TOKEN", "BUNDLE", "HEX_API_KEY", "RELEASE_OPENPGP_FPRS",
            "RELEASE_MLDSA87_KEY_SHA256", "RELEASE_CHECKERS_SHA256"}
EXPRESSIONS = re.compile(r"\$\{\{ (github\.ref_name|github\.sha|github\.token|vars\.[A-Z0-9_]+|secrets\.([A-Z0-9_]+)"
                         r"|steps\.attest\.outputs\.bundle-path) \}\}")
POST_ASSIGN = {  # an assignment on its own line: the name and the exact text of every value the steps write
    "tree": {"tree=$(git rev-parse --verify 'HEAD^{tree}')"},
    "transition": {"transition=()", "transition=(--transition RELEASE-KEY-TRANSITION.json "
                                    "--transition-signature RELEASE-KEY-TRANSITION.mldsa87.json)"},
    "remote": {"""remote=$(git ls-remote --exit-code origin "refs/tags/$TAG" | awk -v ref="refs/tags/$TAG" '$2 == ref {print $1}')"""},
    "assets": {'assets="$RUNNER_TEMP/assets"'},
    "checker_sha256": {'checker_sha256=$(sha256sum < "$CHECKER/%s" | cut -d\' \' -f1)' % f for f in (
        "verifier/verify_release_sums.py", ".github/release/verify_release_sums.py")},
    "version": {"version=${TAG#v}"}}
_VERIFIERS = ['python3 -I "$CHECKER/verifier/verify_release_sums.py" --mldsa "$CHECKER/verifier/vendor/mldsa.py"',
              'python3 -I "$CHECKER/.github/release/verify_release_sums.py" --mldsa "$CHECKER/bin/vendor/mldsa.py"',
              'node "$CHECKER/.github/release/verify-release-sums.mjs"']
_RELEASE_KEY = '"${transition[@]}" --release-key "$RELEASE_MLDSA87_KEY_SHA256"'
_VERIFIER_ARGS = ["--keys RELEASE-KEYS.json --sums RELEASE-SHA%sSUMS --signature RELEASE-SHA%sSUMS.mldsa87.json %s" % (n, n, _RELEASE_KEY)
                  for n in ("256", "384")] + [
    '--keys RELEASE-KEYS.json --tag-statement "$RUNNER_TEMP/RELEASE-TAG.json" --tag-signature '
    '"$RUNNER_TEMP/RELEASE-TAG.mldsa87.json" --tag "$TAG" --expect-tag-object "$TAG_OBJECT" --expect-commit '
    '"$EXPECT_COMMIT" --expect-tree "$tree" ' + _RELEASE_KEY]
PINNED_FORMS = {v + " " + a for v in _VERIFIERS for a in _VERIFIER_ARGS} | {  # each pinned copy, run as the steps run it
    'python3 -I "$CHECKER/.github/release/wrap_release_signature.py" tag-statement --tag "$TAG"',
    '"$CHECKER/.github/release/verify-tag.sh" --tag-object "$TAG_OBJECT" --release-signers "$RELEASE_OPENPGP_FPRS" '
    '"$TAG" "${TAG#v}" "$EXPECT_COMMIT"',
    '"$CHECKER/.github/release/check-sums.sh" RELEASE-SHA256SUMS _release/dist',
    '"$CHECKER/.github/release/check-sums.sh" RELEASE-SHA384SUMS _release/dist',
    '"$CHECKER/.github/release/hex-publish.sh" _release/dist/requisition_receipt_verifier-*.tar'}
NPM_CONFIG = ['npm_config_userconfig="$RUNNER_TEMP/npm-userconfig"',
              'npm_config_globalconfig="$RUNNER_TEMP/npm-globalconfig"']
NPM_REGISTRY = "--registry=https://registry.npmjs.org/"
RUNNER_FILES = re.compile(r"GITHUB_(ENV|PATH|OUTPUT|STEP_SUMMARY|STATE)|BASH_ENV|_runner_file_commands")
PINNED = re.compile(r'"\$(?:CHECKER|\{CHECKER\})/([A-Za-z0-9._@+/-]+)"')
DEST = re.compile(r'"?(\$assets|\$RUNNER_TEMP|_release)(/(\$TAG)?[A-Za-z0-9._-]*)*/?"?')


def pinned(word):
    m = PINNED.fullmatch(word.raw)
    return bool(m)


def post_command(assigns, words, redirs, step, wd):
    """The reasons one simple command from Gate 1 on is refused (an empty list: admitted)."""
    bad = []
    for opr, target in redirs:
        if "<" in opr:
            continue
        if opr.endswith("&") and re.fullmatch(r"[0-9]", target.raw):
            continue
        if not re.fullmatch(r'"\$RUNNER_TEMP/[A-Za-z0-9._-]+"', target.raw):
            bad.append("writes %s" % target.raw)
    if not words:
        for a in assigns:
            if a.raw not in POST_ASSIGN.get(a.raw.split("=", 1)[0], ()):
                bad.append("assigns %s (a name or value other than the steps write: POST_ASSIGN)" % a.raw)
        return bad
    w, args = words[0], [x.raw for x in words[1:]]
    cmd = w.raw
    if pinned(w) or (cmd in ("python3", "node") and any(pinned(x) for x in words[1:3])):
        form = " ".join(x.raw for x in words)
        return bad + ["an assignment before a command: %s" % a.raw for a in assigns] + (
            [] if form in PINNED_FORMS else ["%s: a pinned copy run other than as the steps declare it (PINNED_FORMS)" % form])
    if cmd == "npm":
        ok = args[:1] == ["publish"] and NPM_REGISTRY in args and [a.raw for a in assigns] == NPM_CONFIG \
            and wd == "${{ runner.temp }}" and not any(a.startswith(("--userconfig", "--globalconfig", "--prefix",
                                                                     "--registry=h", "--@")) and a != NPM_REGISTRY
                                                       for a in args) \
            and sum(a.startswith("--registry") for a in args) == 1
        return bad + ([] if ok else ["npm %s (npm runs only as `npm publish` from the runner's temporary folder, with "
                                     "empty user and global configuration files and the registry named)" % " ".join(args)])
    if assigns:
        bad.append("an assignment before a command: %s" % ", ".join(a.raw for a in assigns))
    if cmd in ("echo",):
        return bad
    if cmd == "exit":
        return bad + ([] if len(args) == 1 and re.fullmatch(r"[0-9]+", args[0]) else ["exit %s" % " ".join(args)])
    if cmd == "[":
        ok = args[-1:] == ["]"] and all(a not in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-v", "-o", "-a")
                                        for a in args) and (
            (len(args) == 4 and args[1] in ("=", "!=")) or (len(args) == 3 and args[0] in ("-f", "-n", "-z")))
        return bad + ([] if ok else ["[ %s" % " ".join(args)])
    if cmd == "set":
        return bad + ([] if args[:1] == ["--"] else ["set %s" % " ".join(args)])
    if cmd == "cd":
        return bad + ([] if args == ['"$assets"'] else ["cd %s" % " ".join(args)])
    if cmd in ("cp", "mv", "mkdir"):
        if any(a.startswith("-") for a in args) or not args:
            return bad + ["%s with an option: %s" % (cmd, " ".join(args))]
        dests = args if cmd == "mkdir" else args[-1:]
        if cmd != "mkdir" and len(args) < 2:
            return bad + ["%s %s" % (cmd, " ".join(args))]
        for d in dests:
            if not DEST.fullmatch(d) or re.search(r"(^|/)\.\.?(/|$)", d.strip('"')):
                bad.append("%s into %s (only $assets, $RUNNER_TEMP/<name> or _release/)" % (cmd, d))
        return bad
    if cmd == "sha256sum":
        return bad + [("sha256sum %s" % a) for a in args if a.startswith("-") and a not in ("--", "--strict", "--quiet", "--check")]
    if cmd == "cut":
        return bad + ([] if all(re.fullmatch(r"-(d' '|f[0-9]+|c[0-9-]+)", a) for a in args) else ["cut %s" % " ".join(args)])
    if cmd == "awk":
        return bad + ([] if args == ['-v', 'ref="refs/tags/$TAG"', "'$2 == ref {print $1}'"] else ["awk %s" % " ".join(args)])
    if cmd == "git":
        ok = (args[:3] == ["notes", "--ref=release-mldsa87", "show"] and len(args) == 4) \
            or (args[:2] == ["rev-parse", "--verify"] and len(args) == 3) \
            or (args[:3] == ["ls-remote", "--exit-code", "origin"] and len(args) == 4)
        return bad + ([] if ok else ["git %s" % " ".join(args)])
    if cmd in ("python3", "node"):
        return bad + ["%s %s" % (cmd, " ".join(args))]
    if cmd == "gh":
        return bad + ([] if args[:2] == ["release", "create"] and not any(a.startswith(("-R", "--repo")) for a in args)
                      else ["gh %s" % " ".join(args)])
    return bad + ["the command %s" % cmd]


def judge(doc):
    bad = []
    top = set(doc)
    if not top <= {"name", "on", "permissions", "concurrency", "jobs"} or not {"on", "permissions", "jobs"} <= top:
        bad.append("the workflow's keys %s (name, on, permissions, concurrency and jobs only)" % sorted(top))
    if doc.get("on") != {"push": {"tags": ["v*"]}}:
        bad.append("the workflow is started by something other than a pushed tag v*: %r" % (doc.get("on"),))
    if doc.get("permissions") != {}:
        bad.append("a permission at the top of the workflow")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or set(jobs) != {"build", "judge", "publish"}:
        bad.append("the jobs %r (build, judge and publish only)" % (sorted(jobs) if isinstance(jobs, dict) else jobs,))
        return bad
    build, publish = jobs["build"], jobs["publish"]
    bad += judge_job(jobs["judge"])
    if not isinstance(build, dict) or not set(build) <= {"runs-on", "permissions", "timeout-minutes", "outputs", "steps"} \
            or build.get("permissions") != {"contents": "read"} or build.get("runs-on") != "ubuntu-24.04":
        bad.append("the build job: keys, permissions (contents: read only) or runner other than written")
    elif re.search(r"secrets\.|github\.token", repr(build)):
        bad.append("the build job names a secret or the job's token")
    want = {"needs": ["build", "judge"], "runs-on": "ubuntu-24.04", "permissions": {
        "contents": "write", "id-token": "write", "attestations": "write", "artifact-metadata": "write"}}
    if not isinstance(publish, dict) or set(publish) != {"needs", "runs-on", "environment", "permissions",
                                                         "timeout-minutes", "steps"} \
            or any(publish.get(k) != v for k, v in want.items()) \
            or not re.fullmatch(r"[0-9]+", str(publish.get("timeout-minutes"))) \
            or not isinstance(publish.get("environment"), dict) or set(publish["environment"]) != {"name", "url"} \
            or publish["environment"]["name"] != "release" \
            or not re.fullmatch(r"https://[A-Za-z0-9./_-]+", str(publish["environment"]["url"])):
        bad.append("the publish job: its keys, needs, runner, environment or permissions are not the ones written")
        return bad
    steps = publish["steps"]
    if not isinstance(steps, list) or not steps or not all(isinstance(s, dict) for s in steps):
        return bad + ["the publish job's steps are not a list of mappings"]
    if steps[0] != {"uses": CHECKOUT, "with": {"persist-credentials": "false", "fetch-depth": "0"}}:
        bad.append("the publish job's first step is not the pinned checkout with persist-credentials false and fetch-depth 0")
    gates = [i for i, s in enumerate(steps) if str(s.get("name", "")).startswith("Gate 1:")]
    if len(gates) != 1:
        return bad + ["the publish job has %d steps named Gate 1" % len(gates)]
    pre = steps[1:gates[0]]
    names = [s.get("name") for s in pre]
    if names not in SEQUENCES:
        bad.append("before Gate 1, the steps %r (only %s)" % (names, " or ".join(repr(q) for q in SEQUENCES)))
    for s in pre:
        spec = PRE_GATE.get(s.get("name"))
        if spec is None:
            continue
        bad += exact_step(s, spec, "before Gate 1")
    for s in steps[gates[0]:]:
        label = s.get("name", s.get("uses"))
        if "uses" in s:
            allowed = PINNED_ACTIONS.get(s["uses"])
            if allowed is None:
                bad.append("from Gate 1 on, the action %s (only %s)" % (s["uses"], ", ".join(sorted(PINNED_ACTIONS))))
                continue
            if not set(s) <= {"uses", "with", "id", "name"} or not isinstance(s.get("with"), dict) \
                    or not set(s["with"]) <= allowed or "${{" in repr(s["with"]):
                bad.append("from Gate 1 on, the action %s with keys or inputs other than %s" % (s["uses"], sorted(allowed)))
            continue
        if not set(s) <= {"name", "env", "run", "working-directory"} or "run" not in s or not isinstance(s["run"], str):
            bad.append("from Gate 1 on, the step %r has the keys %s" % (label, sorted(s)))
            continue
        env = s.get("env", {})
        secret = False
        if not isinstance(env, dict):
            bad.append("from Gate 1 on, the step %r has an environment that is not a mapping" % label)
            env = {}
        for k, v in env.items():
            m = EXPRESSIONS.fullmatch(str(v))
            if k not in POST_ENV or not m:
                bad.append("from Gate 1 on, the step %r sets %s=%s" % (label, k, v))
            elif m.group(2):
                secret = True
        wd = s.get("working-directory")
        if wd not in (None, "${{ runner.temp }}"):
            bad.append("from Gate 1 on, the step %r runs in %s" % (label, wd))
        if "${{" in s["run"]:
            bad.append("from Gate 1 on, the step %r has an expression ${{ in its run block" % label)
        try:
            cmds = commands(lex(s["run"]))
        except Refused as e:
            bad.append("from Gate 1 on, in the step %r: %s" % (label, e))
            continue
        for assigns, words, redirs in cmds:
            for w in assigns + words + [t for _, t in redirs]:
                if RUNNER_FILES.search(w.raw):
                    bad.append("from Gate 1 on, the step %r names a file of the runner: %s" % (label, w.raw))
            bad += ["from Gate 1 on, in the step %r: %s" % (label, r) for r in post_command(assigns, words, redirs, label, wd)]
            if secret and not (words and pinned(words[0])):
                bad.append("from Gate 1 on, the step %r holds a secret and runs %s, not only pinned copies"
                           % (label, " ".join(w.raw for w in words) or "an assignment"))
    return bad


def main(argv):
    if len(argv) != 2:
        print("usage: check_workflow.py WORKFLOW", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as f:
            data = f.read()
        text = data.decode("ascii")
    except (OSError, UnicodeDecodeError) as e:
        print("refused: the workflow cannot be read as ASCII text: %s" % e, file=sys.stderr)
        return 1
    try:
        bad = judge(parse_yaml(text))
    except Refused as e:
        bad = [str(e)]
    if bad:
        for b in bad:
            print("refused: %s" % b, file=sys.stderr)
        return 1
    print("check_workflow: PASS: %s: the publish job runs before Gate 1 only the steps written in this check, and from "
          "Gate 1 on only the commands its rules admit" % argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
