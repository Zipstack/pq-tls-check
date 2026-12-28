#!/usr/bin/env python3
"""Fail when an image or a dependency would drop hybrid post-quantum TLS.

Three rules, checked over every file git tracks under the repository root:

1. A Dockerfile (or Containerfile) stage built `FROM python:<tag>` must use a
   tag on a Debian release in ALLOWED_DEBIAN_RELEASES (for example
   `3.12-slim-trixie`). Debian trixie ships OpenSSL 3.5, whose default TLS
   client offers the hybrid X25519MLKEM768 key exchange; bookworm ships
   OpenSSL 3.0, which does not. A tag with no release name, such as
   `3.12-slim`, floats to whatever release Docker Hub picks next, so it is
   refused too.
2. Packages that bundle their own TLS library must stay at or above the release
   that first offers the hybrid group (FLOORS). Every resolved version in a
   `uv.lock` is checked, and so is every direct requirement in a
   `pyproject.toml` or a requirements or constraints file (`requirements.txt`,
   `dev-requirements.txt`, `constraints.txt`): its lower bound must be the
   floor or higher. A `name @ <url>` requirement has no version to compare, so
   it is refused too. Poetry dependency tables in a `pyproject.toml` are read
   as well. A `-r` or `-c` line in a requirements file must name a file rule 2
   reads.
3. A Dockerfile `RUN` that installs packages after the lock (`pip install`,
   `uv pip install`, `python -m pip install`, `uv pip sync`, `pip-sync`, in
   shell or exec form, after BuildKit flags such as `--mount`, with pip's
   global options, and behind `VAR=value`, `sudo`, `env`, `if`, `then`, `do`
   and the like) is held to the same floors: each package it names must meet
   its floor, and each requirements file it names (`-r`, `-c`, and uv's
   `--requirements`, `--constraints`, `--override(s)` and
   `--build-constraint(s)`/`-b`) must be one rule 2 reads. A command whose
   words hold `pip ... install` or `pip-sync` must be an install the check
   reads: one it cannot read (`echo pip install x`, `which pip-sync`,
   `xargs pip install`, a shell-form `sh -c "pip install x"`, a here-string,
   a backtick or a quoted `"$(...)"`) is refused rather than passed. So is a
   floor package whose version is a shell variable. An unquoted
   `$(pip install x)` or `<(pip install x)` is read like any other install.

Known limits:
- Rule 1 checks images whose name (the last part of the path) is `python`,
  from any registry. An image that carries Python under another name (uv,
  distroless) is not checked.
- A requirements line that does not start with a package name, such as a
  bare URL or `-e git+https://...#egg=grpcio`, is not checked. Neither is a
  `RUN` install argument that is a path, a URL or a whole shell variable
  (`$PACKAGES`): a local package's own `pyproject.toml` is checked by rule 2
  when git tracks it.
- A `-r` path must be written out, optionally after a quoted `"$(pwd)/"` or
  `` `pwd`/ ``: a variable, any other substitution, a `#` and a URL are
  refused. The directory is not checked, only the file name (an unquoted
  `` `pwd`/ `` in a `WORKDIR` holding a space is split by the shell).
- In a requirements file, a line ending in a backslash and then spaces is joined to
  the next one here, but not by pip or uv, which read the next line as its
  own requirement.
- An install from stdin (`-r -`) is not checked, and a `-r` file is checked
  only when git tracks it: one written during the build passes on its name
  alone.
- A `pyproject.toml` is read for `[project]`, `[dependency-groups]`,
  `[tool.uv]` and Poetry's tables; other tools' tables (such as
  `[tool.pdm.dev-dependencies]`) are not.
- Rule 1 reads ARG defaults from the file. A `--build-arg` that overrides one
  at build time is not checked.
- Floors are checked on direct requirements only. A dependency that pulls a
  floor package in transitively, below its floor, is caught only in a uv.lock.
- Rule 3 is built to catch mistakes. A Dockerfile written to hide an install
  (a script file it runs, `eval`, encoded text) can get past it, and so can
  `ONBUILD RUN`, `uv add`, `pipenv install` and `poetry install`. Rule 2
  reads `uv.lock`, but not `poetry.lock` or `Pipfile.lock`. Rule 3's parser
  reads text glued after an unquoted `$(...)` as a word of its own, so a word
  glued there can be misread: `pip install -t $(pwd)-e grpcio==1.82` passes,
  and `-r $(pwd)/requirements.txt` is refused (quote it). It also loses
  quotes, so a quoted lone `<` or `>` is read as a redirect.
- Dockerfile heredocs (`RUN <<EOT ... EOT`) are not parsed: a body line that
  looks like an instruction is read as one. That can refuse a Dockerfile that
  is fine, or let a later `FROM` go unchecked by taking it for a stage that a
  body line named. An install inside a heredoc body is not checked.

`--floors NAME=VERSION,...` adds a floor or raises a default one; lowering a
default floor is refused.

Standard library only, so CI runs it with any Python 3.11+.
Exit status: 0 when clean; 1 when anything is refused or a tracked file cannot
be read; 2 when the check could not run at all (git is missing or failed, a
`--floors` entry is malformed or lowers a default, or there is no Dockerfile,
uv.lock, pyproject.toml or requirements file to check).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

# Append a codename here once its Debian release is the base of the official
# python images and ships OpenSSL 3.5 or later.
ALLOWED_DEBIAN_RELEASES = ("trixie",)

# Package name (PEP 503 normalised) -> (lowest allowed version, why).
FLOORS = {
    "psycopg2-binary": (
        "2.9.11",
        "first release whose bundled libpq/OpenSSL offers hybrid post-quantum TLS",
    ),
    "grpcio": (
        "1.83",
        "first release whose bundled BoringSSL offers hybrid post-quantum TLS",
    ),
}

DOCKERFILE_NAME = re.compile(r"(^|[.-])(docker|container)file($|[.-])", re.IGNORECASE)
# Names that match DOCKERFILE_NAME but are not Dockerfiles: ignore files, and
# docs, configs and requirements files that name one (`lint-dockerfile.yml`).
NOT_DOCKERFILE_SUFFIXES = (
    ".dockerignore",
    ".containerignore",
    ".md",
    ".txt",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".py",
    ".sh",
)
# A separator is needed only before the word (`myrequirements.txt` is not one),
# so `requirements2.txt` and `requirementsdev.txt` are read, as before.
REQUIREMENTS_NAME = re.compile(r"(^|[._-])(requirements|constraints)[^/]*\.txt$")
LOWER_BOUND_OPS = {">=", ">", "==", "===", "~="}


@dataclass(frozen=True)
class Finding:
    """One refused line, reported as a GitHub Actions error annotation."""

    path: str
    line: int
    message: str

    def annotation(self) -> str:
        """The `::error` workflow command for this finding."""
        path = _escape(self.path, property_value=True)
        return f"::error file={path},line={self.line}::{_escape(self.message)}"


def _escape(value: str, property_value: bool = False) -> str:
    """Escape a workflow-command message or property value."""
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if property_value:
        value = value.replace(":", "%3A").replace(",", "%2C")
    return value


# --- versions ---------------------------------------------------------------

_RELEASE = re.compile(r"v?(\d+(?:\.\d+)*)")
_PRE = re.compile(r"(a|b|c|rc|alpha|beta|pre|preview|dev)\d*", re.IGNORECASE)


def _release(version: str) -> tuple[tuple[int, ...], bool] | None:
    """(release segment, is_prerelease), or None when it is not a version."""
    version = version.strip()
    match = _RELEASE.match(version)
    if not match:
        return None
    parts = tuple(int(p) for p in match.group(1).split("."))
    # A local label (`+cu118`) is not part of the version's ordering.
    suffix = version[match.end() :].split("+", 1)[0]
    return parts, bool(_PRE.search(suffix))


def at_least(version: str, floor: str) -> bool:
    """True when `version` is `floor` or a later release.

    A pre-release of the floor itself (1.83.0rc1) is below it, as in PEP 440.
    A string that does not parse as a version is not at least anything.
    """
    have, want = _release(version), _release(floor)
    if have is None or want is None:
        return False
    width = max(len(have[0]), len(want[0]))
    a = have[0] + (0,) * (width - len(have[0]))
    b = want[0] + (0,) * (width - len(want[0]))
    if a != b:
        return a > b
    return not have[1]


def normalise(name: str) -> str:
    """PEP 503 normalised project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


# --- files ------------------------------------------------------------------


class CheckError(Exception):
    """The check could not run, so its silence would prove nothing."""


def _git(root: Path, *args: str) -> str:
    """Run a read-only git command in root; its stdout."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args], check=False, capture_output=True
        )
    except OSError as exc:
        raise CheckError(f"cannot run git: {exc}") from exc
    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace").strip()
        raise CheckError(f"git {args[0]} failed in {root}: {stderr}")
    return result.stdout.decode()


def tracked_files(root: Path) -> list[str]:
    """Paths git tracks under root, relative to it."""
    return sorted(p for p in _git(root, "ls-files", "-z").split("\0") if p)


def is_dockerfile(path: str) -> bool:
    """True for Dockerfile or Containerfile, alone or joined by `.` or `-`.

    So `backend.Dockerfile`, `Dockerfile.dev`, `Dockerfile-dev` and
    `app.Containerfile` count. See NOT_DOCKERFILE_SUFFIXES for the names that
    do not.
    """
    name = os.path.basename(path)
    if name.lower().endswith(NOT_DOCKERFILE_SUFFIXES):
        return False
    return bool(DOCKERFILE_NAME.search(name))


# --- rule 1: Dockerfile base images -----------------------------------------


def _logical_lines(text: str, *, newline_only: bool = False) -> Iterator[tuple[int, str]]:
    """Instructions with backslash continuations joined, comments dropped.

    Blank and comment lines are dropped. Inside a continued line, Docker
    skips them and keeps joining, while pip ends the line there (its
    `join_lines`), so a requirement after `x \\` and a blank line stands on its
    own. Docker and pip both drop the line-continuation backslash and the
    newline without adding a space, so a line split inside an image name still
    names that image; the pieces are joined the same way.

    pip splits lines as Python's `splitlines()` does. Docker splits on `\n`
    only, so a Dockerfile is read with `newline_only`: otherwise a form feed
    or a Unicode line separator would end a line that Docker continues.
    """
    lines = text.split("\n") if newline_only else text.splitlines()
    start, buf = 0, []
    for number, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            if buf and not newline_only:  # pip ends a continued line here
                yield start, "".join(buf).strip()
                buf = []
            continue
        if not buf:
            start = number
        # Docker continues a line only on a backslash followed by spaces or tabs.
        piece = raw.rstrip(" \t\r") if newline_only else raw.rstrip()
        if piece.endswith("\\"):
            buf.append(piece[:-1])
            continue
        buf.append(piece)
        yield start, "".join(buf).strip()
        buf = []
    if buf:
        yield start, "".join(buf).strip()


_ARG_REF = re.compile(
    r"\$\{([A-Za-z_]\w*)(?:(:?[-+])([^}]*))?\}|\$([A-Za-z_]\w*)", re.ASCII
)


def _expand(match: re.Match[str], args: dict[str, str]) -> str | None:
    """One $VAR / ${VAR} / ${VAR:-word} / ${VAR:+word}; None if unknowable."""
    name = match.group(1) or match.group(4)
    op, word = match.group(2), match.group(3)
    value = args.get(name)
    if not op:
        return value
    # `:-` / `:+` treat an empty value as unset; `-` / `+` do not.
    is_set = value is not None and (value != "" or not op.startswith(":"))
    if op.endswith("-"):
        return value if is_set else word
    return word if is_set else ""


# Every character an image reference (registry, path, tag, digest) can hold.
_IMAGE_REF = re.compile(r"[A-Za-z0-9._/:@-]+")


def _substitute(image: str, args: dict[str, str]) -> str | None:
    """Expand ARG references from global ARG defaults.

    None when the result is not a plain image reference: an ARG with no
    default, a form this parser does not handle (`${A:?}`, `${A%x}`, a nested
    reference), quotes or escapes (which Docker strips and this does not), or
    an image that expands to nothing.
    """
    parts, end = [], 0
    for match in _ARG_REF.finditer(image):
        value = _expand(match, args)
        if value is None:
            return None
        parts += [image[end : match.start()], value]
        end = match.end()
    result = "".join(parts) + image[end:]
    return result if _IMAGE_REF.fullmatch(result) else None


def split_image(image: str) -> tuple[str, str | None]:
    """('registry/path/name', tag or None) with any @digest removed."""
    image = image.split("@", 1)[0]
    slash = image.rfind("/")
    colon = image.rfind(":")
    if colon > slash:
        return image[:colon], image[colon + 1 :]
    return image, None


def _base_image_problem(raw_image: str, image: str | None) -> str | None:
    """Why a non-stage FROM image is refused, or None when it is fine."""
    if image is None:
        return (
            f"cannot verify base image '{raw_image}': it does not expand to a "
            "plain image reference. Write it without quotes or escapes, give "
            "each ARG it uses a default before the first FROM, and use only "
            "$VAR, ${VAR}, ${VAR-x}, ${VAR:-x}, ${VAR+x} or ${VAR:+x} forms."
        )
    name, tag = split_image(image)
    if name.rsplit("/", 1)[-1].lower() != "python":
        return None
    tokens = (tag or "").lower().split("-")
    if any(release in tokens for release in ALLOWED_DEBIAN_RELEASES):
        return None
    allowed = ", ".join(f"-{r}" for r in ALLOWED_DEBIAN_RELEASES)
    return (
        f"base image '{image}' is not on an allowed Debian release: only "
        f"{allowed} tags are allowed. Use a tag such as python:3.12-slim-trixie: "
        "other releases may ship an OpenSSL without hybrid post-quantum TLS, "
        "and a tag with no release name does not say which one it is."
    )


def _arg_defaults(rest: str, args: dict[str, str]) -> dict[str, str]:
    """`ARG A=1 B` -> {"A": "1"}: only declarations that carry a default.

    A default can name an ARG declared before it (`ARG BASE=python:${PY}`),
    which Docker expands; one this parser cannot expand is kept as written.
    """
    defaults = {}
    for decl in rest.split():
        name, eq, default = decl.partition("=")
        if eq:
            default = default.strip("\"'")
            if "$" in default:
                default = _substitute(default, {**args, **defaults}) or default
            defaults[name] = default
    return defaults


def _from_problem(rest: str, args: dict[str, str], stages: set[str]) -> str | None:
    """Check one FROM instruction; records its stage name in `stages`."""
    words = [w for w in rest.split() if not w.startswith("--")]
    if not words:
        return None
    image = _substitute(words[0], args)
    problem = None
    # A stage name only counts from the next FROM on: `FROM python AS python`
    # still pulls the python image.
    if image is None or image.lower() not in stages | {"scratch"}:
        problem = _base_image_problem(words[0], image)
    if len(words) >= 3 and words[1].upper() == "AS":
        stages.add(words[2].lower())
    return problem


def check_dockerfile(path: str, text: str) -> list[Finding]:
    """Findings for every python base image not on an allowed Debian release.

    A FROM whose image cannot be fully expanded from the file's global ARG
    defaults is refused too, whatever image it names: the base it pulls
    cannot be known.
    """
    findings: list[Finding] = []
    global_args: dict[str, str] = {}
    stages: set[str] = set()
    seen_from = False
    for line, instruction in _logical_lines(text, newline_only=True):
        # Docker splits the keyword off at any whitespace, a tab included.
        keyword, _, rest = instruction.replace("\t", " ").partition(" ")
        keyword = keyword.upper()
        if keyword == "ARG" and not seen_from:
            global_args.update(_arg_defaults(rest, global_args))
        elif keyword == "FROM":
            seen_from = True
            problem = _from_problem(rest, global_args, stages)
            if problem:
                findings.append(Finding(path, line, problem))
        elif keyword == "RUN":
            findings.extend(Finding(path, line, p) for p in install_problems(rest))
    return findings


# --- rule 3: installs after the lock ----------------------------------------

# Words a shell runs a command behind: `then pip install`, `env X=1 pip ...`.
_WRAPPERS = {
    "sudo", "exec", "env", "time", "nice", "command", "!", "{",
    "if", "elif", "then", "else", "while", "until", "do",
}  # fmt: skip
# Wrapper options whose value is the next word: `nice -n 5`, `sudo -u app`.
_WRAPPER_VALUE_OPTIONS = {
    "nice": {"-n"},
    "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"},
    "env": {"-u", "-C", "-S"},
    "time": {"-f", "-o"},
}
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_PIP = re.compile(r"pip[\d.]*")
_PYTHON = re.compile(r"python[\d.]*")
_SHELLS = {"sh", "bash", "dash", "ash"}
_BUILDKIT_FLAG = re.compile(r"\s*--[a-z-]+=\S*")
# `pip ... install` or `pip ... sync` in a command's text, as separate words.
# A command that matches but is not an install the parser read is refused.
_LOOSE_INSTALL = re.compile(
    r"(?<![\w.=-])pip[\d.]*\b[^;&|\n]*?(?:^|(?<=[\s\"',\[]))(?:install|sync)(?![\w.-])"
)

# The same inside one word that was a quoted string (`-c'pip install x'`,
# `--split-string="pip install x"`). `install` and `sync` must be whole words
# there, so `pip installer` does not match.
_QUOTED_INSTALL = re.compile(
    r"pip[\d.]*(?:\s+\S+)*?\s+(?:install|sync)(?![\w.-])|pip-sync(?![\w.-])"
)

# pip's and uv's global options that take a value, as in `pip --cache-dir x install`.
_GLOBAL_VALUE_OPTIONS = {
    "--cache-dir",
    "--log",
    "--log-file",
    "--proxy",
    "--timeout",
    "--retries",
    "--exists-action",
    "--trusted-host",
    "--cert",
    "--client-cert",
    "--python",
    "--use-feature",
    "--use-deprecated",
    "--keyring-provider",
    "--progress-bar",
    "--directory",
    "--project",
    "--config-file",
    "--color",
    "-p",
}

# Install options whose value is the next word; `--opt=value` is one word either
# way, and a short option's value can also be attached (`-rfile`, `-Ur file`).
_VALUE_OPTIONS = {
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-t",
    "--target",
    "--prefix",
    "--root",
    "--python",
    "-p",
    "--platform",
    "--python-version",
    "--implementation",
    "--abi",
    "--only-binary",
    "--no-binary",
    "--upgrade-strategy",
    "--src",
    "--trusted-host",
    "--cache-dir",
    "--config-settings",
    "-C",
    "--extra",
    "--group",
    "--index",
    "--default-index",
    "--index-strategy",
    "--keyring-provider",
    "--resolution",
    "--prerelease",
    "--exclude-newer",
    "--link-mode",
    "--requirements",
    "--constraints",
    "--overrides",
    "--override",
    "--build-constraints",
    "--build-constraint",
    "-b",
}
# Options that name a file of requirements: pip's, and uv's spellings of them.
_FILE_OPTIONS = {
    "-r",
    "--requirement",
    "--requirements",
    "-c",
    "--constraint",
    "--constraints",
    "--overrides",
    "--override",
    "--build-constraints",
    "--build-constraint",
    "-b",
}


# An fd number glued to a redirect operator: the 2 of `2>&1`, not of `x 2 >f`.
# It runs on the raw text, so it also strips such digits inside quotes; that
# changes only the text a problem quotes (`'print(1<2)'` reads `print(<2)`).
_GLUED_FD = re.compile(r"(?<![^\s;&|()<>])\d+(?=[<>])")


class _Unparsed(Exception):
    """A RUN this check cannot split into commands."""


def _commands(run: str) -> list[list[str]]:
    """The words of each simple command in a RUN's shell form.

    A redirect target is kept as a command of its own, so a here-string
    (`sh <<< "pip install x"`) is still scanned for an install, and the fd
    number glued to a redirect (the 2 of `2>&1`) is dropped. A redirect operator
    (`>&`, `&>`, `>>`) is read whole, so it does not end the command. An
    unquoted `$(...)`, and a process substitution `<(...)`, is read as a
    command of its own and stands as the word `$(...)` or `<(...)` in the
    command around it, so `pip install -t $(pwd)/lib x` still reads `x`. Text
    glued after the `)` (`/lib`) becomes a word of its own (see Known limits).
    """
    # shlex reads `2>` and `2 >` alike, so drop an fd number while it is still
    # glued to its operator; a spaced `2` is an argument.
    run = _GLUED_FD.sub("", run.replace("\n", " ; "))
    lexer = shlex.shlex(run, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as exc:  # an unbalanced quote
        raise _Unparsed(str(exc)) from exc
    commands, current = [], []
    # One entry per open `(`: the kind and the enclosing command for a
    # substitution (`$(` for `$(...)`, `<(` for `<(...)` or `>(...)` as an
    # argument, `>` for one that is a redirect target, as in `> >(...)` or
    # `< <(...)`), None for a plain `(` that starts a subshell.
    stack: list[tuple[str, list[str]] | None] = []
    redirect_target = False
    for token in tokens:
        if not set(token) <= set("&|;()<>"):
            if redirect_target:
                redirect_target = False
                commands.append([token])
            else:
                current.append(token)
            continue
        i = 0
        while i < len(token):
            char = token[i]
            if char in "<>" or token[i : i + 2] == "&>":
                i += 1
                while i < len(token) and token[i] in "<>&|":
                    i += 1  # the rest of the operator: `>&`, `>>`, `<<<`
                if token[i : i + 1] == "(":  # `<(...)`: read the inside on its own
                    # `> >(tee log)`: the redirect's target, not an argument
                    stack.append((">" if redirect_target else "<(", current))
                    current = []
                    redirect_target = False
                    i += 1
                else:
                    redirect_target = True  # `> file`: the next word is not an argument
                continue
            i += 1
            redirect_target = False  # `;`, `&`, `|`, `(`, `)` end a redirect
            if char == "(" and current and current[-1].endswith("$"):
                stack.append(("$(", current))  # `$(`: read the inside on its own
                current = []
                continue
            if current:
                commands.append(current)
            current = []
            if char == "(":
                stack.append(None)
            elif char == ")" and stack:
                entry = stack.pop()
                if entry is not None:  # the end of a substitution
                    kind, current = entry
                    if kind == "$(":
                        current[-1] = current[-1][:-1] + "$(...)"
                    elif kind == "<(":
                        current.append("<(...)")
    if current:
        commands.append(current)
    return commands


def _skip_options(words: list[str], j: int) -> int:
    """Index of the first word at or after j that is not a global option."""
    while j < len(words) and words[j].startswith("-") and words[j] != "-":
        option, eq, _ = words[j].partition("=")
        j += 2 if option in _GLOBAL_VALUE_OPTIONS and not eq else 1
    return j


def _install_at(words: list[str], i: int) -> tuple[int, str] | None:
    """(index of the first argument, subcommand) when words[i] starts an install.

    The forms read are `pip [options] install`, `python [options] -m pip
    [options] install`, `uv [options] pip [options] install|sync` and
    `pip-sync`.
    """
    first = os.path.basename(words[i])
    if first == "pip-sync":  # pip-tools: installs exactly the files it names
        return i + 1, "sync"
    if _PIP.fullmatch(first):
        j = _skip_options(words, i + 1)
    elif _PYTHON.fullmatch(first):
        j = i + 1
        while (
            j < len(words) and words[j].startswith("-") and not words[j].startswith("-m")
        ):
            j += 2 if words[j] in ("-W", "-X") else 1  # python's own options
        if words[j : j + 1] == ["-m"] and _PIP.fullmatch("".join(words[j + 1 : j + 2])):
            j = _skip_options(words, j + 2)
        elif j < len(words) and _PIP.fullmatch(words[j].removeprefix("-m")):
            j = _skip_options(words, j + 1)  # `-mpip`
        else:
            return None
    elif first == "uv":
        j = _skip_options(words, i + 1)
        if words[j : j + 1] != ["pip"]:
            return None
        j = _skip_options(words, j + 1)
        if words[j : j + 1] == ["sync"]:
            return j + 1, "sync"
    else:
        return None
    if words[j : j + 1] == ["install"]:
        return j + 1, "install"
    return None


def _command_start(words: list[str]) -> int:
    """Skip `VAR=value` words, wrappers such as `env` or `then`, and their options."""
    i = 0
    wrapper = None
    while i < len(words):
        word = words[i]
        if word in _WRAPPERS:
            wrapper = word
            i += 1
        elif _ASSIGNMENT.match(word):
            i += 1
        elif word.startswith("-") and wrapper:
            # An option of the wrapper (`env -i`), and the value of one that
            # takes it (the 5 of `nice -n 5`).
            i += 2 if word in _WRAPPER_VALUE_OPTIONS.get(wrapper, ()) else 1
        else:
            break
    return i


def _mentions_install(words: list[str]) -> bool:
    """Whether words that are not a read install still hold one.

    That is any install form the reader accepts, starting at any word
    (`timeout 600 pip-sync f`), `pip ... install` across words
    (`echo pip install x`), or within one word that was a quoted string
    (`sh -c'pip install x'`).
    """
    if any(_install_at(words, k) for k in range(len(words))):
        return True
    if _LOOSE_INSTALL.search(" ".join(words)):
        return True
    return any(_QUOTED_INSTALL.search(word) for word in words)


def install_problems(run: str) -> list[str]:
    """Why a RUN instruction's package installs miss a floor (rule 3).

    An install the check can see but cannot read is refused, never passed:
    each command whose words hold `pip ... install` (or `sync`) must be an
    install the parser read.
    """
    while match := _BUILDKIT_FLAG.match(run):  # RUN --mount=... --network=...
        run = run[match.end() :]
    run = run.strip()
    commands = None
    if run.startswith("["):  # exec form, RUN ["pip", "install", "x"], if it is JSON
        try:
            words = json.loads(run)
        except ValueError:
            words = None  # not JSON: Docker runs it as shell form, `[ -f x ]`
        if isinstance(words, list) and words and all(isinstance(w, str) for w in words):
            if os.path.basename(words[0]) in _SHELLS and words[1:2] == ["-c"]:
                run = " ".join(words[2:3])  # ["sh", "-c", "..."]: read the script
            else:
                commands = [words]
    if commands is None:
        try:
            commands = _commands(run)
        except _Unparsed as exc:
            if not _LOOSE_INSTALL.search(run):
                return []
            return [
                f"cannot split this RUN into commands ({exc}), so its installs "
                "cannot be checked. Balance its quotes."
            ]
    problems = []
    unreadable = False
    for words in commands:
        start = _command_start(words)
        found = _install_at(words, start) if start < len(words) else None
        if found is None:
            # `sh -c "pip install x"`, `echo pip install x`, `xargs pip install`
            unreadable = unreadable or _mentions_install(words)
            continue
        # A wrapper's words can carry another install: `env -S "pip install x" pip`.
        unreadable = unreadable or _mentions_install(words[:start])
        args, subcommand = found
        problems.extend(_install_args_problems(words[args:], subcommand))
    if unreadable:
        problems.append(
            f"RUN '{run}' installs packages in a form this check cannot read (after "
            "another command, in a quoted string or a backtick). Run it "
            "as its own command: `pip install ...`, `uv pip install ...` or "
            "`python -m pip install ...`."
        )
    return problems


def _option_value(word: str) -> tuple[str, str | None] | None:
    """(option, value or None if it is the next word) for a value option.

    Reads `--opt=value`, `--opt`, `-r file`, `-rfile` and short options
    bundled as pip's parser reads them (`-Ur file`, `-qrfile`). None when the
    word is a flag that takes no value.
    """
    if word.startswith("--"):
        option, eq, value = word.partition("=")
        for full in ("--requirement", "--constraint"):
            # pip takes a unique prefix of a long option: `--requirem f`. One
            # that is not unique is an error in pip, so reading it is safe.
            if len(option) > 3 and full.startswith(option):
                option = full
        if option in _VALUE_OPTIONS:
            return option, value if eq else None
        return None
    for k, char in enumerate(word[1:], 2):
        if f"-{char}" in _VALUE_OPTIONS:
            return f"-{char}", word[k:] or None
    return None


def _install_args_problems(
    words: list[str], subcommand: str = "install", source: str = "RUN"
) -> list[str]:
    problems = []
    take_value = None
    substituted = False
    for word in words:
        if take_value is not None:
            if take_value in _FILE_OPTIONS:
                problems.extend(_install_file_problem(take_value, word, source))
            take_value = None
            continue
        if word.startswith("-") and word != "-":
            found = _option_value(word)
            if found is None:
                continue
            option, value = found
            if value is None:
                take_value = option
            elif option in _FILE_OPTIONS:
                problems.extend(_install_file_problem(option, value, source))
            continue
        if subcommand == "sync":  # `uv pip sync requirements.txt`
            problems.extend(_install_file_problem("sync", word, source))
            continue
        if "$(" in word or "`" in word or word.endswith("$"):
            if not substituted:  # one substitution can span several words
                problems.append(
                    f"{source} passes a `$(...)` or backtick command substitution "
                    "to the install, so the packages it names cannot be checked. "
                    "List them, or install from a requirements file."
                )
            substituted = True
            continue
        match = _REQ.match(word)
        name = normalise(match.group(1)) if match else ""
        if "$" in word:
            if name in FLOORS:
                problems.append(
                    f"{source} installs '{word}': the {name} version comes from a "
                    f"variable, so it cannot be checked against its floor "
                    f"{FLOORS[name][0]}. Write the version out."
                )
            continue  # any other variable: see Known limits
        direct_url = match and match.group(2).lstrip().startswith("@")
        if word.startswith(".") or ("/" in word and not direct_url):
            continue  # a path or a URL: see Known limits
        problem = _requirement_problem(word)
        if problem and source == "RUN":
            problems.append(f"RUN installs a package after the lock: {problem}")
        elif problem:
            problems.append(problem)
    if take_value in _FILE_OPTIONS:  # pip refuses a `-r` with no file too
        problems.append(
            f"{source} gives {take_value} no file, so what it installs cannot be checked."
        )
    return problems


# A `-r`/`-c` path is read only when it is plain, after at most one of these.
# No variable prefix is read: the tokenizer cannot see whether it was quoted,
# and an unquoted one is split into words (`D="x.in -r ."` adds a file).
_PATH_PREFIX = re.compile(r"(\$\(pwd\)|`pwd`)/")
# `$`: a variable, `$(...)` or `$'...'`; `` ` ``: a substitution; `(`: `<(...)`;
# `{`: `{a,b}` expansion.
_UNREAD_PATH_CHARS = frozenset("$`({")


def _install_file_problem(option: str, path: str, source: str = "RUN") -> list[str]:
    """A `-r`/`-c` file must have a name rule 2 reads, or nothing checks it.

    The path is an allowlist: plain text, after at most one `$(pwd)/` or
    `` `pwd`/ ``. Any other `$`, backtick, `(` or `{` (a variable, a
    substitution, ANSI-C quoting, `{a,b}`) is refused, and so is a URL, so no
    shell syntax has to be parsed to know which file the name is. So is a `#`,
    which pip reads as part of the name and uv as the start of a comment. A
    glob or `~` is not refused here; the name it ends in is checked like any
    other.
    """
    if path == "-":
        return []  # stdin: see Known limits
    if "://" in path:
        return [
            f"{source} installs from '{path}' ({option}), a URL, which this check "
            "does not read: install from a committed file, by path, with a name "
            "rule 2 reads (requirements.txt, constraints.txt, ...)."
        ]
    if "#" in path:
        return [
            f"{source} installs from '{path}' ({option}), a name with a `#`, which "
            "pip and uv read differently: rename the file."
        ]
    prefix = _PATH_PREFIX.match(path)
    rest = path[prefix.end() :] if prefix else path
    if not rest or not _UNREAD_PATH_CHARS.isdisjoint(rest):
        return [
            f"{source} installs from '{path}' ({option}), a path built from a "
            "substitution, variable or brace expansion, which this check does not "
            "read: write the path out"
            + (
                ' (a `"$(pwd)/..."` prefix is read when quoted).'
                if source == "RUN"
                else "."
            )
        ]
    name = os.path.basename(rest)
    if name == "pyproject.toml" or REQUIREMENTS_NAME.search(name):
        return []  # a file rule 2 reads
    return [
        f"{source} installs from '{path}' ({option}), which this check does not read: "
        "name it requirements.txt, requirements-<x>.txt, <x>-requirements.txt or "
        "constraints.txt (`_` or `.` also work in place of `-`) so its floors are "
        "checked."
    ]


# --- rule 2: dependency floors ----------------------------------------------


def _line_of(text: str, needle: str) -> int:
    index = text.find(needle)
    return text.count("\n", 0, index) + 1 if index >= 0 else 1


def check_uv_lock(path: str, text: str) -> list[Finding]:
    """Findings for every locked FLOORS package below its floor."""
    findings: list[Finding] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [Finding(path, 1, f"cannot parse lock file: {exc}")]
    for package in data.get("package", []):
        name = normalise(str(package.get("name", "")))
        if name not in FLOORS:
            continue
        floor, why = FLOORS[name]
        version = str(package.get("version", ""))
        if not at_least(version, floor):
            needle = f'name = "{package.get("name")}"\nversion = "{version}"'
            findings.append(
                Finding(
                    path,
                    _line_of(text, needle),
                    f"{name} {version} is locked; it must be {floor} or later "
                    f"({why}). Relock with `uv lock --upgrade-package {name}`.",
                )
            )
    return findings


_REQ = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$", re.DOTALL
)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_FLOOR = re.compile(r"\d+(?:\.\d+)*")
_CLAUSE = re.compile(r"^\s*(~=|===|==|!=|<=|>=|<|>)\s*([^\s,]+)\s*$")


def requirement_floor_ok(spec: str, floor: str) -> bool:
    """True when a requirement's specifier excludes every version below floor."""
    spec = spec.split(";", 1)[0].strip().strip("()").strip()
    if not spec:
        return False
    for clause in spec.split(","):
        match = _CLAUSE.match(clause)
        if not match:
            continue  # a clause this check cannot read: it sets no floor
        op, version = match.groups()
        if op in LOWER_BOUND_OPS and at_least(version.rstrip(".*"), floor):
            return True
    return False


def _requirements(data: dict) -> Iterator[str]:
    project = data.get("project", {})
    yield from project.get("dependencies", [])
    for group in project.get("optional-dependencies", {}).values():
        yield from group
    for group in data.get("dependency-groups", {}).values():
        yield from (item for item in group if isinstance(item, str))
    uv = data.get("tool", {}).get("uv", {})
    uv_lists = ("dev-dependencies", "constraint-dependencies", "override-dependencies")
    for key in uv_lists:
        yield from uv.get(key, [])


def check_pyproject(path: str, text: str) -> list[Finding]:
    """Findings for every direct FLOORS requirement not held at or above its floor."""
    findings: list[Finding] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        return [Finding(path, 1, f"cannot parse pyproject.toml: {exc}")]
    for requirement in _requirements(data):
        if isinstance(requirement, str):
            problem = _requirement_problem(requirement)
            if problem:
                findings.append(Finding(path, _line_of(text, requirement), problem))
    for name, spec in _poetry_dependencies(data):
        problem = _poetry_problem(name, spec)
        if problem:
            findings.append(Finding(path, _line_of(text, name), problem))
    return findings


_POETRY_CLAUSE = re.compile(r"(\^|~=?|>=|==|=)?\s*(\d+(?:\.\d+)*)(?:\.\*)?")


def _poetry_dependencies(data: dict) -> Iterator[tuple[str, object]]:
    """(name, constraint) for each Poetry dependency, main and every group."""
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for table in tables:
        if isinstance(table, dict):
            yield from table.items()


def _poetry_problem(name: str, spec: object) -> str | None:
    """Why a Poetry constraint does not hold a FLOORS package at or above its floor.

    A constraint is a string or a table's `version`. Poetry reads `||` (or
    `|`) as "or" and a comma as "and", so each `||` branch must hold the
    floor: one of its comma-separated clauses that is a bare version or starts
    with `^`, `~`, `~=`, `>=` or `==` must set a lower bound at or above it. A
    branch with no such clause (`*`, `<2`) is refused: its lower bound cannot
    be read.
    """
    name = normalise(name)
    if name not in FLOORS:
        return None
    floor, why = FLOORS[name]
    version = spec.get("version") if isinstance(spec, dict) else spec
    branches = re.split(r"\|\|?", version) if isinstance(version, str) else [""]
    unread = False  # a branch with no lower bound
    for branch in branches:
        bounds = []  # each clause that sets a lower bound: `^1.83`, `>=1.83`, `1.83`
        for clause in branch.split(","):
            match = _POETRY_CLAUSE.fullmatch(clause.strip())
            if match:
                bounds.append(match.group(2))
        if not any(at_least(bound, floor) for bound in bounds):
            unread = not bounds
            break
    else:
        return None
    reason = (
        "has a constraint this check cannot read, so may allow" if unread else "allows"
    )
    return (
        f"Poetry dependency {name} = {spec!r} {reason} {name} below {floor} ({why}). "
        f'Declare it as "^{floor}" or ">={floor}".'
    )


def check_requirements_txt(path: str, text: str) -> list[Finding]:
    """Findings for every FLOORS requirement in a pip requirements file.

    A `-r` or `-c` line must name a file rule 2 reads, as in a RUN (rule 3):
    any other file it pulls in is not checked. Other option lines (`-e`,
    `--index-url`, ...) are skipped.
    """
    findings: list[Finding] = []
    # Continued lines are joined first; a finding names the line it starts on.
    for number, line in _logical_lines(text):
        if line.startswith("-"):
            try:
                # pip ends a line at a `#` after whitespace only, not inside a word.
                words = shlex.split(re.sub(r"(^|\s)#.*$", "", line))
            except ValueError as exc:  # an unbalanced quote
                findings.append(Finding(path, number, f"cannot parse this line: {exc}"))
                continue
            findings.extend(
                Finding(path, number, problem)
                for problem in _install_args_problems(words, source="This file")
            )
            continue
        # Drop a trailing comment and per-requirement options such as --hash.
        requirement = re.split(r"\s#|\s--", " " + line)[0].strip()
        problem = _requirement_problem(requirement)
        if problem:
            findings.append(Finding(path, number, problem))
    return findings


def _requirement_problem(requirement: str) -> str | None:
    """Why a PEP 508 requirement does not hold a FLOORS package at or above its floor."""
    match = _REQ.match(requirement)
    if not match:
        return None
    name = normalise(match.group(1))
    if name not in FLOORS:
        return None
    floor, why = FLOORS[name]
    if match.group(2).strip().startswith("@"):
        return (
            f"requirement '{requirement}' is a direct URL, so the {name} version "
            f"cannot be checked against its floor {floor} ({why}). Declare it "
            f"as '{name}>={floor}' or a pin at or above it."
        )
    if requirement_floor_ok(match.group(2), floor):
        return None
    return (
        f"requirement '{requirement}' allows {name} below {floor} ({why}). "
        f"Declare it as '{name}>={floor}' or a pin at or above it."
    )


# --- driver -----------------------------------------------------------------


def check_tree(root: Path) -> tuple[list[Finding], int]:
    """Run every rule over the files git tracks under root.

    Returns the findings and how many files were checked.
    """
    findings: list[Finding] = []
    checked = 0
    files = tracked_files(root)
    # Annotations name files from the top of the repository, not from root.
    prefix = _git(root, "rev-parse", "--show-prefix").strip()
    for rel in files:
        shown = prefix + rel
        name = os.path.basename(rel)
        if is_dockerfile(rel):
            checker = check_dockerfile
        elif name == "uv.lock":
            checker = check_uv_lock
        elif name == "pyproject.toml":
            checker = check_pyproject
        elif REQUIREMENTS_NAME.search(name):
            checker = check_requirements_txt
        else:
            continue
        try:
            # utf-8-sig: tolerate a byte-order mark.
            text = (root / rel).read_text(encoding="utf-8-sig")
        except FileNotFoundError:
            if (root / rel).is_symlink():
                problem = "tracked symlink does not resolve"
            else:
                problem = (
                    "tracked file is missing from the work tree (a sparse or "
                    "partial checkout?), so it cannot be checked"
                )
            findings.append(Finding(shown, 1, problem))
            continue
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(Finding(shown, 1, f"cannot read file: {exc}"))
            continue
        checked += 1
        findings.extend(checker(shown, text))
    return findings, checked


def parse_floors(text: str) -> dict[str, tuple[str, str]]:
    """`grpcio=1.83, psycopg2-binary=2.9.11` -> FLOORS entries."""
    floors = {}
    for item in re.split(r"[,\n]", text):
        item = item.split("#", 1)[0].strip()
        if not item:
            continue
        name, eq, version = (part.strip() for part in item.partition("="))
        if not eq or not _NAME.fullmatch(name) or not _FLOOR.fullmatch(version):
            raise CheckError(f"--floors entry '{item}' is not NAME=VERSION")
        name = normalise(name)
        default = FLOORS.get(name)
        if default and not at_least(version, default[0]):
            raise CheckError(
                f"--floors entry '{item}' is below the built-in floor {default[0]} "
                f"({default[1]}); a caller can raise a floor, not lower it"
            )
        floors[name] = (version, "floor set by the caller")
    return floors


def main(argv: list[str] | None = None) -> int:
    """Print findings as annotations; return the process exit status."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="repository root")
    parser.add_argument(
        "--floors",
        default="",
        help="NAME=VERSION pairs, split by commas or newlines, that add a floor "
        "or raise a default one",
    )
    args = parser.parse_args(argv)
    try:
        FLOORS.update(parse_floors(args.floors))
        findings, checked = check_tree(args.root.resolve())
    except CheckError as exc:
        print(f"::error::{_escape(str(exc))}")
        return 2
    for finding in findings:
        print(finding.annotation())
    if findings:
        print(f"{len(findings)} problem(s) found.", file=sys.stderr)
        return 1
    if checked == 0:
        print(
            "::error::no Dockerfile, uv.lock, pyproject.toml or requirements file "
            "found to check"
        )
        return 2
    print(
        f"Checked {checked} file(s): Python base images and TLS-bundling "
        "dependency floors are all OK."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
