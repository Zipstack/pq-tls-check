# pq-tls-check

A GitHub Action that fails when a repository would drop hybrid post-quantum
TLS (the `X25519MLKEM768` key exchange):

1. A `FROM python:<tag>` stage in a Dockerfile or Containerfile must use a
   Debian trixie tag, such as `python:3.12-slim-trixie`. Trixie ships OpenSSL
   3.5, which offers the hybrid group by default; bookworm's OpenSSL 3.0 does
   not, and a tag with no release name can move to either.
2. Packages that bundle their own TLS library must stay at or above the first
   release that offers the hybrid group: `psycopg2-binary` 2.9.11 and `grpcio`
   1.83. Locked versions in `uv.lock` are checked, and so are direct
   requirements in `pyproject.toml` and in any `.txt` file whose name has
   `requirements` or `constraints` as a word split off by `-`, `_` or `.`
   (`requirements.txt`, `requirements-dev.txt`, `dev_requirements.txt`,
   `constraints.txt`). Poetry's dependency tables count too, and a `-r` or
   `-c` line in a requirements file must name one of those files.
3. A Dockerfile `RUN pip install` / `uv pip install` / `python -m pip install`
   / `uv pip sync` / `pip-sync` is held to the same floors, and any
   requirements file it reads (`-r`, `-c`, and uv's `--requirements`,
   `--constraints`, `--override(s)` and `--build-constraint(s)`/`-b`) must be
   one rule 2 checks. An install the check finds
   but cannot read (inside a shell-form `sh -c "..."`, a here-string, a
   backtick or a quoted `"$(...)"`, or a floor package whose version is a
   shell variable) is refused. The check is built to catch mistakes, not a
   Dockerfile written to hide an install.

`check_pq_tls.py` documents each rule and its known limits. It uses only the
Python standard library.

## Usage

Run it as a step inside the job your branch rules already require, so the
check keeps its name:

```yaml
permissions:
  contents: read

jobs:
  pq-tls:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # vX
        with:
          persist-credentials: false
      - uses: actions/setup-python@<sha> # vX
        with:
          python-version: "3.12"
      - uses: Zipstack/pq-tls-check@<40-character commit SHA from main>
```

Inputs:

| Input | Default | Meaning |
|---|---|---|
| `root` | `.` | Directory to check, relative to the workspace. It must be inside a git work tree: only files git tracks are read. |
| `floors` | empty | `NAME=VERSION` pairs, split by commas or newlines, that add a floor or raise a default one. A default floor cannot be lowered. |

The action needs Python 3.11 or later on the runner and `git`.

## Security

- **Pin a full commit SHA from `main`.** The action's first step refuses a tag
  or branch pin, a short SHA, and a commit that is not on this repository's
  `main` (for example an unmerged pull request's head). If the GitHub API
  cannot answer (an outage or a rate limit), it prints a warning and the job
  goes on: a check for mistakes should not stop every caller's merges while
  GitHub is degraded.
- **That step catches mistakes, not attacks.** GitHub runs the `action.yml`
  and scripts of the pinned commit, and resolves a SHA anywhere in the fork
  network. A commit pushed to a fork can therefore be pinned as if it were
  ours and simply leave the check out. The defence is in the calling
  repository: review every change to the pin, and confirm the new SHA is on
  this repository's `main`.
- **No secrets.** The action reads the repository and calls the GitHub API
  with the job's own `github.token`, read-only. Do not pass it secrets, and
  give the calling job `permissions: contents: read`.
- Inputs reach the scripts through environment variables, never through
  `${{ }}` inside a shell command.

## Updating the pin

After a change merges here, take the new commit SHA from `main` and update the
`uses:` line in each calling repository in its own pull request, so the change
is reviewed where it takes effect.

## Development

```sh
python3 -m unittest discover -s tests
ruff check . && ruff format --check .
```

CI runs the unit tests on Python 3.11 to 3.13, ruff at a pinned version, and
the action itself (`uses: ./`) against a fixture that must pass and one for
each rule that must fail.

Never commit `.env` files, keys or credentials: this repository is public, and
a pushed commit stays reachable after its branch is deleted.
