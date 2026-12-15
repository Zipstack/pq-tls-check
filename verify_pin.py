#!/usr/bin/env python3
"""Refuse to run unless this action was pinned to a full commit SHA on main.

A caller writes `uses: Zipstack/pq-tls-check@<sha>`. GitHub resolves that SHA
in the whole fork network, so a commit pushed to any fork of this repository
can be named as if it were ours (an "impostor commit"). This step asks the
GitHub API whether the pinned commit is on this repository's main branch and
stops the job if it is not, or if the answer cannot be had.

A local `uses: ./` (this repository's own CI) runs from the checkout, has no
pin, and is not checked.

Exit status: 0 verified or local, 1 refused.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import PurePath

SHA = re.compile(r"[0-9a-f]{40}")
BRANCH = "main"
ATTEMPTS = 3


class Refused(Exception):
    """The pin is not one this action runs from."""


def pinned_ref(action_path: str) -> tuple[str, str, str] | None:
    """`.../_actions/<owner>/<repo>/<ref>` -> (owner, repo, ref); None if local."""
    parts = PurePath(action_path).parts
    if "_actions" not in parts:
        return None
    index = len(parts) - 1 - parts[::-1].index("_actions")
    rest = parts[index + 1 :]
    if len(rest) < 3:
        raise Refused(f"cannot read the action's pin from its path '{action_path}'")
    return rest[0], rest[1], rest[2]


def fetch_json(url: str, token: str) -> dict:
    """GET url from the GitHub API, retrying transient failures."""
    if not url.startswith("https://"):
        raise Refused(f"refusing a non-https API URL: {url}")
    request = urllib.request.Request(url)  # noqa: S310 - https checked above
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - https
                return json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code < 500 and exc.code != 429:
                raise Refused(f"GitHub API answered {exc.code} for {url}") from exc
            last = f"GitHub API answered {exc.code}"
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last = f"GitHub API call failed: {exc}"
        if attempt < ATTEMPTS:
            time.sleep(2**attempt)
    raise Refused(f"{last} for {url} after {ATTEMPTS} attempts")


def verify(
    action_path: str,
    api_url: str,
    token: str,
    fetch: Callable[[str, str], dict] = fetch_json,
) -> str:
    """Return what was verified; raise Refused when the pin is not acceptable."""
    pin = pinned_ref(action_path)
    if pin is None:
        return "running from a local checkout (uses: ./): no pin to check"
    owner, repo, ref = pin
    if not SHA.fullmatch(ref):
        raise Refused(
            f"pin {owner}/{repo}@{ref} is not a full commit SHA. Tags and branches "
            "can be moved; pin a 40-character commit SHA from main."
        )
    url = f"{api_url.rstrip('/')}/repos/{owner}/{repo}/compare/{BRANCH}...{ref}"
    status = fetch(url, token).get("status")
    # main...sha is "behind" or "identical" exactly when sha is on main.
    if status not in ("behind", "identical"):
        raise Refused(
            f"commit {ref} is not on {owner}/{repo}'s {BRANCH} branch "
            f"(compare status '{status}'). Pin a commit from {BRANCH}."
        )
    return f"{owner}/{repo}@{ref} is on {BRANCH}"


def main() -> int:
    """Check the pin of the running action; print the outcome."""
    try:
        message = verify(
            os.environ.get("GITHUB_ACTION_PATH", ""),
            os.environ.get("GITHUB_API_URL", "https://api.github.com"),
            os.environ.get("GH_TOKEN", ""),
        )
    except Refused as exc:
        print(f"::error::{exc}")
        return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
