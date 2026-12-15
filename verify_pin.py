#!/usr/bin/env python3
"""Refuse to run unless this action was pinned to a full commit SHA on main.

This catches a pin made by mistake: a tag or branch (which can be moved), a
short SHA, or a commit that is not on this repository's main branch, such as
the head of an unmerged pull request. It asks the GitHub API whether the
pinned commit is on main, and stops the job if it is not.

When the API cannot answer (an outage, a rate limit, a network error after
the retries), it warns and lets the job go on. A check for mistakes is not
worth stopping every calling repository's merges while GitHub is degraded.

It cannot stop a malicious pin. GitHub runs the action.yml and this file from
the pinned commit, so a commit pushed to a fork of this repository brings its
own copies and can leave this check out. Only the calling repository can
defend against that, by reviewing each pin change against this repository's
main branch.

A local `uses: ./` (this repository's own CI) runs from the checkout, has no
pin, and is not checked.

Exit status: 0 verified, local, or unconfirmed (with a warning); 1 refused.
"""

from __future__ import annotations

import http.client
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
MAX_WAIT = 20  # seconds; a longer Retry-After is not waited for


class Refused(Exception):
    """The pin is not one this action runs from."""


class Unconfirmed(Exception):
    """The GitHub API could not say whether the pin is on main."""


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


def _rate_limited(exc: urllib.error.HTTPError) -> bool:
    headers = exc.headers or {}
    return exc.code == 429 or (
        exc.code == 403
        and (headers.get("Retry-After") or headers.get("X-RateLimit-Remaining") == "0")
    )


def _says_rate_limited(exc: urllib.error.HTTPError) -> bool:
    """A 403 whose body names a rate limit.

    A secondary rate limit can come with neither Retry-After nor
    X-RateLimit-Remaining, and GitHub then asks for a wait of at least a
    minute.
    """
    try:
        body = exc.read(4096)
    except (OSError, http.client.HTTPException):
        return False
    return b"rate limit" in (body or b"").lower()


def _wait(exc: urllib.error.HTTPError | None, attempt: int) -> float | None:
    """Seconds before the next attempt, or None when waiting cannot help.

    That is a spent primary rate limit (`X-RateLimit-Remaining: 0`, which
    resets up to an hour later) or a Retry-After longer than MAX_WAIT.
    """
    headers = exc.headers if exc is not None and exc.headers else {}
    if headers.get("X-RateLimit-Remaining") == "0":
        return None
    retry_after = headers.get("Retry-After")
    if retry_after and retry_after.isdigit():
        return int(retry_after) if int(retry_after) <= MAX_WAIT else None
    return 2**attempt


def fetch_json(url: str, token: str) -> dict:
    """GET a JSON object from the GitHub API, retrying transient failures.

    Raises Refused for an answer that settles it (a 4xx other than a rate
    limit, a JSON body that is not an object) and Unconfirmed when no answer
    could be had. A body that does not parse as JSON is retried like a
    dropped connection.
    """
    if not url.startswith("https://"):
        raise Refused(f"refusing a non-https API URL: {url}")
    request = urllib.request.Request(url)  # noqa: S310 - https checked above
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    for attempt in range(1, ATTEMPTS + 1):
        http_error = None
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                data = json.load(response)
            if not isinstance(data, dict):
                raise Refused(f"GitHub API returned no JSON object for {url}")
            return data
        except urllib.error.HTTPError as exc:
            if _rate_limited(exc):
                last = f"GitHub API rate limit hit ({exc.code})"
            elif exc.code >= 500:
                last = f"GitHub API answered {exc.code}"
            elif exc.code == 403 and _says_rate_limited(exc):
                raise Unconfirmed(
                    f"GitHub API secondary rate limit hit (403) for {url}"
                ) from exc
            else:
                raise Refused(f"GitHub API answered {exc.code} for {url}") from exc
            http_error = exc
        # A dropped connection can surface while the body is read, outside the
        # URLError wrapping urlopen does for the request itself.
        except (OSError, http.client.HTTPException, ValueError) as exc:
            last = f"GitHub API call failed: {exc!r}"
        wait = _wait(http_error, attempt)
        if wait is None:
            raise Unconfirmed(f"{last} for {url}")
        if attempt < ATTEMPTS:
            time.sleep(wait)
    raise Unconfirmed(f"{last} for {url} after {ATTEMPTS} attempts")


def verify(
    action_path: str,
    api_url: str,
    token: str,
    fetch: Callable[[str, str], dict] | None = None,
) -> str:
    """Return what was verified; raise Refused when the pin is not acceptable.

    Raises Unconfirmed when the GitHub API cannot answer.
    """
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
    status = (fetch or fetch_json)(url, token).get("status")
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
    except Unconfirmed as exc:
        print(f"::warning::could not confirm the pin is on {BRANCH} ({exc}); going on")
        return 0
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
