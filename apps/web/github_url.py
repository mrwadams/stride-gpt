"""Parse a GitHub repository URL into its host, owner and repository name.

Kept free of Streamlit so it can be unit-tested; ``main.analyze_github_repo``
uses it.
"""

from __future__ import annotations

from urllib.parse import urlparse


def parse_github_repo_url(repo_url: str) -> tuple[str, str, str]:
    """Return ``(hostname, owner, repo)`` for a GitHub repository URL.

    The owner and repository are the first two path segments, so a URL copied
    from a page inside the repository (``.../owner/repo/tree/main/src`` or
    ``.../owner/repo/blob/main/app.py``) names the same repository as
    ``.../owner/repo``. A trailing slash or a ``.git`` suffix is ignored.
    The hostname is lower-cased and empty when the URL has none.

    Raises ``ValueError`` when the path has fewer than two segments.
    """
    parsed = urlparse(repo_url.strip())
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError(
            f"'{repo_url}' doesn't look like a GitHub repository URL. "
            "Expected the form https://github.com/owner/repo."
        )
    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    return (parsed.hostname or "").lower(), owner, repo
