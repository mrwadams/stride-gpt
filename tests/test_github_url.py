"""Tests for the web UI's GitHub repository URL parser."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# apps/web isn't a package on the default path; add it so we can import the parser.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "apps" / "web"))

from github_url import parse_github_repo_url


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner/repo",
        "https://github.com/owner/repo/",
        "https://github.com/owner/repo.git",
        "https://GitHub.com/owner/repo",
        "  https://github.com/owner/repo  ",
    ],
)
def test_repository_root_urls(url):
    assert parse_github_repo_url(url) == ("github.com", "owner", "repo")


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/owner/repo/tree/main",
        "https://github.com/owner/repo/tree/main/src/app",
        "https://github.com/owner/repo/blob/main/README.md",
        "https://github.com/owner/repo/issues/42",
    ],
)
def test_urls_inside_the_repository_name_the_repository(url):
    # Owner and repo are the first two path segments, not the last two.
    assert parse_github_repo_url(url) == ("github.com", "owner", "repo")


def test_enterprise_host_is_returned_lower_cased():
    assert parse_github_repo_url("https://GHE.example.com/team/svc") == (
        "ghe.example.com",
        "team",
        "svc",
    )


@pytest.mark.parametrize("url", ["https://github.com/", "https://github.com/owner", ""])
def test_urls_without_owner_and_repo_are_rejected(url):
    with pytest.raises(ValueError, match="doesn't look like a GitHub repository URL"):
        parse_github_repo_url(url)
