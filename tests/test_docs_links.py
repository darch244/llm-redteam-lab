"""Automated test ensuring all internal markdown links across the repository resolve."""

from __future__ import annotations

import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

# Matches markdown links [text](target) excluding images ![...](...)
_MD_LINK_PATTERN = re.compile(r"(?<!\!)\[(?P<text>[^\]]*)\]\((?P<target>[^\)]+)\)")


def _get_markdown_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for p in REPO_ROOT.rglob("*.md"):
        # Exclude virtualenvs, caches, build, egg-info
        parts = p.parts
        ignored_dirs = [".git", ".venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", "build", "egg-info"]
        if any(ignored in parts for ignored in ignored_dirs):
            continue
        files.append(p)
    return sorted(files)


def test_internal_markdown_links_resolve() -> None:
    md_files = _get_markdown_files()
    assert len(md_files) >= 5, "Should find at least root and docs markdown files"

    broken_links: list[str] = []

    for file_path in md_files:
        content = file_path.read_text(encoding="utf-8")
        for match in _MD_LINK_PATTERN.finditer(content):
            target = match.group("target").strip()

            # Ignore web links, mailto, empty targets
            if target.startswith(("http://", "https://", "mailto:", "ftp://")):
                continue
            if not target:
                continue

            # Strip query params and in-page anchor fragments (#section)
            clean_target = target.split("#")[0].split("?")[0].strip()
            if not clean_target:
                # In-page anchor only
                continue

            # Resolve relative path
            resolved = (file_path.parent / clean_target).resolve()

            # Also try resolving from repo root if relative failed and path starts with docs/ or similar
            if not resolved.exists():
                from_root = (REPO_ROOT / clean_target).resolve()
                if from_root.exists():
                    resolved = from_root

            if not resolved.exists():
                rel_source = file_path.relative_to(REPO_ROOT)
                broken_links.append(f"{rel_source} -> {target} (resolved to {resolved})")

    assert not broken_links, "Found broken internal markdown links:\n" + "\n".join(broken_links)
