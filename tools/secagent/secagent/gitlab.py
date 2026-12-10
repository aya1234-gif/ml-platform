"""Kept for compatibility: GitLab merge requests now live in forge.py (GitLab, GitHub, any git host)."""
from .forge import propose


def open_mr(repo, patch_text, title, description, target=None, remote="origin", dry_run=False):
    return propose(repo, patch_text, title, description, platform="gitlab", remote=remote, dry_run=dry_run, target=target)
