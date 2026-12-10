"""Propose the proven fixes as a merge request (GitLab) or pull request (GitHub), or a plain branch (any git host).

    platform = auto      detect from CI variables, then from the remote URL
               gitlab    git push options create the merge request (no API library, works on self-hosted GitLab)
               github    git push, then the REST API (GitHub.com or GitHub Enterprise) or the `gh` CLI
               git       push the branch only (Bitbucket, Gitea, Azure DevOps...): open the request in the web UI

Credentials (never in files):
  GitLab CI   SECAGENT_GITLAB_TOKEN  project access token, scope write_repository
  GitHub      GITHUB_TOKEN (Actions provides it; needs "contents: write" + "pull-requests: write")
              or SECAGENT_GITHUB_TOKEN, or a logged-in `gh` CLI
  Laptop      your normal git credentials for the push

It never touches your current branch: it works in a temporary worktree, commits on
secagent/fixes-<date>, pushes that branch, and leaves the merge to a human.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request

LABEL = "security"


def _git(args, cwd, check=True):
    r = subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])}: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout.strip()


def remote_url(repo, remote="origin"):
    return _git(["remote", "get-url", remote], repo, check=False)


def push_target(repo, remote="origin"):
    """The remote to push to from the temporary worktree. A relative local path (../server.git) would be
    resolved against the worktree, so it is made absolute against the repository."""
    url = remote_url(repo, remote)
    if url and "://" not in url and "@" not in url and not os.path.isabs(url):
        return os.path.abspath(os.path.join(repo, url))
    return remote


def detect(repo, remote="origin"):
    if os.environ.get("GITLAB_CI"):
        return "gitlab"
    if os.environ.get("GITHUB_ACTIONS"):
        return "github"
    url = remote_url(repo, remote).lower()
    if "github" in url:
        return "github"
    if "gitlab" in url:
        return "gitlab"
    return "git"


def split_remote(url):
    """'git@host:group/sub/proj.git' or 'https://user@host/group/sub/proj.git' -> ('host', 'group/sub/proj')."""
    u = url.strip()
    if "://" in u:
        rest = u.split("://", 1)[1].split("@")[-1]
        host, _, path = rest.partition("/")
        host = host.split(":")[0]
    else:
        rest = u.split("@")[-1]
        host, _, path = rest.partition(":")
    path = path.strip("/")
    return host, path[:-4] if path.endswith(".git") else path


def github_slug(url):
    m = re.search(r"[:/]([^/:]+)/([^/]+?)(?:\.git)?/?$", url or "")
    return f"{m.group(1)}/{m.group(2)}" if m else ""


def default_branch(repo, remote="origin"):
    for env in ("CI_DEFAULT_BRANCH", "GITHUB_BASE_REF"):
        if os.environ.get(env):
            return os.environ[env]
    ref = _git(["symbolic-ref", "-q", f"refs/remotes/{remote}/HEAD"], repo, check=False)
    return ref.rsplit("/", 1)[-1] if ref else (_git(["branch", "--show-current"], repo, check=False) or "main")


def propose(repo, patch_text, title, description, platform="auto", remote="origin", dry_run=False, target=None):
    if not patch_text.strip():
        return "nothing to propose"
    _git(["rev-parse", "--is-inside-work-tree"], repo)
    platform = detect(repo, remote) if platform in (None, "", "auto") else platform
    target = target or default_branch(repo, remote)
    branch = f"secagent/fixes-{time.strftime('%Y%m%d-%H%M%S')}"
    wt = tempfile.mkdtemp(prefix="secagent_wt_")
    base = f"{remote}/{target}" if _git(["rev-parse", "--verify", "-q", f"{remote}/{target}"], repo, check=False) else "HEAD"
    _git(["worktree", "add", "-q", "-b", branch, wt, base], repo)
    try:
        pf = os.path.join(wt, ".secagent.patch")
        with open(pf, "w") as fh:
            fh.write(patch_text)
        _git(["apply", "--whitespace=nowarn", "--unidiff-zero", pf], wt)  # a hunk may skip context next to a secret
        os.remove(pf)
        _git(["add", "-A"], wt)
        _git(["-c", "user.name=secagent", "-c", "user.email=secagent@localhost", "commit", "-q", "-m", title,
              "-m", "Proposed by secagent. Each code fix passed: syntax check, re-scan and tests. Review before merging."], wt)
        if dry_run:
            return f"dry run ({platform}): branch {branch} committed locally, not pushed"
        if platform == "gitlab":
            return _gitlab(repo, wt, remote, branch, target, title, description)
        if platform == "github":
            return _github(repo, wt, remote, branch, target, title, description)
        _git(["push", "-q", push_target(repo, remote), f"{branch}:{branch}"], wt)
        return f"branch {branch} pushed: open the merge/pull request into {target} in your git host"
    finally:
        _git(["worktree", "remove", "--force", wt], repo, check=False)


# ---------------------------------------------------------------- GitLab
def _gitlab(repo, wt, remote, branch, target, title, description):
    tok = os.environ.get("SECAGENT_GITLAB_TOKEN")
    server, path = os.environ.get("CI_SERVER_URL"), os.environ.get("CI_PROJECT_PATH")
    push = f"https://oauth2:{tok}@{server.split('://', 1)[-1].rstrip('/')}/{path}.git" if tok and server and path else push_target(repo, remote)
    opts = ["-o", "merge_request.create", "-o", f"merge_request.target={target}",
            "-o", f"merge_request.title={title}", "-o", "merge_request.description=" + " ".join(description.split())[:3000],
            "-o", "merge_request.remove_source_branch", "-o", f"merge_request.label={LABEL}"]
    _git(["push", "-q"] + opts + [push, f"{branch}:{branch}"], wt)
    return f"GitLab merge request opened from {branch} into {target}"


# ---------------------------------------------------------------- GitHub
def _github(repo, wt, remote, branch, target, title, description):
    url = remote_url(repo, remote)
    slug = os.environ.get("GITHUB_REPOSITORY") or github_slug(url)
    tok = os.environ.get("SECAGENT_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    push = push_target(repo, remote)
    if tok and os.environ.get("GITHUB_ACTIONS"):
        host = os.environ.get("GITHUB_SERVER_URL", "https://github.com").split("://", 1)[-1].rstrip("/")
        push = f"https://x-access-token:{tok}@{host}/{slug}.git"
    _git(["push", "-q", push, f"{branch}:{branch}"], wt)
    if tok and slug:
        api = os.environ.get("GITHUB_API_URL") or _api_for(url)
        pr = _api(f"{api}/repos/{slug}/pulls", tok,
                  {"title": title, "head": branch, "base": target, "body": description, "maintainer_can_modify": True})
        try:   # label is best effort: the label may not exist, the token may lack issues:write
            _api(f"{api}/repos/{slug}/issues/{pr['number']}/labels", tok, {"labels": [LABEL]})
        except Exception:  # noqa: BLE001
            pass
        return f"GitHub pull request #{pr['number']} opened: {pr.get('html_url', '')}"
    if shutil.which("gh"):
        r = subprocess.run(["gh", "pr", "create", "--head", branch, "--base", target, "--title", title,
                            "--body", description], cwd=repo, capture_output=True, text=True)
        if r.returncode == 0:
            return f"GitHub pull request opened: {r.stdout.strip()}"
        raise RuntimeError(f"gh pr create: {r.stderr.strip()[-200:]}")
    return f"branch {branch} pushed; set GITHUB_TOKEN (or log in with gh) to open the pull request automatically"


def _api_for(url):
    host = re.sub(r"^(https?://|git@|ssh://git@)", "", url).split("/")[0].split(":")[0]
    return "https://api.github.com" if host in ("github.com", "") else f"https://{host}/api/v3"   # GitHub Enterprise


def _api(url, tok, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github+json",
                                          "Content-Type": "application/json", "User-Agent": "secagent"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)
