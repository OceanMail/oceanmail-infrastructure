#!/usr/bin/env python3
"""Portable public-source verification utility.

Given explicit repository refs (``owner/repo@ref``), verifies — using only
unauthenticated public GitHub API access, no credentials, no administrative
writes — that:

  * the ref resolves to a real commit (and matches an expected SHA, if one
    was supplied on the command line as ``owner/repo@expected_sha``);
  * that commit's author/committer email matches this project's allowed
    identity pattern (GitHub-provided ``@users.noreply.github.com``
    addresses), rather than something that looks like a personal address
    this organization's publication effort is trying to scrub;
  * a GitHub-recognized license file is present;
  * ``.github/workflows/*.yml`` files do not use patterns this project
    treats as public-CI-unsafe: a ``self-hosted`` runner label or the
    ``pull_request_target`` trigger. A workflow whose execution target this
    text check cannot see (a runner ``group:``, a ``${{ }}`` expression in
    ``runs-on``, or a job that calls a reusable workflow) is reported
    ``not_inspected``, never ``verified``: the absence of a literal
    ``self-hosted`` token does not certify where it runs. The same holds for
    a spelling the text check cannot follow: a YAML alias or a backslash
    escape in an ``on`` or ``runs-on`` value, one of those keys written
    inside a ``{ }`` mapping or as a ``? key``, or a file in which no ``on``
    key, or no ``runs-on`` or ``uses`` key, is found at all.

The verifier does not compare trees or file contents against any expected
baseline; that is outside what it claims.

Every check reports exactly one of three states: ``verified``, ``failed``,
or ``not_inspected``. ``not_inspected`` (a network error, a dropped
connection, a rate limit, an unexpected response shape) is never silently treated as passing and is
never folded into ``verified`` — an inconclusive check must read as
inconclusive, not clean.

This is a small reliability checker, not a deployment system and not a
complete YAML security parser: the workflow check is plain substring/regex
matching against the raw file text, not a YAML-aware analysis, and it can
be fooled by anything that would fool a text search (a matching string
inside a comment or a string literal, for instance). It reports what the
literal text contains, nothing more.

No credential of any kind is used, read, or logged — every request is
unauthenticated and only ever reads. Refuses outright, before making any
network request, to target a repository whose name matches this
organization's historical/frozen/archive naming convention
(``*-archive``, ``*-prototype``, ``*-sanitizing``, ``bempic*``), or whose
name or ref is not one GitHub could have issued (``x-archive/``, ``..``) — this
utility must never be pointed at private archives, and treats a name that
merely looks like one as reason enough to refuse rather than to press on
and see what happens.

Platform note (recorded here because it was discovered running this tool,
not assumed): in an ordinary environment — a contributor's own machine, an
unrestricted CI runner — unauthenticated ``api.github.com`` calls reach any
public repository, subject only to GitHub's own published unauthenticated
rate limit. Run from inside a Claude Code Remote session, however,
``api.github.com`` is additionally intercepted by that session's own agent
proxy and scoped to whatever repositories the session has been granted
access to (its "Repository Scope"); a repository outside that scope
returns HTTP 403 from the proxy itself, with a body naming the proxy, not
from GitHub. This tool cannot distinguish that case from a real GitHub-side
403 and correctly reports it as ``not_inspected`` either way — which is
the right behavior (an inconclusive check must never read as passing) even
though the underlying cause differs. This is a property of that sandbox,
not of this tool or of GitHub's public API; outside such a session this
utility needs no repository allowlisting at all.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import http.client
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote

API_ROOT = "https://api.github.com"
USER_AGENT = "oceanmail-infrastructure-verify-public-source/1"


def _quote_path(value: str) -> str:
    # Preserves '/' since a ref may legitimately be a branch name containing one.
    return quote(value, safe="/")

# Matches this organization's own historical/frozen naming convention
# (REPOSITORIES.md: "Frozen/historical repositories"). Refused outright
# rather than merely discouraged — see the module docstring.
_FORBIDDEN_NAME_PATTERN = re.compile(
    r"(-archive|-prototype|-sanitizing)$|^bempic", re.IGNORECASE
)

# The only characters GitHub allows in an owner or repository name. Anything
# else (a slash, a query, whitespace) could make the name the guard above
# looks at differ from the repository the request reaches.
_VALID_NAME_PATTERN = re.compile(r"[A-Za-z0-9._-]+")

# GitHub issues these addresses itself for commits made through its web UI
# or API with a verified account; they cannot be typed in by hand the way
# a personal address can, which is why they're the allowed pattern here
# rather than any particular literal address.
_ALLOWED_COMMIT_EMAIL = re.compile(r"^[^@\n]+@users\.noreply\.github\.com$", re.IGNORECASE)

_RUNS_ON_KEY_PATTERN = re.compile(r"^([ \t]*)[\"']?runs-on[\"']?\s*:[ \t]*(.*)$", re.IGNORECASE | re.MULTILINE)
_ON_KEY_PATTERN = re.compile(r"^([ \t]*)[\"']?on[\"']?\s*:[ \t]*(.*)$", re.IGNORECASE | re.MULTILINE)
_SELF_HOSTED_TOKEN_PATTERN = re.compile(
    r"(?:^|[\s,\[{\-:])['\"]?self-hosted['\"]?(?:$|[\s,\]}])", re.IGNORECASE
)
# Execution targets a text match cannot resolve: runner groups, expressions
# in runs-on, and job-level calls to reusable workflows (local or remote).
_RUNNER_GROUP_TOKEN_PATTERN = re.compile(r"(?:^|[\s{,])['\"]?group['\"]?\s*:", re.IGNORECASE)
_EXPRESSION_TOKEN_PATTERN = re.compile(r"\$\{\{")
_USES_KEY_PATTERN = re.compile(
    r"^([ \t]*(?:-[ \t]+)?)[\"']?uses[\"']?\s*:[ \t]*(.*)$", re.IGNORECASE | re.MULTILINE
)
_REUSABLE_WORKFLOW_TOKEN_PATTERN = re.compile(r"\.github/workflows/", re.IGNORECASE)
_PULL_REQUEST_TARGET_TOKEN_PATTERN = re.compile(
    r"(?:^|[\s,\[{\-:])['\"]?pull_request_target['\"]?(?:$|[\s,\]}:])", re.IGNORECASE
)
# Spellings of a key or value that a text match cannot follow.
_ALIAS_TOKEN_PATTERN = re.compile(r"(?:^|[,\[{:]|-[ \t])\s*\*[^\s,\[\]{}*]")
_ESCAPE_TOKEN_PATTERN = re.compile(r"\\")
_UNSEEN_KEY_PATTERN = re.compile(
    r"[{,]\s*[\"']?(?:on|runs-on)[\"']?\s*:|^[ \t]*(?:-[ \t]+)*\?\s+[\"']?(?:on|runs-on)[\"']?\s*$", re.IGNORECASE
)
_FLOW_REUSABLE_WORKFLOW_PATTERN = re.compile(
    r"[{,]\s*[\"']?uses[\"']?\s*:[^,}]*\.github/workflows/", re.IGNORECASE
)


class NotInspected(Exception):
    """Raised internally when a check cannot be completed; never a failure verdict."""


@dataclass
class CheckResult:
    name: str
    state: str  # "verified" | "failed" | "not_inspected"
    detail: str

    def __post_init__(self) -> None:
        if self.state not in ("verified", "failed", "not_inspected"):
            raise ValueError(f"invalid CheckResult state: {self.state!r}")


@dataclass
class RepoReport:
    repo_ref: str
    checks: list[CheckResult] = field(default_factory=list)

    def overall(self) -> str:
        states = {c.state for c in self.checks}
        if "failed" in states:
            return "failed"
        if "not_inspected" in states:
            return "not_inspected"
        return "verified"


def refuse_if_forbidden_name(owner: str, repo: str) -> None:
    if _FORBIDDEN_NAME_PATTERN.search(repo):
        raise ValueError(
            f"refusing to target {owner}/{repo}: name matches this organization's "
            "historical/archive/frozen naming convention; this utility never scans those"
        )


def refuse_if_malformed_target(owner: str, repo: str, ref: str) -> None:
    """Refuse a target whose request path could name something other than
    ``owner/repo`` at ``ref``, such as ``x-archive/`` or a ref with ``..``."""
    for name in (owner, repo):
        # ".git" is not allowed at the end of a repository name, and hides the
        # rest of the name from the pattern above.
        if not _VALID_NAME_PATTERN.fullmatch(name) or name in (".", "..") or name.lower().endswith(".git"):
            raise ValueError(f"expected owner/repo[@ref], got {owner}/{repo}: {name!r} is not a GitHub name")
    # Git itself refuses these in a ref name, so nothing valid is lost.
    if not ref or ".." in ref or "//" in ref or ref.startswith("/") or ref.endswith("/"):
        raise ValueError(f"expected owner/repo[@ref], got {owner}/{repo}@{ref}: not a valid ref")


def _api_get(path: str) -> dict | list:
    request = urllib.request.Request(
        f"{API_ROOT}{path}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310 (public API only)
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        # 404 and 422 are GitHub's answers for a path or ref that does not
        # exist (422: "No commit found for SHA"); callers decide what that
        # proves. Everything else is access/network uncertainty.
        if exc.code in (404, 422):
            raise
        raise NotInspected(f"GET {path} -> HTTP {exc.code}") from exc
    except (OSError, http.client.HTTPException, ValueError) as exc:
        # OSError covers URLError, timeouts and resets, also in the middle of
        # the body; HTTPException covers a short or garbled response; ValueError
        # covers a body that is not UTF-8 or not JSON.
        raise NotInspected(f"GET {path} -> {type(exc).__name__}: {exc}") from exc


def check_commit_identity(
    owner: str, repo: str, ref: str, expected_sha: Optional[str]
) -> tuple[list[CheckResult], Optional[str]]:
    """Returns the checks plus the resolved commit SHA (``None`` if the commit
    could not be resolved), so callers can pin the license/workflow checks to
    the exact commit this function just verified rather than a ref string
    that may mean something different by the time a later request fires."""
    try:
        commit = _api_get(f"/repos/{_quote_path(owner)}/{_quote_path(repo)}/commits/{_quote_path(ref)}")
    except urllib.error.HTTPError as exc:
        return [
            CheckResult("commit_resolves", "failed", f"{ref} does not resolve to a commit (HTTP {exc.code})")
        ], None
    except NotInspected as exc:
        return [CheckResult("commit_resolves", "not_inspected", str(exc))], None

    if not isinstance(commit, dict):
        return [
            CheckResult("commit_resolves", "not_inspected", "unexpected response shape for commit lookup")
        ], None
    sha = commit.get("sha")
    if not isinstance(sha, str) or not sha:
        return [CheckResult("commit_resolves", "not_inspected", "commit response missing sha")], None

    results = [CheckResult("commit_resolves", "verified", f"{ref} resolves to {sha}")]

    if expected_sha is not None:
        if sha.lower() == expected_sha.lower():
            results.append(CheckResult("commit_matches_expected", "verified", sha))
        else:
            results.append(
                CheckResult(
                    "commit_matches_expected", "failed", f"expected {expected_sha}, resolved to {sha}"
                )
            )

    results.append(check_commit_identity_policy(commit))
    return results, sha


def check_commit_identity_policy(commit: dict) -> CheckResult:
    """Fixture-friendly: takes an already-fetched commit object, not a repo/ref."""
    commit_info = commit.get("commit")
    emails = []
    missing = []
    for role in ("author", "committer"):
        person = commit_info.get(role) if isinstance(commit_info, dict) else None
        email = person.get("email") if isinstance(person, dict) else None
        if isinstance(email, str) and email:
            emails.append(email)
        else:
            missing.append(role)
    bad = [email for email in emails if not _ALLOWED_COMMIT_EMAIL.match(email)]
    if bad:
        return CheckResult(
            "commit_identity_policy",
            "failed",
            "author/committer email does not match the allowed noreply pattern: " + ", ".join(bad),
        )
    if missing:
        return CheckResult(
            "commit_identity_policy", "not_inspected", f"no {' or '.join(missing)} email in response"
        )
    return CheckResult("commit_identity_policy", "verified", "author/committer emails match allowed pattern")


def check_license(owner: str, repo: str, ref: str) -> CheckResult:
    try:
        license_info = _api_get(
            f"/repos/{_quote_path(owner)}/{_quote_path(repo)}/license?ref={_quote_path(ref)}"
        )
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            return CheckResult("license_present", "not_inspected", f"license lookup -> HTTP {exc.code}")
        return CheckResult("license_present", "failed", "no GitHub-recognized license file found")
    except NotInspected as exc:
        return CheckResult("license_present", "not_inspected", str(exc))
    if not isinstance(license_info, dict):
        return CheckResult("license_present", "not_inspected", "unexpected response shape for license lookup")
    license_entry = license_info.get("license")
    spdx = license_entry.get("spdx_id", "unknown") if isinstance(license_entry, dict) else "unknown"
    return CheckResult("license_present", "verified", f"license file present, detected SPDX id: {spdx}")


def _strip_comment(line: str) -> str:
    """Drop a YAML comment: a ``#`` at the start of the line or after white
    space, outside quotes. A quote left open keeps the whole line, so a doubt
    means more text to match, never less."""
    quote_char = ""
    for index, char in enumerate(line):
        if quote_char:
            if char == quote_char:
                quote_char = ""
        elif char in "\"'" and (index == 0 or line[index - 1] in " \t,[{:"):
            quote_char = char
        elif char == "#" and (index == 0 or line[index - 1] in " \t"):
            return line[:index]
    return line


def _flow_depth(text: str) -> int:
    return sum(text.count(c) for c in "[{") - sum(text.count(c) for c in "]}")


def _yaml_key_values_contain(text: str, key_pattern: re.Pattern, token_pattern: re.Pattern) -> bool:
    """Best-effort scan for a token in the value of a ``key:``: on the same line,
    or on the lines that continue it. Those are the more indented lines, the
    items of a sequence at the key's own indent, and everything up to the
    closing bracket of a flow collection. Still pure text matching, not a YAML
    parser — see the module docstring for what that does and doesn't catch."""
    lines = text.split("\n")
    for match in key_pattern.finditer(text):
        value = _strip_comment(match.group(2))
        if token_pattern.search(value):
            return True
        base_indent = len(match.group(1))
        depth = _flow_depth(value) if value.strip()[:1] in ("[", "{") else 0
        start_line = text.count("\n", 0, match.start()) + 1
        for line in lines[start_line:]:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            this_indent = len(line) - len(line.lstrip(" \t"))
            # Same-indent "- item" lines are an indentless block sequence
            # belonging to the key; a same-indent key is a sibling. Inside an
            # open flow collection indentation means nothing.
            if depth <= 0 and (
                this_indent < base_indent or (this_indent == base_indent and not stripped.startswith("-"))
            ):
                break
            content = _strip_comment(line)
            if token_pattern.search(content):
                return True
            if depth > 0:
                depth += _flow_depth(content)
    return False


def evaluate_workflow_text(filename: str, text: str) -> CheckResult:
    """Fixture-friendly: pure text-pattern check, no network. Not a YAML parser
    — see the module docstring for exactly what that means and doesn't mean."""
    # A byte order mark would hide a key on the first line, and a lone CR is a
    # YAML line break too.
    text = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    findings = []
    if _yaml_key_values_contain(text, _RUNS_ON_KEY_PATTERN, _SELF_HOSTED_TOKEN_PATTERN):
        findings.append("self-hosted runner label")
    if _yaml_key_values_contain(text, _ON_KEY_PATTERN, _PULL_REQUEST_TARGET_TOKEN_PATTERN):
        findings.append("pull_request_target trigger")
    if findings:
        return CheckResult(
            f"workflow:{filename}", "failed", "prohibited pattern(s) found: " + ", ".join(findings)
        )
    unseen = []
    if _yaml_key_values_contain(text, _RUNS_ON_KEY_PATTERN, _RUNNER_GROUP_TOKEN_PATTERN):
        unseen.append("runner group")
    if _yaml_key_values_contain(text, _RUNS_ON_KEY_PATTERN, _EXPRESSION_TOKEN_PATTERN):
        unseen.append("expression in runs-on")
    if _yaml_key_values_contain(text, _USES_KEY_PATTERN, _REUSABLE_WORKFLOW_TOKEN_PATTERN):
        unseen.append("reusable workflow call")
    elif any(_FLOW_REUSABLE_WORKFLOW_PATTERN.search(_strip_comment(line)) for line in text.split("\n")):
        unseen.append("reusable workflow call")
    for label, key_pattern in (("on", _ON_KEY_PATTERN), ("runs-on", _RUNS_ON_KEY_PATTERN)):
        if _yaml_key_values_contain(text, key_pattern, _ALIAS_TOKEN_PATTERN):
            unseen.append(f"YAML alias in {label}")
        if _yaml_key_values_contain(text, key_pattern, _ESCAPE_TOKEN_PATTERN):
            unseen.append(f"backslash escape in {label}")
    if any(_UNSEEN_KEY_PATTERN.search(_strip_comment(line)) for line in text.split("\n")):
        unseen.append("on or runs-on key inside a flow mapping or as an explicit key")
    if not _ON_KEY_PATTERN.search(text):
        unseen.append("no on key found")
    if not _RUNS_ON_KEY_PATTERN.search(text) and not _USES_KEY_PATTERN.search(text):
        unseen.append("no runs-on or uses key found")
    if unseen:
        return CheckResult(
            f"workflow:{filename}",
            "not_inspected",
            "trigger or execution target not resolvable by text match: " + ", ".join(unseen),
        )
    return CheckResult(
        f"workflow:{filename}",
        "verified",
        "no self-hosted label, pull_request_target, runner group, runs-on expression or reusable "
        "workflow call found (text match only)",
    )


def check_workflows(owner: str, repo: str, ref: str) -> list[CheckResult]:
    try:
        listing = _api_get(
            f"/repos/{_quote_path(owner)}/{_quote_path(repo)}/contents/.github/workflows"
            f"?ref={_quote_path(ref)}"
        )
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return [CheckResult("workflows", "verified", "no .github/workflows directory")]
        return [CheckResult("workflows", "not_inspected", f"HTTP {exc.code}")]
    except NotInspected as exc:
        return [CheckResult("workflows", "not_inspected", str(exc))]

    if not isinstance(listing, list):
        return [
            CheckResult("workflows", "not_inspected", "unexpected response shape for workflow directory listing")
        ]
    results = []
    for entry in listing:
        if not isinstance(entry, dict):
            results.append(
                CheckResult("workflows", "not_inspected", "unexpected entry shape in workflow directory listing")
            )
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            results.append(
                CheckResult("workflows", "not_inspected", "entry without a name in workflow directory listing")
            )
            continue
        if not (name.endswith(".yml") or name.endswith(".yaml")):
            continue
        try:
            file_info = _api_get(
                f"/repos/{_quote_path(owner)}/{_quote_path(repo)}/contents/.github/workflows/{_quote_path(name)}"
                f"?ref={_quote_path(ref)}"
            )
            if not isinstance(file_info, dict):
                results.append(
                    CheckResult(f"workflow:{name}", "not_inspected", "unexpected response shape for workflow file")
                )
                continue
            if file_info.get("encoding") != "base64":
                results.append(CheckResult(f"workflow:{name}", "not_inspected", "unexpected content encoding"))
                continue
            content = file_info.get("content")
            if not isinstance(content, str):
                results.append(CheckResult(f"workflow:{name}", "not_inspected", "workflow file without content"))
                continue
            # GitHub wraps the base64 text in lines; anything else that is not
            # base64 is an error, not something to skip over.
            text = base64.b64decode("".join(content.split()), validate=True).decode("utf-8")
        except (urllib.error.HTTPError, NotInspected) as exc:
            results.append(CheckResult(f"workflow:{name}", "not_inspected", str(exc)))
            continue
        except (binascii.Error, ValueError) as exc:
            results.append(CheckResult(f"workflow:{name}", "not_inspected", f"content not readable: {exc}"))
            continue
        results.append(evaluate_workflow_text(name, text))
    if not results:
        results.append(CheckResult("workflows", "verified", "workflows directory present but no .yml/.yaml files"))
    return results


def verify_repo_ref(repo_ref: str) -> RepoReport:
    if "@" in repo_ref:
        owner_repo, ref = repo_ref.split("@", 1)
    else:
        owner_repo, ref = repo_ref, "HEAD"
    if "/" not in owner_repo:
        raise ValueError(f"expected owner/repo[@ref], got {repo_ref!r}")
    owner, repo = owner_repo.split("/", 1)
    refuse_if_malformed_target(owner, repo, ref)
    refuse_if_forbidden_name(owner, repo)

    # A ref that is itself a 40-char hex string is treated as the expected
    # commit identity to match, as well as the ref to resolve.
    expected_sha = ref if re.fullmatch(r"[0-9a-fA-F]{40}", ref) else None

    report = RepoReport(repo_ref=f"{owner}/{repo}@{ref}")
    identity_checks, resolved_sha = check_commit_identity(owner, repo, ref, expected_sha)
    report.checks.extend(identity_checks)
    if resolved_sha is None:
        # Can't pin the license/workflow checks to a commit that didn't resolve —
        # inconclusive, not a silent check of whatever the default branch happens
        # to contain right now.
        report.checks.append(
            CheckResult("license_present", "not_inspected", "commit did not resolve; cannot check license at that ref")
        )
        report.checks.append(
            CheckResult("workflows", "not_inspected", "commit did not resolve; cannot check workflows at that ref")
        )
        return report
    report.checks.append(check_license(owner, repo, resolved_sha))
    report.checks.extend(check_workflows(owner, repo, resolved_sha))
    return report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "repo_refs",
        nargs="+",
        metavar="owner/repo[@ref]",
        help="Explicit repository ref(s) to verify, e.g. OceanMail/oceanmail-station@main "
        "or OceanMail/oceanmail-station@<40-char sha>",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON instead of text")
    args = parser.parse_args(argv)

    reports = []
    had_error = False
    for repo_ref in args.repo_refs:
        try:
            reports.append(verify_repo_ref(repo_ref))
        except ValueError as exc:
            had_error = True
            print(f"ERROR: {exc}", file=sys.stderr)

    if args.json:
        print(json.dumps(
            [{"repo_ref": r.repo_ref, "overall": r.overall(),
              "checks": [{"name": c.name, "state": c.state, "detail": c.detail} for c in r.checks]}
             for r in reports],
            indent=2,
        ))
    else:
        for r in reports:
            print(f"\n{r.repo_ref} — overall: {r.overall()}")
            for c in r.checks:
                print(f"  [{c.state:13}] {c.name}: {c.detail}")

    any_failed = any(r.overall() == "failed" for r in reports)
    any_not_inspected = any(r.overall() == "not_inspected" for r in reports)
    if had_error or any_failed:
        return 1
    if any_not_inspected:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
