---
trigger: model_decision
description: "Guidelines for creating, labeling, updating, and resolving GitHub issues and org-wide issue templates for Great-hole"
---

# GreatHole GitHub Issue Guidelines

Track bugs, technical problems, and feature requests exclusively on GitHub.

## 1. Repositories & Templates

- **Issue Tracker**: `Great-hole/great-hole` (`git@github.com:Great-hole/great-hole.git`). Use the `gh` CLI (`--repo Great-hole/great-hole`).
- **Org-Wide Templates**: Stored in the **public** repository `Great-hole/.github` (locally `../.github/ISSUE_TEMPLATE/`). These apply automatically to all public, internal, and private repositories under `Great-hole` that do not define their own `.github/ISSUE_TEMPLATE/`.
  - **Do not** create `.github/ISSUE_TEMPLATE/` inside `great-hole` unless explicitly asked to override the org defaults — even a single local template file replaces the entire org-wide set.
  - Because `Great-hole/.github` is **public**, never put secrets, keys, internal hostnames, or private implementation details in template files.

## 2. Creating Issues

1. **Check for duplicates first**:
   ```powershell
   gh issue list --repo Great-hole/great-hole --state all
   ```
2. **Follow template conventions**:
   - Prefix titles with `[Bug]: ` (problems/defects) or `[Feature]: ` (enhancements/proposals).
   - For technical problem reports, include metadata (`Severity`, `Complexity`, `Impact`, `Area`) and structured sections: **Problem Statement**, **Proposed Design Options** (or **Proposed Solution**), and **Open Questions**.
   - Use repo-root-relative file paths in issue bodies (e.g., `src/dns/DnsUpstream.cpp`), not deep relative links (e.g., `../../../src/...`).
   - Never include secrets, credentials, keys, or personal information.
3. **Apply labels consistently**:
   - **Type**: `bug` or `enhancement`
   - **Severity**: `severity: high`, `severity: medium` (create `severity: low` / `severity: critical` if needed)
   - **Area**: `area: dns`, `area: application`, `area: windows`, `area: policy` (create matching `area: <module>` labels when introducing a new area)
4. **Use `--body-file` on Windows/PowerShell**:
   - Write the issue body to a temporary markdown file and pass `--body-file <path>` to `gh issue create` to avoid PowerShell quoting/escaping issues with backticks, `$`, and multiline text.

## 3. Working On & Closing Issues

- When working on an issue, inspect it first (`gh issue view <number> --repo Great-hole/great-hole`) and post concise progress or design decisions as comments when helpful.
- Reference issue numbers in commits and PRs (e.g., `Fixes #<number>` or `Refs #<number>`).
- Close resolved issues on GitHub (`gh issue close <number> --repo Great-hole/great-hole`) with a brief summary of the fix/commit.

## 4. Updating Issue Templates

- Edit templates in `../.github/ISSUE_TEMPLATE/` (`bug_report.yml`, `feature_request.yml`, `config.yml`), keeping fields general enough for all `Great-hole` repositories.
- Commit and push changes to `main` in `Great-hole/.github` so they take effect org-wide.
