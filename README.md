# Pre-commit & Husky Auditor for VS Code

Inspect `.pre-commit-config.yaml`, `.pre-commit-config.yml`, `lefthook.yml`, `.lintstagedrc.json` and `.commitlintrc.json` files in VS Code with zero network calls. Git hook configs often hide unpinned remote `rev` branches (`main`, `master`, `HEAD`), risky `curl | sh` or `--no-verify` local commands, broad `exclude` wildcards that bypass secret scanners (`gitleaks`, `detect-secrets`), manual-only security stages and hardcoded local paths. This extension parses Git hook configs statically in plain JavaScript without running Git, Python or cloud services.

![Pre-commit & Husky Auditor showing hook repositories, pinned revisions, shell safety checks and supply-chain findings](https://github.com/theluckystrike/zovo-pre-commit-hooks-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- Pre-commit configuration files (`.pre-commit-config.yaml`, `.pre-commit-config.yml`).
- Lefthook configuration files (`lefthook.yml`, `lefthook.yaml`, `.lefthook.yml`).
- Lint-staged and Commitlint JSON configs (`.lintstagedrc.json`, `.commitlintrc.json`).

## The free part

- Summary bar: shows config format, `fail_fast` setting, repository count, hook count, global settings and security findings.
- Config table: lists every parsed repository, hook, command and global setting with scope, value and risk status.
- Repos view: lists remote and local repositories with commit SHA or tag pin posture.
- Hooks view: lists hook IDs, entries, stages, excludes and shell safety status.
- Hygiene & Findings view: flags unpinned mutable `rev` values, non-SHA tags, `curl | sh` and `--no-verify` commands, secret-scanner exclude bypasses, `stages: [manual]` rules, `fail_fast: false` and hardcoded user paths.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown supply-chain and hygiene audit for one config or a folder, compare two pre-commit, Lefthook or lint-staged configs in Markdown, or export Markdown and CSV config inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Monorepo `.pre-commit-config.yaml` and `lefthook.yml` files scatter remote repositories, unpinned revisions, shell commands and exclude regexes across dozens of blocks. A local auditor puts supply-chain pin posture, shell safety and bypassed secret hooks on one screen without executing any hooks.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-pre-commit-hooks-auditor/](https://vscode.zovo.one/extensions/zovo-pre-commit-hooks-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools: [Codeowners & Gitignore Viewer](https://open-vsx.org/extension/zovo/zovo-codeowners-gitignore-viewer), [GitHub Actions Workflow View](https://open-vsx.org/extension/zovo/zovo-github-actions-viewer), [Secret & Credential Scanner](https://open-vsx.org/extension/zovo/zovo-secret-scanner).
