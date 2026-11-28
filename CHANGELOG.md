# Changelog

## 0.1.0 - 2026-11-28

- Initial release of Pre-commit & Husky Auditor for VS Code and Open VSX.
- Offline parser and security auditor for `.pre-commit-config.yaml`, `.pre-commit-config.yml`, `lefthook.yml`, `.lintstagedrc.json` and `.commitlintrc.json`.
- Detects unpinned mutable `rev` values, non-SHA tags, risky shell commands, secret-scanner exclude bypasses, manual-only stages, `fail_fast: false` and hardcoded user paths.
- Includes Zovo Pro tools (1 free try each): Markdown supply-chain audit, two-config Markdown diff, and Markdown/CSV inventory export.
