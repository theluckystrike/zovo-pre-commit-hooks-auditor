'use strict';
// Offline static parser and supply-chain/hygiene auditor for .pre-commit-config.yaml, lefthook.yml, .lintstagedrc.json and .commitlintrc.json.

const MUTABLE_REV_RE = /^(main|master|head|latest|develop|dev|trunk|next|canary)$/i;
const SHA40_RE = /^[0-9a-f]{40}$/i;
const DANGEROUS_SHELL_RE = /(curl\s+[^|\n]*\|\s*(ba)?sh|wget\s+[^|\n]*\|\s*(ba)?sh|\beval\s+|rm\s+-rf\s+\/|chmod\s+777\b|--no-verify\b)/i;
const SECRET_HOOK_RE = /(gitleaks|detect-secrets|detect-private-key|trufflehog|secret|credential|aws-credentials)/i;
const BROAD_EXCLUDE_RE = /^(\.\*|\.\+|\^\.\*\$|\*|\*\*|\*\*\/\*|\^?\/?(src|app|lib|packages?)(\/|\.\*)?)$/;
const ABS_USER_PATH_RE = /(\/Users\/|\/home\/|[A-Za-z]:\\Users\\)/;

function stripQuotes(s) {
  const t = String(s || '').trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base.includes('lefthook')) return 'Lefthook YAML';
  if (base.includes('lintstaged') && base.endsWith('.json')) return 'lint-staged JSON';
  if (base.includes('lintstaged')) return 'lint-staged YAML';
  if (base.includes('commitlint')) return 'Commitlint JSON';
  if (base.includes('pre-commit')) return 'pre-commit YAML';
  if (String(text || '').trim().startsWith('{')) return 'JSON Hook Config';
  return 'pre-commit YAML';
}

function addFinding(findings, rowFindings, severity, rule, message, line, scope) {
  const item = { severity, rule, message, line, scope };
  findings.push(item);
  rowFindings.push(item);
}

function riskFromFindings(rf) {
  if (rf.some((f) => f.severity === 'error')) return 'error';
  if (rf.some((f) => f.severity === 'warning')) return 'warning';
  return 'ok';
}

function securityLabel(rf) {
  const errs = rf.filter((f) => f.severity === 'error').length;
  const warns = rf.filter((f) => f.severity === 'warning').length;
  if (errs) return `${errs} error${errs > 1 ? 's' : ''}${warns ? `, ${warns} warn` : ''}`;
  if (warns) return `${warns} warning${warns > 1 ? 's' : ''}`;
  return 'ok';
}

function parsePreCommitYaml(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const repos = [];
  const hooks = [];
  const settings = [];
  const findings = [];
  let failFast = 'default (false)';
  let defaultStages = 'pre-commit';

  let currentRepo = null;
  let currentHook = null;
  let inRepos = false;
  let inHooks = false;

  const pushRepo = (r) => {
    if (!r) return;
    const rf = [];
    const repoUrl = r.repo || '';
    const rev = r.rev || '';
    const isLocal = repoUrl === 'local' || repoUrl === 'meta';
    if (!isLocal) {
      if (!rev || MUTABLE_REV_RE.test(rev)) {
        addFinding(findings, rf, 'error', 'hook-unpinned-rev', `Remote repo "${repoUrl}" uses mutable or missing rev "${rev || '(none)'}" instead of a pinned tag or commit SHA.`, r.line, repoUrl);
      } else if (!SHA40_RE.test(rev)) {
        addFinding(findings, rf, 'warning', 'hook-non-sha-rev', `Remote repo "${repoUrl}" pins tag "${rev}" instead of an immutable 40-char commit SHA.`, r.line, repoUrl);
      }
      if (/^http:\/\//i.test(repoUrl)) {
        addFinding(findings, rf, 'warning', 'hook-deprecated-repo', `Repo URL "${repoUrl}" uses insecure HTTP instead of HTTPS.`, r.line, repoUrl);
      }
    }
    const risk = riskFromFindings(rf);
    const entry = {
      index: rows.length,
      line: r.line,
      name: repoUrl || '(unknown repo)',
      scope: isLocal ? 'local' : 'remote',
      kind: 'repo',
      value: isLocal ? repoUrl : (rev || '(unpinned)'),
      security: securityLabel(rf),
      badge: isLocal ? 'LOCAL' : (SHA40_RE.test(rev) ? 'SHA' : 'REV'),
      risk,
      errorCount: rf.filter((f) => f.severity === 'error').length,
      warningCount: rf.filter((f) => f.severity === 'warning').length,
      raw: r.rawLines.join('\n'),
      findings: rf,
      attrs: { repo: repoUrl, rev: rev || '(none)', hookCount: r.hookCount || 0 },
    };
    rows.push(entry);
    repos.push(entry);
  };

  const pushHook = (h, repoUrl) => {
    if (!h) return;
    const rf = [];
    const id = h.id || '(unnamed hook)';
    const entryCmd = h.entry || '';
    const excludeVal = h.exclude || '';
    const stagesVal = h.stages || '';
    const argsVal = h.args || '';

    if (DANGEROUS_SHELL_RE.test(`${entryCmd} ${argsVal}`)) {
      addFinding(findings, rf, 'error', 'hook-dangerous-shell', `Hook "${id}" runs a risky shell pattern (${entryCmd || argsVal}).`, h.line, id);
    }
    if (SECRET_HOOK_RE.test(id) && excludeVal && BROAD_EXCLUDE_RE.test(excludeVal)) {
      addFinding(findings, rf, 'error', 'hook-secret-bypass-exclude', `Secret-scanning hook "${id}" has broad exclude "${excludeVal}" that can skip secret checks.`, h.line, id);
    } else if (excludeVal && BROAD_EXCLUDE_RE.test(excludeVal)) {
      addFinding(findings, rf, 'warning', 'hook-broad-exclude', `Hook "${id}" has broad exclude pattern "${excludeVal}".`, h.line, id);
    }
    if (/\bmanual\b/i.test(stagesVal) && !/\b(pre-commit|commit|pre-push|push)\b/i.test(stagesVal)) {
      addFinding(findings, rf, 'warning', 'hook-manual-stage-only', `Hook "${id}" is restricted to manual stage and will not run automatically on commit.`, h.line, id);
    }
    if (ABS_USER_PATH_RE.test(`${entryCmd} ${argsVal}`)) {
      addFinding(findings, rf, 'warning', 'hook-hardcoded-abs-path', `Hook "${id}" references a hardcoded user-specific path.`, h.line, id);
    }

    const risk = riskFromFindings(rf);
    const valParts = [];
    if (h.language) valParts.push(h.language);
    if (entryCmd) valParts.push(entryCmd);
    if (stagesVal) valParts.push(`stages: ${stagesVal}`);
    if (excludeVal) valParts.push(`exclude: ${excludeVal}`);
    const row = {
      index: rows.length,
      line: h.line,
      name: id,
      scope: repoUrl || 'hooks',
      kind: 'hook',
      value: valParts.join(' · ') || 'default',
      security: securityLabel(rf),
      badge: SECRET_HOOK_RE.test(id) ? 'SEC' : 'HOOK',
      risk,
      errorCount: rf.filter((f) => f.severity === 'error').length,
      warningCount: rf.filter((f) => f.severity === 'warning').length,
      raw: h.rawLines.join('\n'),
      findings: rf,
      attrs: { id, repo: repoUrl || '', entry: entryCmd, language: h.language || '', stages: stagesVal, exclude: excludeVal, args: argsVal },
    };
    rows.push(row);
    hooks.push(row);
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const clean = stripYamlComment(raw);
    if (!clean.trim()) continue;
    const indent = raw.search(/\S/);
    const trimmed = clean.trim();

    if (indent === 0) {
      if (/^repos\s*:/.test(trimmed)) {
        inRepos = true;
        inHooks = false;
        continue;
      }
      inRepos = false;
      inHooks = false;
      const kv = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
      if (kv) {
        const key = kv[1];
        const val = stripQuotes(kv[2]);
        const rf = [];
        if (key === 'fail_fast') {
          failFast = val || 'false';
          if (val.toLowerCase() === 'false') {
            addFinding(findings, rf, 'warning', 'hook-fail-fast-disabled', 'Global fail_fast is false; failing security hooks will not halt the pipeline immediately.', i + 1, 'global');
          }
        }
        if (key === 'default_stages' && val) defaultStages = val;
        if (key === 'exclude' && BROAD_EXCLUDE_RE.test(val)) {
          addFinding(findings, rf, 'warning', 'hook-broad-exclude', `Global exclude "${val}" skips almost all repository files.`, i + 1, 'global');
        }
        if (ABS_USER_PATH_RE.test(val)) {
          addFinding(findings, rf, 'warning', 'hook-hardcoded-abs-path', `Global setting "${key}" contains a hardcoded user path.`, i + 1, 'global');
        }
        const risk = riskFromFindings(rf);
        const row = {
          index: rows.length,
          line: i + 1,
          name: key,
          scope: 'global',
          kind: 'setting',
          value: val || '(block)',
          security: securityLabel(rf),
          badge: 'GLOBAL',
          risk,
          errorCount: rf.filter((f) => f.severity === 'error').length,
          warningCount: rf.filter((f) => f.severity === 'warning').length,
          raw,
          findings: rf,
          attrs: { key, value: val },
        };
        rows.push(row);
        settings.push(row);
      }
      continue;
    }

    if (!inRepos) continue;

    const repoMatch = trimmed.match(/^-\s+repo\s*:\s*(.+)$/);
    if (repoMatch) {
      if (currentHook) { pushHook(currentHook, currentRepo && currentRepo.repo); currentHook = null; }
      if (currentRepo) pushRepo(currentRepo);
      currentRepo = { repo: stripQuotes(repoMatch[1]), rev: '', line: i + 1, hookCount: 0, rawLines: [raw] };
      inHooks = false;
      continue;
    }

    if (currentRepo) {
      if (!inHooks && /^rev\s*:\s*(.+)$/.test(trimmed)) {
        currentRepo.rev = stripQuotes(trimmed.replace(/^rev\s*:\s*/, ''));
        currentRepo.rawLines.push(raw);
        continue;
      }
      if (/^hooks\s*:/.test(trimmed)) {
        inHooks = true;
        continue;
      }
      if (inHooks) {
        const hookMatch = trimmed.match(/^-\s+id\s*:\s*(.+)$/);
        if (hookMatch) {
          if (currentHook) pushHook(currentHook, currentRepo.repo);
          currentRepo.hookCount += 1;
          currentHook = { id: stripQuotes(hookMatch[1]), line: i + 1, rawLines: [raw] };
          continue;
        }
        if (currentHook) {
          currentHook.rawLines.push(raw);
          const kv = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
          if (kv) {
            const k = kv[1];
            const v = stripQuotes(kv[2]);
            if (k === 'entry' || k === 'language' || k === 'exclude' || k === 'stages' || k === 'args' || k === 'name') {
              currentHook[k] = v;
            }
          }
        }
      }
    }
  }
  if (currentHook) pushHook(currentHook, currentRepo && currentRepo.repo);
  if (currentRepo) pushRepo(currentRepo);

  return {
    meta: { format: 'pre-commit YAML', failFast, defaultStages },
    rows, repos, hooks, settings, findings, totalLines: lines.length,
  };
}

function parseLefthookYaml(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const repos = [];
  const hooks = [];
  const settings = [];
  const findings = [];
  let currentStage = 'global';
  let currentCmd = null;
  let inCommands = false;

  const pushCmd = (c) => {
    if (!c) return;
    const rf = [];
    if (DANGEROUS_SHELL_RE.test(c.run || '')) {
      addFinding(findings, rf, 'error', 'hook-dangerous-shell', `Lefthook command "${c.name}" executes risky shell syntax: ${c.run}`, c.line, c.stage);
    }
    if (c.skip === 'true') {
      addFinding(findings, rf, 'warning', 'hook-manual-stage-only', `Lefthook command "${c.name}" has skip: true and is bypassed.`, c.line, c.stage);
    }
    if (c.exclude && BROAD_EXCLUDE_RE.test(c.exclude)) {
      addFinding(findings, rf, 'warning', 'hook-broad-exclude', `Lefthook command "${c.name}" uses broad exclude "${c.exclude}".`, c.line, c.stage);
    }
    if (ABS_USER_PATH_RE.test(c.run || '')) {
      addFinding(findings, rf, 'warning', 'hook-hardcoded-abs-path', `Lefthook command "${c.name}" uses a hardcoded user path.`, c.line, c.stage);
    }
    const risk = riskFromFindings(rf);
    const row = {
      index: rows.length,
      line: c.line,
      name: c.name,
      scope: c.stage,
      kind: 'hook',
      value: c.run || '(script)',
      security: securityLabel(rf),
      badge: 'CMD',
      risk,
      errorCount: rf.filter((f) => f.severity === 'error').length,
      warningCount: rf.filter((f) => f.severity === 'warning').length,
      raw: c.rawLines.join('\n'),
      findings: rf,
      attrs: { stage: c.stage, run: c.run || '', glob: c.glob || '', exclude: c.exclude || '', skip: c.skip || '' },
    };
    rows.push(row);
    hooks.push(row);
  };

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const clean = stripYamlComment(raw);
    if (!clean.trim()) continue;
    const indent = raw.search(/\S/);
    const trimmed = clean.trim();

    if (indent === 0) {
      if (currentCmd) { pushCmd(currentCmd); currentCmd = null; }
      inCommands = false;
      const m = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
      if (m) {
        currentStage = m[1];
        if (m[2]) {
          const row = {
            index: rows.length, line: i + 1, name: m[1], scope: 'global', kind: 'setting',
            value: stripQuotes(m[2]), security: 'ok', badge: 'GLOBAL', risk: 'ok',
            errorCount: 0, warningCount: 0, raw, findings: [], attrs: { key: m[1], value: stripQuotes(m[2]) },
          };
          rows.push(row);
          settings.push(row);
        }
      }
      continue;
    }

    if (indent === 2) {
      if (currentCmd) { pushCmd(currentCmd); currentCmd = null; }
      if (/^commands\s*:/.test(trimmed)) { inCommands = true; continue; }
      inCommands = false;
      const kv = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
      if (kv) {
        const row = {
          index: rows.length, line: i + 1, name: kv[1], scope: currentStage, kind: 'setting',
          value: stripQuotes(kv[2]) || '(block)', security: 'ok', badge: 'STAGE', risk: 'ok',
          errorCount: 0, warningCount: 0, raw, findings: [], attrs: { stage: currentStage, key: kv[1], value: stripQuotes(kv[2]) },
        };
        rows.push(row);
        settings.push(row);
      }
      continue;
    }

    if (inCommands && indent === 4) {
      if (currentCmd) pushCmd(currentCmd);
      const name = trimmed.replace(/:.*$/, '').trim();
      currentCmd = { name, stage: currentStage, line: i + 1, rawLines: [raw] };
      continue;
    }

    if (inCommands && currentCmd && indent >= 6) {
      currentCmd.rawLines.push(raw);
      const kv = trimmed.match(/^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/);
      if (kv) currentCmd[kv[1]] = stripQuotes(kv[2]);
    }
  }
  if (currentCmd) pushCmd(currentCmd);

  return {
    meta: { format: 'Lefthook YAML', failFast: 'stage-based', defaultStages: currentStage },
    rows, repos, hooks, settings, findings, totalLines: lines.length,
  };
}

function parseJsonHookConfig(text, format) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  const repos = [];
  const hooks = [];
  const settings = [];
  const findings = [];
  const obj = JSON.parse(text);

  for (const [k, v] of Object.entries(obj)) {
    const cmds = Array.isArray(v) ? v : (typeof v === 'string' ? [v] : [JSON.stringify(v)]);
    const valStr = cmds.join(' && ');
    const rf = [];
    const lineIdx = Math.max(1, lines.findIndex((l) => l.includes(`"${k}"`)) + 1);
    if (DANGEROUS_SHELL_RE.test(valStr)) {
      addFinding(findings, rf, 'error', 'hook-dangerous-shell', `Rule "${k}" contains dangerous shell command: ${valStr}`, lineIdx, format);
    }
    if (ABS_USER_PATH_RE.test(valStr)) {
      addFinding(findings, rf, 'warning', 'hook-hardcoded-abs-path', `Rule "${k}" references a hardcoded user path.`, lineIdx, format);
    }
    const risk = riskFromFindings(rf);
    const row = {
      index: rows.length,
      line: lineIdx,
      name: k,
      scope: format,
      kind: 'hook',
      value: valStr,
      security: securityLabel(rf),
      badge: 'RULE',
      risk,
      errorCount: rf.filter((f) => f.severity === 'error').length,
      warningCount: rf.filter((f) => f.severity === 'warning').length,
      raw: `"${k}": ${JSON.stringify(v, null, 2)}`,
      findings: rf,
      attrs: { pattern: k, command: valStr },
    };
    rows.push(row);
    hooks.push(row);
  }

  return {
    meta: { format, failFast: 'default', defaultStages: 'pre-commit' },
    rows, repos, hooks, settings, findings, totalLines: lines.length,
  };
}

function parsePreCommitConfig(input, fileName = '.pre-commit-config.yaml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const format = detectFormat(fileName, text);
  let res;
  if (format === 'Lefthook YAML') res = parseLefthookYaml(text);
  else if (format.includes('JSON')) res = parseJsonHookConfig(text, format);
  else res = parsePreCommitYaml(text);

  const findingErrors = res.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = res.findings.filter((f) => f.severity === 'warning').length;
  const hygieneItems = res.rows.filter((r) => r.errorCount > 0 || r.warningCount > 0);
  return {
    ...res,
    hygieneItems,
    stats: {
      rowCount: res.rows.length,
      repoCount: res.repos.length,
      hookCount: res.hooks.length,
      settingCount: res.settings.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Pre-commit & Husky Config Security Audit', ''];
  for (const { fileName, parsed } of entries) {
    out.push(`## ${fileName} (${parsed.meta.format})`);
    out.push(`- Repos: ${parsed.stats.repoCount} | Hooks: ${parsed.stats.hookCount} | Settings: ${parsed.stats.settingCount}`);
    out.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`, '');
    if (!parsed.findings.length) {
      out.push('No supply-chain or hygiene findings detected.', '');
    } else {
      out.push('| Severity | Rule | Scope | Line | Message |');
      out.push('| --- | --- | --- | ---: | --- |');
      for (const f of parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# Pre-commit & Husky Config Diff',
    '',
    `- Baseline: \`${leftName}\` (${left.meta.format}, ${left.stats.hookCount} hooks, ${left.stats.findingErrors} errors)`,
    `- Target: \`${rightName}\` (${right.meta.format}, ${right.stats.hookCount} hooks, ${right.stats.findingErrors} errors)`,
    '',
  ];
  const lMap = new Map(left.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rMap = new Map(right.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  out.push('| Item | Status | Baseline | Target |');
  out.push('| --- | --- | --- | --- |');
  for (const k of keys) {
    const a = lMap.get(k);
    const b = rMap.get(k);
    if (a && !b) out.push(`| \`${k}\` | REMOVED | ${a.value} | — |`);
    else if (!a && b) out.push(`| \`${k}\` | ADDED | — | ${b.value} |`);
    else if (a.value !== b.value) out.push(`| \`${k}\` | CHANGED | ${a.value} | ${b.value} |`);
  }
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Pre-commit & Husky Config Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Repos: ${parsed.stats.repoCount} | Hooks: ${parsed.stats.hookCount} | Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`,
    '',
    '| Name | Scope | Kind | Value | Security | Line |',
    '| --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.security} | ${r.line} |`);
  }
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  parsePreCommitConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
