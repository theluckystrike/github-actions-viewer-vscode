'use strict';
// Offline GitHub Actions workflow YAML parser and static security analyzer. Zero dependencies, zero network/GitHub API calls.

const SHA40_RE = /^[0-9a-f]{40}$/i;
const MUTABLE_BRANCH_RE = /^(main|master|dev|develop|head|latest|trunk|next)$/i;
const SECRET_KEY_RE = /(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|auth|credential|dsn|jwt|signing)/i;
const UNTRUSTED_EXPR_RE = /\$\{\{\s*github\.event\.(issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|discussion\.title|discussion\.body|commits\[[^\]]*\]\.message|head_commit\.message|workflow_run\.head_branch)\s*\}\}/i;
const SECRET_REF_RE = /\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}/g;

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquote(val) {
  const s = String(val == null ? '' : val).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseFlowList(raw) {
  const s = String(raw || '').trim();
  if (!s.startsWith('[') || !s.endsWith(']')) return null;
  const inner = s.slice(1, -1).trim();
  if (!inner) return [];
  return inner.split(',').map((x) => unquote(x)).filter(Boolean);
}

function parseKv(text) {
  const idx = text.indexOf(':');
  if (idx <= 0) return null;
  const key = unquote(text.slice(0, idx).trim());
  const rest = text.slice(idx + 1).trim();
  if (!/^[A-Za-z0-9_.-]+$/.test(key)) return null;
  return { key, value: unquote(rest), rawValue: rest };
}

function classifyAction(uses, line, jobId, stepName) {
  const raw = String(uses || '').trim();
  if (raw.startsWith('./') || raw.startsWith('../')) {
    return { uses: raw, repo: raw, ref: '(local)', pinKind: 'local', status: 'ok', line, jobId, stepName };
  }
  if (raw.startsWith('docker://')) {
    const hasDigest = /@sha256:[0-9a-f]{64}/i.test(raw);
    const hasLatest = /:latest$/i.test(raw) || (!/:[^/]+$/.test(raw) && !hasDigest);
    return {
      uses: raw,
      repo: raw,
      ref: hasDigest ? 'sha256' : (hasLatest ? 'latest' : 'tag'),
      pinKind: hasDigest ? 'digest' : 'mutable',
      status: hasDigest ? 'ok' : (hasLatest ? 'error' : 'warning'),
      line,
      jobId,
      stepName,
    };
  }
  const at = raw.lastIndexOf('@');
  if (at <= 0) {
    return { uses: raw, repo: raw, ref: '(none)', pinKind: 'unpinned', status: 'error', line, jobId, stepName };
  }
  const repo = raw.slice(0, at);
  const ref = raw.slice(at + 1);
  if (SHA40_RE.test(ref)) {
    return { uses: raw, repo, ref: ref.slice(0, 12), fullRef: ref, pinKind: 'sha', status: 'ok', line, jobId, stepName };
  }
  if (MUTABLE_BRANCH_RE.test(ref)) {
    return { uses: raw, repo, ref, fullRef: ref, pinKind: 'branch', status: 'error', line, jobId, stepName };
  }
  return { uses: raw, repo, ref, fullRef: ref, pinKind: 'tag', status: 'warning', line, jobId, stepName };
}

function computeDagDepths(jobs) {
  const byId = new Map(jobs.map((j) => [j.id, j]));
  const memo = new Map();
  const visiting = new Set();

  function depthOf(id) {
    if (memo.has(id)) return memo.get(id);
    if (visiting.has(id)) return 0;
    visiting.add(id);
    const j = byId.get(id);
    let d = 0;
    if (j && j.needs.length) {
      for (const dep of j.needs) {
        if (byId.has(dep)) d = Math.max(d, depthOf(dep) + 1);
      }
    }
    visiting.delete(id);
    memo.set(id, d);
    return d;
  }

  for (const j of jobs) {
    j.depth = depthOf(j.id);
  }
}

function parseWorkflow(input, fileName = 'workflow.yml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const rawLines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');

  const meta = {
    name: '',
    runName: '',
    hasTopPermissions: false,
    topPermissionsRaw: '',
    topPermissions: {},
    concurrency: '',
  };

  const triggers = [];
  const topEnv = [];
  const jobs = [];
  const actions = [];
  const secretRefs = new Map();
  const findings = [];

  const addFinding = (severity, category, rule, line, scope, message) => {
    findings.push({ severity, category, rule, line, section: scope, message });
  };

  // Track secret references across the whole file
  rawLines.forEach((rawLine, idx) => {
    const clean = stripComment(rawLine);
    let m;
    SECRET_REF_RE.lastIndex = 0;
    while ((m = SECRET_REF_RE.exec(clean)) !== null) {
      const sName = m[1];
      if (!secretRefs.has(sName)) secretRefs.set(sName, []);
      secretRefs.get(sName).push(idx + 1);
    }
  });

  let topSection = null;
  let curTrigger = null;
  let curTriggerSub = null;
  let curJob = null;
  let curJobIndent = -1;
  let curJobSub = null;
  let curStep = null;
  let curStepIndent = -1;
  let inRunBlock = false;
  let runBlockIndent = -1;

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNo = i + 1;
    const raw = rawLines[i];
    const noComment = stripComment(raw);
    const trimmed = noComment.trim();
    if (!trimmed || trimmed === '---' || trimmed === '...') continue;
    const indent = noComment.length - noComment.trimStart().length;

    // Handle multiline run: | blocks
    if (inRunBlock) {
      if (indent > runBlockIndent) {
        if (curStep) {
          curStep.runLines.push({ line: lineNo, text: trimmed });
          if (UNTRUSTED_EXPR_RE.test(trimmed)) {
            addFinding(
              'error',
              'security',
              'script-injection',
              lineNo,
              curJob ? curJob.id : 'workflow',
              `Untrusted GitHub event expression interpolated directly in shell run block in job "${curJob ? curJob.id : ''}". Pass via env: instead.`,
            );
          }
        }
        continue;
      }
      inRunBlock = false;
      runBlockIndent = -1;
    }

    // Top-level keys (indent === 0)
    if (indent === 0 && !trimmed.startsWith('-')) {
      const kv = parseKv(trimmed);
      curTrigger = null;
      curTriggerSub = null;
      curJob = null;
      curJobSub = null;
      curStep = null;
      if (!kv) continue;
      topSection = kv.key;

      if (kv.key === 'name') meta.name = kv.value;
      else if (kv.key === 'run-name') meta.runName = kv.value;
      else if (kv.key === 'concurrency') meta.concurrency = kv.value || '(configured)';
      else if (kv.key === 'permissions') {
        meta.hasTopPermissions = true;
        meta.topPermissionsRaw = kv.value;
        if (kv.value === 'write-all') {
          addFinding('error', 'security', 'broad-permissions', lineNo, 'permissions', 'Workflow grants "permissions: write-all" to GITHUB_TOKEN. Restrict to least-privilege scopes.');
        }
      } else if (kv.key === 'on') {
        if (kv.rawValue) {
          const fl = parseFlowList(kv.rawValue);
          if (fl) {
            for (const ev of fl) triggers.push({ event: ev, line: lineNo, detail: 'all', branches: [], paths: [], crons: [] });
          } else {
            triggers.push({ event: kv.value, line: lineNo, detail: 'all', branches: [], paths: [], crons: [] });
          }
        }
      }
      continue;
    }

    // Inside top-level `on:`
    if (topSection === 'on') {
      if (trimmed.startsWith('-')) {
        const val = unquote(trimmed.slice(1).trim());
        if (indent <= 2 && !curTrigger) {
          triggers.push({ event: val, line: lineNo, detail: 'all', branches: [], paths: [], crons: [] });
        } else if (curTrigger) {
          if (curTriggerSub === 'branches' || curTriggerSub === 'branches-ignore') curTrigger.branches.push(val);
          else if (curTriggerSub === 'paths' || curTriggerSub === 'paths-ignore') curTrigger.paths.push(val);
          else if (curTriggerSub === 'cron' || /^cron\s*:/.test(val)) {
            const cKv = parseKv(trimmed.slice(1).trim());
            curTrigger.crons.push(cKv ? cKv.value : val);
          }
        }
        continue;
      }
      const kv = parseKv(trimmed);
      if (!kv) continue;
      if (indent <= 2) {
        curTrigger = { event: kv.key, line: lineNo, detail: kv.value || '', branches: [], paths: [], crons: [] };
        triggers.push(curTrigger);
        curTriggerSub = null;
      } else if (curTrigger) {
        curTriggerSub = kv.key;
        const fl = parseFlowList(kv.rawValue);
        if (kv.key === 'branches' && fl) curTrigger.branches.push(...fl);
        else if (kv.key === 'paths' && fl) curTrigger.paths.push(...fl);
        else if (kv.key === 'cron' && kv.value) curTrigger.crons.push(kv.value);
        else if (kv.key === 'types' && fl) curTrigger.detail = `types: ${fl.join(', ')}`;
      }
      continue;
    }

    // Inside top-level `permissions:`
    if (topSection === 'permissions') {
      const kv = parseKv(trimmed);
      if (kv) {
        meta.topPermissions[kv.key] = kv.value;
        if (kv.key === 'contents' && kv.value === 'write' && meta.topPermissions['id-token'] === 'write') {
          addFinding('warning', 'security', 'broad-permissions', lineNo, 'permissions', 'Top-level permissions combine contents: write and id-token: write. Scope write permissions per job.');
        }
      }
      continue;
    }

    // Inside top-level `env:`
    if (topSection === 'env') {
      const kv = parseKv(trimmed);
      if (kv) {
        topEnv.push({ key: kv.key, value: kv.value, line: lineNo });
        if (SECRET_KEY_RE.test(kv.key) && kv.value && !kv.value.includes('${{')) {
          addFinding('error', 'security', 'plaintext-secret', lineNo, 'env', `Environment variable "${kv.key}" contains a hardcoded literal instead of \${{ secrets.* }}.`);
        }
      }
      continue;
    }

    // Inside top-level `jobs:`
    if (topSection === 'jobs') {
      if (curJobIndent === -1 && !trimmed.startsWith('-')) {
        const kv = parseKv(trimmed);
        if (kv) curJobIndent = indent;
      }
      if (indent === curJobIndent && !trimmed.startsWith('-')) {
        const kv = parseKv(trimmed);
        if (!kv) continue;
        curJob = {
          id: kv.key,
          name: kv.key,
          line: lineNo,
          runsOn: '',
          needs: [],
          permissions: {},
          permissionsRaw: '',
          timeoutMinutes: null,
          ifCond: '',
          usesReusable: '',
          steps: [],
          env: [],
          hasMatrix: false,
          depth: 0,
        };
        jobs.push(curJob);
        curJobSub = null;
        curStep = null;
        curStepIndent = -1;
        continue;
      }

      if (!curJob) continue;

      // Job-level property (directly under job)
      if (indent > curJobIndent && !trimmed.startsWith('-') && (curStepIndent === -1 || indent < curStepIndent)) {
        const kv = parseKv(trimmed);
        if (kv && (indent <= curJobIndent + 2 || curJobSub !== 'steps')) {
          if (indent <= curJobIndent + 2) {
            curJobSub = kv.key;
            curStep = null;
            curStepIndent = -1;
            if (kv.key === 'name' && kv.value) curJob.name = kv.value;
            else if (kv.key === 'runs-on') curJob.runsOn = kv.value || kv.rawValue;
            else if (kv.key === 'if') curJob.ifCond = kv.value;
            else if (kv.key === 'timeout-minutes') curJob.timeoutMinutes = Number(kv.value) || kv.value;
            else if (kv.key === 'uses' && kv.value) {
              curJob.usesReusable = kv.value;
              const act = classifyAction(kv.value, lineNo, curJob.id, 'reusable-workflow');
              actions.push(act);
            } else if (kv.key === 'strategy') curJob.hasMatrix = true;
            else if (kv.key === 'permissions') {
              curJob.permissionsRaw = kv.value;
              if (kv.value === 'write-all') {
                addFinding('error', 'security', 'broad-permissions', lineNo, curJob.id, `Job "${curJob.id}" sets "permissions: write-all". Grant only required scopes.`);
              }
            } else if (kv.key === 'needs' && kv.rawValue) {
              const fl = parseFlowList(kv.rawValue);
              if (fl) curJob.needs.push(...fl);
              else if (kv.value) curJob.needs.push(kv.value);
            }
            continue;
          }
        }
      }

      // Sub-items of job properties
      if (curJobSub === 'needs' && trimmed.startsWith('-')) {
        curJob.needs.push(unquote(trimmed.slice(1).trim()));
        continue;
      }
      if (curJobSub === 'permissions') {
        const kv = parseKv(trimmed);
        if (kv) curJob.permissions[kv.key] = kv.value;
        continue;
      }
      if (curJobSub === 'env') {
        const kv = parseKv(trimmed);
        if (kv) {
          curJob.env.push({ key: kv.key, value: kv.value, line: lineNo });
          if (SECRET_KEY_RE.test(kv.key) && kv.value && !kv.value.includes('${{')) {
            addFinding('error', 'security', 'plaintext-secret', lineNo, curJob.id, `Job "${curJob.id}" env "${kv.key}" contains a hardcoded literal instead of \${{ secrets.* }}.`);
          }
        }
        continue;
      }

      // Steps list
      if (curJobSub === 'steps') {
        if (trimmed.startsWith('-')) {
          if (curStepIndent === -1) curStepIndent = indent;
          if (indent === curStepIndent) {
            curStep = {
              line: lineNo,
              name: '',
              uses: '',
              run: '',
              runLines: [],
              withRef: '',
            };
            curJob.steps.push(curStep);
            const afterDash = trimmed.slice(1).trim();
            if (afterDash) {
              const kv = parseKv(afterDash);
              if (kv) {
                if (kv.key === 'name') curStep.name = kv.value;
                else if (kv.key === 'uses') {
                  curStep.uses = kv.value;
                  actions.push(classifyAction(kv.value, lineNo, curJob.id, curStep.name || `step-${curJob.steps.length}`));
                } else if (kv.key === 'run') {
                  curStep.run = kv.value;
                  if (kv.rawValue === '|' || kv.rawValue === '>' || kv.rawValue === '|-' || kv.rawValue === '>-') {
                    inRunBlock = true;
                    runBlockIndent = indent;
                  } else if (UNTRUSTED_EXPR_RE.test(kv.rawValue)) {
                    addFinding('error', 'security', 'script-injection', lineNo, curJob.id, `Untrusted GitHub event expression interpolated in run: in job "${curJob.id}".`);
                  }
                }
              }
            }
            continue;
          }
        }
        if (curStep) {
          const kv = parseKv(trimmed);
          if (kv) {
            if (kv.key === 'name' && !curStep.name) curStep.name = kv.value;
            else if (kv.key === 'uses') {
              curStep.uses = kv.value;
              actions.push(classifyAction(kv.value, lineNo, curJob.id, curStep.name || `step-${curJob.steps.length}`));
            } else if (kv.key === 'ref') {
              curStep.withRef = kv.value;
            } else if (kv.key === 'run') {
              curStep.run = kv.value;
              if (kv.rawValue === '|' || kv.rawValue === '>' || kv.rawValue === '|-' || kv.rawValue === '>-') {
                inRunBlock = true;
                runBlockIndent = indent;
              } else if (UNTRUSTED_EXPR_RE.test(kv.rawValue)) {
                addFinding('error', 'security', 'script-injection', lineNo, curJob.id, `Untrusted GitHub event expression interpolated in run: in job "${curJob.id}".`);
              }
            } else if (SECRET_KEY_RE.test(kv.key) && kv.value && !kv.value.includes('${{') && kv.key !== 'token-format') {
              addFinding('error', 'security', 'plaintext-secret', lineNo, curJob.id, `Step field "${kv.key}" in job "${curJob.id}" appears to contain a hardcoded secret literal.`);
            }
          }
        }
      }
    }
  }

  // Post-parse static checks
  computeDagDepths(jobs);

  const hasPrTarget = triggers.some((t) => t.event === 'pull_request_target');
  if (hasPrTarget) {
    const checksOutPrHead = jobs.some((j) => j.steps.some((s) => /actions\/checkout/.test(s.uses) && /pull_request\.head\.(sha|ref)/.test(s.withRef)));
    if (checksOutPrHead) {
      const trig = triggers.find((t) => t.event === 'pull_request_target');
      addFinding('error', 'security', 'pull-request-target-checkout', trig ? trig.line : 1, 'on', 'Workflow uses pull_request_target and checks out untrusted PR head code. This allows arbitrary code execution with repository secrets.');
    } else {
      const trig = triggers.find((t) => t.event === 'pull_request_target');
      addFinding('warning', 'security', 'pull-request-target', trig ? trig.line : 1, 'on', 'Workflow uses pull_request_target, which runs in the base repository context with write/secret access.');
    }
  }

  if (!meta.hasTopPermissions && jobs.length > 0 && jobs.every((j) => !j.permissionsRaw && Object.keys(j.permissions).length === 0)) {
    addFinding('warning', 'security', 'missing-permissions', 1, 'permissions', 'No top-level or job-level permissions: block declared. Add "permissions: { contents: read }" for least privilege.');
  }

  for (const act of actions) {
    if (act.pinKind === 'branch') {
      addFinding('error', 'supply-chain', 'unpinned-action', act.line, act.jobId, `Action "${act.uses}" points to mutable branch "@${act.ref}". Pin to a full 40-character commit SHA.`);
    } else if (act.pinKind === 'tag') {
      addFinding('warning', 'supply-chain', 'mutable-action-tag', act.line, act.jobId, `Action "${act.uses}" uses mutable tag "@${act.ref}". Pin to a full 40-character commit SHA for supply-chain integrity.`);
    } else if (act.pinKind === 'unpinned') {
      addFinding('error', 'supply-chain', 'unpinned-action', act.line, act.jobId, `Action "${act.uses}" has no version ref or commit SHA.`);
    }
  }

  const jobIds = new Set(jobs.map((j) => j.id));
  for (const j of jobs) {
    for (const dep of j.needs) {
      if (!jobIds.has(dep)) {
        addFinding('error', 'dag', 'missing-need', j.line, j.id, `Job "${j.id}" depends on unknown job "${dep}" in needs:.`);
      }
    }
    if (!j.usesReusable && j.timeoutMinutes == null) {
      addFinding('warning', 'reliability', 'missing-timeout', j.line, j.id, `Job "${j.id}" omits timeout-minutes:. Add a timeout to prevent runaway runner charges.`);
    }
  }

  // Format trigger details
  for (const t of triggers) {
    const parts = [];
    if (t.branches.length) parts.push(`branches: ${t.branches.join(', ')}`);
    if (t.paths.length) parts.push(`paths: ${t.paths.join(', ')}`);
    if (t.crons.length) parts.push(`cron: ${t.crons.join('; ')}`);
    if (parts.length) t.detail = parts.join(' | ');
    if (!t.detail) t.detail = 'default';
  }

  // Build unified rows for the Jobs & DAG table
  const rows = jobs.map((j, idx) => {
    const jobFindings = findings.filter((f) => f.section === j.id);
    const errorCount = jobFindings.filter((f) => f.severity === 'error').length;
    const warningCount = jobFindings.filter((f) => f.severity === 'warning').length;
    const status = errorCount > 0 ? 'error' : (warningCount > 0 ? 'warning' : 'ok');
    const jobActions = actions.filter((a) => a.jobId === j.id);
    return {
      index: idx + 1,
      line: j.line,
      id: j.id,
      name: j.name,
      depth: j.depth,
      runsOn: j.runsOn || (j.usesReusable ? 'reusable' : '(unset)'),
      needs: j.needs,
      stepCount: j.steps.length,
      actionCount: jobActions.length,
      timeoutMinutes: j.timeoutMinutes,
      hasMatrix: j.hasMatrix,
      errorCount,
      warningCount,
      status,
      findings: jobFindings,
      steps: j.steps,
      actions: jobActions,
    };
  });

  const secretsList = Array.from(secretRefs.entries()).map(([name, lines]) => ({ name, lines }));
  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const pinnedActions = actions.filter((a) => a.pinKind === 'sha' || a.pinKind === 'local' || a.pinKind === 'digest').length;
  const unpinnedActions = actions.length - pinnedActions;

  return {
    fileName,
    totalLines: rawLines.length,
    meta,
    triggers,
    topEnv,
    jobs,
    rows,
    actions,
    secrets: secretsList,
    findings,
    stats: {
      jobCount: jobs.length,
      triggerCount: triggers.length,
      actionCount: actions.length,
      pinnedActionCount: pinnedActions,
      unpinnedActionCount: unpinnedActions,
      secretCount: secretsList.length,
      errorCount,
      warningCount,
    },
  };
}

function buildMermaidDag(parsed) {
  const lines = ['flowchart LR'];
  for (const j of parsed.jobs) {
    const safeId = j.id.replace(/[^A-Za-z0-9_]/g, '_');
    const label = `${j.id} (${j.runsOn || 'reusable'})`.replace(/"/g, "'");
    lines.push(`  ${safeId}["${label}"]`);
  }
  for (const j of parsed.jobs) {
    const to = j.id.replace(/[^A-Za-z0-9_]/g, '_');
    for (const dep of j.needs) {
      const from = dep.replace(/[^A-Za-z0-9_]/g, '_');
      lines.push(`  ${from} --> ${to}`);
    }
  }
  return lines.join('\n');
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# GitHub Actions Security & SHA-Pinning Audit',
    '',
    `Workflows audited: ${entries.length} (100% offline, zero GitHub API calls).`,
    '',
    '| Workflow | Jobs | Triggers | Actions | Unpinned | Errors | Warnings |',
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const e of entries) {
    const s = e.parsed.stats;
    lines.push(`| ${e.fileName} | ${s.jobCount} | ${s.triggerCount} | ${s.actionCount} | ${s.unpinnedActionCount} | ${s.errorCount} | ${s.warningCount} |`);
  }
  lines.push('');
  for (const e of entries) {
    lines.push(`## ${e.fileName}`);
    lines.push('');
    if (!e.parsed.findings.length) {
      lines.push('All static security and supply-chain checks passed.');
    } else {
      lines.push('| Severity | Rule | Line | Scope | Finding |');
      lines.push('| --- | --- | ---: | --- | --- |');
      for (const f of e.parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.section}\` | ${f.message} |`);
      }
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const leftJobs = new Set(left.jobs.map((j) => j.id));
  const rightJobs = new Set(right.jobs.map((j) => j.id));
  const addedJobs = [...rightJobs].filter((id) => !leftJobs.has(id));
  const removedJobs = [...leftJobs].filter((id) => !rightJobs.has(id));

  const leftActs = new Set(left.actions.map((a) => a.uses));
  const rightActs = new Set(right.actions.map((a) => a.uses));
  const addedActs = [...rightActs].filter((a) => !leftActs.has(a));
  const removedActs = [...leftActs].filter((a) => !rightActs.has(a));

  const leftRules = new Set(left.findings.map((f) => `${f.rule}:${f.section}`));
  const rightRules = new Set(right.findings.map((f) => `${f.rule}:${f.section}`));
  const resolved = [...leftRules].filter((r) => !rightRules.has(r));
  const introduced = [...rightRules].filter((r) => !leftRules.has(r));

  const lines = [
    '# GitHub Actions Workflow Comparison Report',
    '',
    `- Baseline: \`${leftName}\` (${left.stats.jobCount} jobs, ${left.stats.actionCount} actions, ${left.stats.errorCount} errors)`,
    `- Target: \`${rightName}\` (${right.stats.jobCount} jobs, ${right.stats.actionCount} actions, ${right.stats.errorCount} errors)`,
    '',
    '## Job Changes',
    '',
    `- Added jobs (${addedJobs.length}): ${addedJobs.length ? addedJobs.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    `- Removed jobs (${removedJobs.length}): ${removedJobs.length ? removedJobs.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    '',
    '## Action & Pinning Changes',
    '',
    `- Added actions (${addedActs.length}): ${addedActs.length ? addedActs.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    `- Removed actions (${removedActs.length}): ${removedActs.length ? removedActs.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    '',
    '## Security Finding Delta',
    '',
    `- RESOLVED (${resolved.length}): ${resolved.length ? resolved.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    `- INTRODUCED (${introduced.length}): ${introduced.length ? introduced.map((x) => `\`${x}\``).join(', ') : '(none)'}`,
    '',
  ];
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'type,line,job,name,ref_or_needs,pin_kind,status';
  const rows = [header];
  for (const j of parsed.rows) {
    rows.push(['job', j.line, j.id, j.name, j.needs.join(';'), j.runsOn, j.status].map(csvCell).join(','));
  }
  for (const a of parsed.actions) {
    rows.push(['action', a.line, a.jobId, a.repo, a.ref, a.pinKind, a.status].map(csvCell).join(','));
  }
  return rows.join('\n') + '\n';
}

function buildReportMarkdown(parsed, fileName) {
  const lines = [
    `# GitHub Actions Pipeline Report: ${fileName}`,
    '',
    `- Workflow name: \`${parsed.meta.name || fileName}\``,
    `- Jobs: ${parsed.stats.jobCount} | Triggers: ${parsed.stats.triggerCount} | Actions: ${parsed.stats.actionCount} (${parsed.stats.pinnedActionCount} pinned, ${parsed.stats.unpinnedActionCount} unpinned)`,
    `- Findings: ${parsed.stats.errorCount} errors, ${parsed.stats.warningCount} warnings`,
    '',
    '## Job Dependency DAG',
    '',
    '```mermaid',
    buildMermaidDag(parsed),
    '```',
    '',
    '## Actions & SHA Pinning',
    '',
    '| Line | Job | Action | Ref | Pin Kind | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const a of parsed.actions) {
    lines.push(`| ${a.line} | \`${a.jobId}\` | \`${a.repo}\` | \`${a.ref}\` | ${a.pinKind} | ${a.status.toUpperCase()} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseWorkflow,
  classifyAction,
  buildMermaidDag,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
};
