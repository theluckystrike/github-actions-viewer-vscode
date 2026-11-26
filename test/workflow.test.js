'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseWorkflow,
  buildMermaidDag,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
} = require('../src/workflow');
const { WorkflowViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample ci.workflow.yml with DAG, triggers, actions, secrets and security findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'ci.workflow.yml'));
  const parsed = parseWorkflow(buf, 'ci.workflow.yml');
  assert.equal(parsed.stats.jobCount, 3);
  assert.equal(parsed.stats.triggerCount, 3);
  assert.equal(parsed.stats.actionCount, 4);
  assert.equal(parsed.stats.pinnedActionCount, 2);
  assert.equal(parsed.stats.unpinnedActionCount, 2);
  assert.equal(parsed.stats.secretCount, 1);
  assert.equal(parsed.jobs[0].depth, 0);
  assert.equal(parsed.jobs[1].depth, 1);
  assert.equal(parsed.jobs[2].depth, 2);

  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('broad-permissions'));
  assert.ok(rules.has('unpinned-action'));
  assert.ok(rules.has('mutable-action-tag'));
  assert.ok(rules.has('pull-request-target-checkout'));
  assert.ok(rules.has('script-injection'));
  assert.ok(rules.has('plaintext-secret'));
});

test('passes hardened SHA-pinned workflow with zero findings', () => {
  const cleanYaml = [
    'name: Hardened CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 15',
    '    steps:',
    '      - name: Checkout',
    '        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683',
    '      - name: Test',
    '        run: npm test',
  ].join('\n');
  const parsed = parseWorkflow(cleanYaml, 'ci.yml');
  assert.equal(parsed.findings.length, 0);
  assert.equal(parsed.stats.pinnedActionCount, 1);
});

test('WorkflowViewModel filters by DAG needs, matrix, errors and search text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'ci.workflow.yml'));
  const parsed = parseWorkflow(buf, 'ci.workflow.yml');
  const vm = new WorkflowViewModel(parsed, 'ci.workflow.yml', buf.length);
  assert.equal(vm.totalCount(), 3);
  assert.equal(vm.setFilter({ text: '', status: 'needs' }), 2);
  assert.equal(vm.setFilter({ text: '', status: 'matrix' }), 1);
  assert.ok(vm.setFilter({ text: '', status: 'error' }) >= 1);
  assert.equal(vm.setFilter({ text: 'deploy', status: '' }), 1);
  const det = vm.detail(1);
  assert.ok(det && det.id === 'lint');
});

test('Pro report builders output Mermaid DAG, audit, diff, CSV and pipeline report Markdown', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'ci.workflow.yml'));
  const left = parseWorkflow(buf, 'ci.workflow.yml');
  const right = parseWorkflow('name: Clean\non: push\npermissions:\n  contents: read\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n', 'clean.yml');
  const dag = buildMermaidDag(left);
  assert.match(dag, /flowchart LR/);
  assert.match(dag, /lint --> test/);
  const audit = buildAuditMarkdown([{ fileName: 'ci.workflow.yml', parsed: left }]);
  assert.match(audit, /GitHub Actions Security & SHA-Pinning Audit/);
  assert.match(audit, /broad-permissions/);
  const diff = buildDiffMarkdown('ci.workflow.yml', left, 'clean.yml', right);
  assert.match(diff, /GitHub Actions Workflow Comparison Report/);
  assert.match(diff, /RESOLVED/);
  const csv = buildInventoryCsv(left);
  assert.match(csv, /^type,line,job,name,ref_or_needs,pin_kind,status/);
  const rep = buildReportMarkdown(left, 'ci.workflow.yml');
  assert.match(rep, /```mermaid/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'ci.workflow.yml', nonce: 'gha123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-gha123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'gha123'), /unsafe-inline/);
});
