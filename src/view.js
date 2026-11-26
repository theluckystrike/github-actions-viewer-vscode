'use strict';
// View model for GitHub Actions Workflow Viewer: pagination, search/filter, actions, triggers and findings.

class WorkflowViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      workflowName: p.meta.name || this.name,
      fileSize: this.fileSize,
      totalLines: p.totalLines,
      jobCount: s.jobCount,
      triggerCount: s.triggerCount,
      actionCount: s.actionCount,
      pinnedActionCount: s.pinnedActionCount,
      unpinnedActionCount: s.unpinnedActionCount,
      secretCount: s.secretCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      triggers: p.triggers,
      actions: p.actions,
      secrets: p.secrets,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.rows.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.rows.filter((r) => {
      if (status === 'error' && r.status !== 'error') return false;
      if (status === 'warning' && r.status !== 'warning') return false;
      if (status === 'ok' && r.status !== 'ok') return false;
      if (status === 'needs' && r.needs.length === 0) return false;
      if (status === 'matrix' && !r.hasMatrix) return false;
      if (text) {
        const hay = `${r.id} ${r.name} ${r.runsOn} ${r.needs.join(' ')} ${r.actions.map((a) => a.uses).join(' ')}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((r) => ({
      index: r.index,
      line: r.line,
      id: r.id,
      name: r.name,
      depth: r.depth,
      runsOn: r.runsOn,
      needs: r.needs,
      stepCount: r.stepCount,
      actionCount: r.actionCount,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
      status: r.status,
    }));
  }

  detail(index) {
    const r = this.parsed.rows.find((x) => x.index === index) || this.parsed.rows[0] || null;
    if (!r) return null;
    return {
      index: r.index,
      line: r.line,
      id: r.id,
      name: r.name,
      depth: r.depth,
      runsOn: r.runsOn,
      needs: r.needs,
      timeoutMinutes: r.timeoutMinutes,
      hasMatrix: r.hasMatrix,
      status: r.status,
      findings: r.findings,
      actions: r.actions,
      steps: r.steps.map((s, idx) => ({
        num: idx + 1,
        line: s.line,
        name: s.name || s.uses || (s.run ? s.run.slice(0, 48) : `step-${idx + 1}`),
        uses: s.uses,
        hasRun: Boolean(s.run),
      })),
    };
  }
}

module.exports = { WorkflowViewModel };
