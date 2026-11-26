/* global acquireVsCodeApi */
(function () {
  'use strict';
  const vscode = acquireVsCodeApi();
  const app = document.getElementById('app');

  let state = {
    name: '',
    summary: null,
    pageSize: 100,
    page: 0,
    total: 0,
    rows: [],
    selected: null,
    tab: 'jobs',
    req: 0,
  };

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function post(msg) {
    state.req += 1;
    vscode.postMessage({ ...msg, req: state.req });
  }

  function fmtSize(n) {
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function renderShell() {
    const s = state.summary;
    const errChip = s.errorCount > 0 ? `<span class="chip bad"><b>Errors:</b> ${s.errorCount}</span>` : '<span class="chip"><b>Errors:</b> 0</span>';
    const warnChip = s.warningCount > 0 ? `<span class="chip warn"><b>Warnings:</b> ${s.warningCount}</span>` : '';
    const unpinChip = s.unpinnedActionCount > 0 ? `<span class="chip warn"><b>Unpinned:</b> ${s.unpinnedActionCount}</span>` : '<span class="chip"><b>Pinned:</b> 100%</span>';

    app.innerHTML = `
      <div class="top">
        <div class="title">
          <span class="name">${esc(s.workflowName || state.name)}</span>
          <span class="kind">${esc(state.name)} · ${s.totalLines} lines · ${fmtSize(s.fileSize)} · 100% offline (no GitHub API calls)</span>
        </div>
        <div class="summary">
          <span class="chip"><b>Jobs:</b> ${s.jobCount}</span>
          <span class="chip"><b>Triggers:</b> ${s.triggerCount}</span>
          <span class="chip"><b>Actions:</b> ${s.actionCount}</span>
          <span class="chip"><b>Secrets:</b> ${s.secretCount}</span>
          ${unpinChip}${errChip}${warnChip}
        </div>
        <div class="toolbar">
          <input id="q" type="search" placeholder="Filter by job, runner, needs or action..." />
          <select id="statusFilter">
            <option value="">All jobs</option>
            <option value="needs">With needs: DAG</option>
            <option value="matrix">Matrix jobs</option>
            <option value="error">Errors</option>
            <option value="warning">Warnings</option>
            <option value="ok">Clean</option>
          </select>
          <button id="filterBtn" type="button">Filter</button>
          <span class="sep"></span>
          <div id="protools"></div>
        </div>
        <div class="tabs">
          <button class="tab on" data-tab="jobs" type="button">Jobs &amp; DAG (${s.jobCount})</button>
          <button class="tab" data-tab="actions" type="button">Actions &amp; Pinning (${s.actionCount})</button>
          <button class="tab" data-tab="triggers" type="button">Triggers &amp; Secrets (${s.triggerCount + s.secretCount})</button>
          <button class="tab" data-tab="findings" type="button">Findings (${s.errorCount + s.warningCount})</button>
        </div>
        <div id="hint" class="hint"></div>
      </div>
      <div class="main">
        <div id="leftPane" class="tablewrap"></div>
        <div id="detail" class="detail"><p class="muted">Select a job to inspect its steps, needs DAG, action pinning and findings.</p></div>
      </div>
      <div class="pager">
        <button id="prev" type="button">Prev</button>
        <span id="pageInfo"></span>
        <button id="next" type="button">Next</button>
      </div>
    `;

    const q = document.getElementById('q');
    const stSel = document.getElementById('statusFilter');
    const runFilter = () => {
      state.page = 0;
      post({ type: 'filter', filter: { text: q.value, status: stSel.value } });
    };
    document.getElementById('filterBtn').addEventListener('click', runFilter);
    q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runFilter(); });
    stSel.addEventListener('change', runFilter);

    document.querySelectorAll('.tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach((b) => b.classList.remove('on'));
        btn.classList.add('on');
        state.tab = btn.dataset.tab;
        renderPane();
      });
    });

    document.getElementById('prev').addEventListener('click', () => {
      if (state.page > 0) { state.page -= 1; loadPage(); }
    });
    document.getElementById('next').addEventListener('click', () => {
      if ((state.page + 1) * state.pageSize < state.total) { state.page += 1; loadPage(); }
    });
  }

  function loadPage() {
    post({ type: 'page', from: state.page * state.pageSize, n: state.pageSize });
  }

  function renderPane() {
    const left = document.getElementById('leftPane');
    const pager = document.querySelector('.pager');
    const s = state.summary;

    if (state.tab === 'actions') {
      pager.style.display = 'none';
      const rows = (s.actions || []).map((a) => `<tr>
        <td class="num">${a.line}</td>
        <td><code>${esc(a.jobId)}</code></td>
        <td><strong><code>${esc(a.repo)}</code></strong></td>
        <td><code>${esc(a.ref)}</code></td>
        <td>${esc(a.pinKind)}</td>
        <td class="${a.status === 'error' ? 'bad' : (a.status === 'ok' ? 'ok' : '')}">${esc(a.status.toUpperCase())}</td>
      </tr>`).join('');
      left.innerHTML = `<table id="grid">
        <thead><tr><th class="num">Line</th><th>Job</th><th>Action</th><th>Ref</th><th>Pin Kind</th><th>Status</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="6" class="muted">No actions declared.</td></tr>'}</tbody>
      </table>`;
      return;
    }

    if (state.tab === 'triggers') {
      pager.style.display = 'none';
      const tRows = (s.triggers || []).map((t) => `<tr>
        <td class="num">${t.line}</td>
        <td><strong><code>${esc(t.event)}</code></strong></td>
        <td><code>${esc(t.detail)}</code></td>
      </tr>`).join('');
      const sRows = (s.secrets || []).map((sec) => `<tr>
        <td><strong><code>secrets.${esc(sec.name)}</code></strong></td>
        <td>Lines: ${esc(sec.lines.join(', '))}</td>
      </tr>`).join('');
      left.innerHTML = `
        <table id="grid">
          <thead><tr><th class="num">Line</th><th>Trigger Event</th><th>Branches / Paths / Schedule</th></tr></thead>
          <tbody>${tRows || '<tr><td colspan="3" class="muted">No triggers declared.</td></tr>'}</tbody>
        </table>
        <div class="attr-head" style="padding:8px 8px 0;"><strong>Secret References (${(s.secrets || []).length})</strong></div>
        <table id="grid">
          <thead><tr><th>Secret</th><th>Referenced Lines</th></tr></thead>
          <tbody>${sRows || '<tr><td colspan="2" class="muted">No secrets referenced.</td></tr>'}</tbody>
        </table>`;
      return;
    }

    if (state.tab === 'findings') {
      pager.style.display = 'none';
      const fRows = (s.findings || []).map((f) => `<tr>
        <td class="${f.severity === 'error' ? 'bad' : ''}">${esc(f.severity.toUpperCase())}</td>
        <td>${esc(f.category)}</td>
        <td><code>${esc(f.rule)}</code></td>
        <td class="num">${f.line}</td>
        <td><code>${esc(f.section)}</code></td>
        <td>${esc(f.message)}</td>
      </tr>`).join('');
      left.innerHTML = fRows
        ? `<table id="grid"><thead><tr><th>Severity</th><th>Category</th><th>Rule</th><th class="num">Line</th><th>Scope</th><th>Finding</th></tr></thead><tbody>${fRows}</tbody></table>`
        : '<p class="muted" style="padding:12px;">All static GitHub Actions security and SHA-pinning checks passed.</p>';
      return;
    }

    pager.style.display = 'flex';
    const body = state.rows.map((r) => {
      const sel = state.selected === r.index ? ' class="sel"' : '';
      const eBadge = r.errorCount ? `<span class="badge-mismatch">ERR (${r.errorCount})</span>` : '';
      const wBadge = r.warningCount ? `<span class="badge-muted">WARN (${r.warningCount})</span>` : '';
      const statusCls = r.status === 'error' ? 'bad' : (r.status === 'ok' ? 'ok' : '');
      const needsStr = r.needs.length ? r.needs.join(', ') : '(root)';
      return `<tr data-idx="${r.index}"${sel}>
        <td class="num">${r.line}</td>
        <td class="num">T${r.depth}</td>
        <td><strong><code>${esc(r.id)}</code></strong>${eBadge}${wBadge}</td>
        <td><code>${esc(r.runsOn)}</code></td>
        <td><code>${esc(needsStr)}</code></td>
        <td class="num">${r.stepCount}</td>
        <td class="${statusCls}">${esc(r.status.toUpperCase())}</td>
      </tr>`;
    }).join('');
    left.innerHTML = `<table id="grid">
      <thead><tr><th class="num">Line</th><th class="num">Tier</th><th>Job ID</th><th>Runner</th><th>Needs (DAG)</th><th class="num">Steps</th><th>Status</th></tr></thead>
      <tbody>${body || '<tr><td colspan="7" class="muted">No matching jobs.</td></tr>'}</tbody>
    </table>`;

    left.querySelectorAll('tbody tr[data-idx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const idx = Number(tr.dataset.idx);
        state.selected = idx;
        left.querySelectorAll('tbody tr').forEach((row) => row.classList.toggle('sel', Number(row.dataset.idx) === idx));
        post({ type: 'detail', index: idx });
      });
    });

    const pages = Math.max(1, Math.ceil(state.total / state.pageSize));
    document.getElementById('pageInfo').textContent = `Page ${state.page + 1} of ${pages} (${state.total} jobs)`;
    document.getElementById('prev').disabled = state.page <= 0;
    document.getElementById('next').disabled = (state.page + 1) * state.pageSize >= state.total;
  }

  function renderDetail(d) {
    const el = document.getElementById('detail');
    if (!d) {
      el.innerHTML = '<p class="muted">No job selected.</p>';
      return;
    }
    const pairs = [
      ['Line', d.line],
      ['Job ID', d.id],
      ['DAG Tier', `Tier ${d.depth}`],
      ['Runner', d.runsOn],
      ['Needs', d.needs.length ? d.needs.join(', ') : '(none)'],
      ['Timeout', d.timeoutMinutes != null ? `${d.timeoutMinutes} min` : '(unset)'],
      ['Status', d.status.toUpperCase()],
    ];
    const rows = pairs.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td><code>${esc(v)}</code></td></tr>`).join('');
    const fItems = (d.findings || []).map((f) => `<li class="${f.severity === 'error' ? 'bad' : ''}"><strong>[${esc(f.severity.toUpperCase())}] ${esc(f.rule)}:</strong> ${esc(f.message)}</li>`).join('');
    const stepRows = (d.steps || []).map((st) => `<tr><td class="num">${st.line}</td><td>${esc(st.name)}</td><td><code>${esc(st.uses || (st.hasRun ? 'run' : ''))}</code></td></tr>`).join('');

    el.innerHTML = `
      <div class="dhead"><strong>Line ${d.line}: ${esc(d.id)}</strong><span class="muted">${esc(d.runsOn)}</span></div>
      <table class="splits"><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${rows}</tbody></table>
      ${fItems ? `<div class="attr-head"><strong>Findings (${d.findings.length})</strong></div><ul class="findings-list">${fItems}</ul>` : ''}
      <div class="attr-head"><strong>Steps (${(d.steps || []).length})</strong></div>
      <table class="splits"><thead><tr><th class="num">Line</th><th>Step</th><th>Action / Run</th></tr></thead><tbody>${stepRows || '<tr><td colspan="3" class="muted">No steps.</td></tr>'}</tbody></table>
    `;
  }

  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || typeof m !== 'object') return;
    switch (m.type) {
      case 'init':
        if (m.error) {
          app.innerHTML = `<div class="error"><strong>Could not open ${esc(m.name)}</strong><p>${esc(m.error)}</p></div>`;
          return;
        }
        state.name = m.name;
        state.summary = m.summary;
        state.pageSize = m.pageSize || 100;
        state.page = 0;
        renderShell();
        loadPage();
        return;
      case 'pageResult':
        state.total = m.total;
        state.rows = m.rows || [];
        renderPane();
        if (state.rows.length && state.selected == null) {
          state.selected = state.rows[0].index;
          post({ type: 'detail', index: state.selected });
        }
        return;
      case 'filterResult':
        state.total = m.count;
        document.getElementById('hint').textContent = m.count < m.total ? `Showing ${m.count} of ${m.total} jobs.` : '';
        loadPage();
        return;
      case 'detailResult':
        renderDetail(m.detail);
        return;
      case 'zovoAlso': {
        const anchor = m.anchor && document.getElementById(m.anchor);
        if (anchor && m.html) {
          const old = document.querySelector('.zovo-also');
          if (old) old.remove();
          anchor.insertAdjacentHTML('afterend', m.html);
        }
        return;
      }
      case 'hint':
        if (document.getElementById('hint')) document.getElementById('hint').textContent = m.text || '';
        return;
      default:
    }
  });

  post({ type: 'ready' });
})();
