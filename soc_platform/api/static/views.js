// CyberDome console - pages. Each view renders into #main; every figure comes from the API.
'use strict';

const dot = k => `<span class="dot-i ${esc(k)}"></span>`;
const status = (k, label) => `<span class="status">${dot(k)}${esc(label)}</span>`;
const hours = h => h == null ? '–' : h < 1 ? Math.max(1, Math.round(h * 60)) + ' min' : h < 48 ? h.toFixed(1) + ' h' : (h / 24).toFixed(1) + ' d';
const PBAND = {P1: 'critical', P2: 'high', P3: 'medium', P4: 'low'};
const pchip = p => `<span class="chip ${PBAND[p] || ''}">${esc(p)}</span>`;
const entLink = (id, name) => `<a href="#/entity/${encodeURIComponent(id)}">${esc(name)}</a>`;
const caseLink = (id, name) => `<a href="#/cases/${encodeURIComponent(id)}">${esc(name)}</a>`;
// a list that shows its first n items (already-escaped HTML) and opens the rest in place: "+N more" is a button,
// never text you can only hover (it did nothing when clicked, and touch screens have no hover)
let MORE_SEQ = 0;
const moreList = (items, n = 3, sep = '<br>', label = k => `+${k} more`) => {
  if (items.length <= n) return items.join(sep);
  const id = 'more-' + (++MORE_SEQ), tag = sep ? 'span' : 'div';   // rows of <div>s are wrapped in a div
  return items.slice(0, n).join(sep) + `<${tag} id="${id}" hidden>${sep}${items.slice(n).join(sep)}</${tag}>${sep === '<br>' ? '<br>' : ' '}`
    + `<button type="button" class="linkbtn" data-fn="showMore" data-args="${arg(id)}" data-more="${esc(label(items.length - n))}" aria-expanded="false" aria-controls="${id}">${esc(label(items.length - n))}</button>`;
};
function showMore(id) {
  const el = document.getElementById(id), b = document.querySelector(`[aria-controls="${CSS.escape(id)}"]`);
  if (!el) return;
  el.hidden = !el.hidden;
  if (b) { b.setAttribute('aria-expanded', String(!el.hidden)); b.textContent = el.hidden ? b.dataset.more : 'Show fewer'; }
}

// ================================================================= Overview
// Needs immediate attention: recent critical cases (and high ones with an urgency signal) nobody has taken, with why
// each is urgent now. Rules in api/urgent.py - never the model. Shown above everything on Overview and the executive view.
const ago = m => m < 60 ? `${m} min ago` : m < 1440 ? `${Math.floor(m / 60)} h ${m % 60} min ago` : `${Math.floor(m / 1440)} d ago`;
function urgentStrip(u, {take} = {}) {
  if (!u) return '';
  if (!u.total) return `<div class="urgent-ok mb" role="status">${status('ok', 'Nothing needs immediate attention')}<span class="small muted">no critical case or attack finding from the last ${u.window_hours} h is waiting for an owner</span></div>`;
  const row = it => `<div class="urgent-item">
      <div class="inline" style="gap:8px;flex-wrap:wrap">${chip(it.severity)}<a class="t-title" href="${esc(it.link)}">${esc(it.title)}</a></div>
      <div class="small">${it.reasons.slice(0, 4).map(r => `<span class="urgent-reason" title="${esc(r.detail)}">${esc(r.label)}${r.who ? ': ' + esc(r.who) : ''}</span>`).join('')}</div>
      <div class="t-sub">detected ${esc(ago(it.waiting_minutes))}${it.related_cases && it.related_cases.length ? ` · with ${it.related_cases.length} related case${it.related_cases.length === 1 ? '' : 's'} (same person or host)` : ''} · ${it.owner ? 'owner ' + esc(it.owner) : '<b>no owner</b>'} · ${it.overdue ? '<b>past its response target</b>' : 'respond by ' + esc(dt(it.due_at))}</div>
      <div class="inline" style="gap:6px">${btn('Open', 'goTo', [it.link], 'sm')}${take && it.kind === 'case' ? btn('Take it', 'takeUrgent', [it.id], 'sm') : ''}</div></div>`;
  // collapsed by default: one or two lines on the situation, the full list on demand
  const top = u.items[0], why = top ? top.reasons.slice(0, 2).map(r => r.label + (r.who ? ': ' + r.who : '')).join(', ') : '';
  const gist = top ? `Most urgent: <a href="${esc(top.link)}">${esc(top.title)}</a> (${esc(top.severity)}${why ? ' - ' + esc(why) : ''}), detected ${esc(ago(top.waiting_minutes))}${top.overdue ? ', <b>past its response target</b>' : ''}.` : '';
  return `<section class="urgent mb" aria-label="Needs immediate attention"><div class="urgent-head"><b>Needs immediate attention</b>
      <span class="small">${nf(u.total)} recent serious case${u.total === 1 ? '' : 's'} or attack finding${u.total === 1 ? '' : 's'} with no owner yet · oldest ${esc(ago(u.oldest_waiting_minutes))}${u.total > u.items.length ? ` · <a href="#/cases">${nf(u.total - u.items.length)} more</a>` : ''}</span></div>
    <div class="small urgent-gist">${gist}</div>
    <details class="urgent-more"><summary class="small">Show details (${nf(u.items.length)})</summary>${u.items.map(row).join('')}</details></section>`;
}
// A greeting in the viewer's own time of day (Overview and the executive view).
function greeting(d = new Date()) {
  const h = d.getHours();
  return h >= 5 && h < 12 ? 'Good morning' : h >= 12 && h < 17 ? 'Good afternoon' : 'Good evening';
}
function firstName() {
  const me = window.ME || {};
  let n = String(me.name || me.id || '').trim();
  if (n.includes('@')) n = n.split('@')[0];
  n = n.split(/[\s._-]+/)[0] || '';
  return n ? n.charAt(0).toUpperCase() + n.slice(1) : '';
}
function helloBlock() {
  const name = firstName();
  const today = new Date().toLocaleDateString(undefined, {weekday: 'long', day: 'numeric', month: 'long'});
  return `<div class="hello-line mb"><span class="hello-g">${esc(greeting())}${name ? ', ' + esc(name) : ''}</span><span class="small muted">${esc(today)}</span></div>`;
}

// "Ask CyberDome": a chat panel that opens on the right from the button at the bottom right of every page. It is the
// analyst assistant (read-only look-ups over the records; the model only words the answer and cites the evidence),
// so it is offered to people who can read every domain. The conversation stays while you move between pages.
const ASK = {msgs: [], busy: false};
const ASK_IDEAS = {
  ciso: ['What is happening right now?', 'Who is most at risk right now?', 'Which vulnerabilities are past their SLA?'],
  other: ['Who is most at risk right now?', 'What is happening right now?', 'What is waiting for approval?'],
};
function askDock() {
  ASK.msgs = []; ASK.busy = false;            // a new sign-in starts a new conversation
  if (!inDomain('*')) return '';
  return `<button class="ask-fab" id="ask-fab" data-fn="askToggle" data-args="[]" aria-label="Ask CyberDome" aria-controls="ask-panel" aria-expanded="false" title="Ask CyberDome a question about your estate">${icon('chat')}<span class="ask-fab-l">Ask CyberDome</span><span class="ask-fab-s">Ask</span></button>
    <aside class="ask-panel" id="ask-panel" role="dialog" aria-label="Ask CyberDome" hidden>
      <div class="ask-head"><div><div class="ask-title">Ask CyberDome</div><div class="t-sub">Answers looked up in your records, with the evidence</div></div>
        <div class="inline" style="gap:4px"><button class="btn ghost sm" data-fn="askClear" data-args="[]" title="Start a new conversation">Clear</button>
        <button class="icon-btn" data-fn="askToggle" data-args="[]" aria-label="Close Ask CyberDome" title="Close">✕</button></div></div>
      <div class="ask-log" id="ask-log" aria-live="polite"></div>
      <div class="ask-foot"><div class="ask-input"><input class="input" id="cdq" maxlength="1000" data-enter="askCyberDome" placeholder="Ask about your estate…" aria-label="Your question">
        <button class="btn primary" data-fn="askCyberDome" data-args="[]">Ask</button></div>
        <div class="t-sub">Each question is answered on its own, from the records; no figure is made up.</div></div>
    </aside>`;
}
function askPaint() {
  const log = $('#ask-log'); if (!log) return;
  if (!ASK.msgs.length) {
    const ideas = ((window.ME || {}).roles || []).includes('ciso') ? ASK_IDEAS.ciso : ASK_IDEAS.other;
    log.innerHTML = `<div class="ask-empty"><div class="hello-g">${esc(greeting())}${firstName() ? ', ' + esc(firstName()) : ''}</div>
      <div class="small muted">Ask in your own words about people, hosts, cases, vulnerabilities or approvals. Try:</div>
      <div class="ask-ideas">${ideas.map(q => `<button class="ask-idea" data-fn="askIdea" data-args="${arg(q)}">${esc(q)}</button>`).join('')}</div></div>`;
    return;
  }
  log.innerHTML = ASK.msgs.map(m => `<div class="ask-msg me"><div class="ask-bubble">${esc(m.q)}</div></div>
    <div class="ask-msg bot"><div class="ask-bubble">${m.r ? askAnswerHtml(m.r) : m.error ? `<div class="small">${esc(m.error)}</div>`
      : '<div class="inline muted"><span class="spin"></span> Gathering evidence…</div>'}</div></div>`).join('');
  log.scrollTop = log.scrollHeight;
}
function askToggle(open) {
  const panel = $('#ask-panel'), fab = $('#ask-fab'); if (!panel) return;
  const show = typeof open === 'boolean' ? open : panel.hidden;
  panel.hidden = !show;
  if (fab) { fab.setAttribute('aria-expanded', String(show)); fab.hidden = show; }
  if (show) { askPaint(); const q = $('#cdq'); if (q) q.focus(); } else if (fab) fab.focus();
}
async function askCyberDome() {
  const box = $('#cdq'); const q = box ? box.value.trim() : '';
  if (!q || ASK.busy) return;
  box.value = '';
  const m = {q, r: null, error: null};
  ASK.msgs.push(m); ASK.busy = true; askPaint();
  try { m.r = await post('/api/v1/intelligence/ask', {question: q}); }
  catch (e) { m.error = 'The question could not be answered just now - try again in a moment.'; }
  finally { ASK.busy = false; askPaint(); }
}
function askIdea(q) { const box = $('#cdq'); if (box) { box.value = q; askCyberDome(); } }
function askClear() { if (ASK.busy) return; ASK.msgs = []; askPaint(); const q = $('#cdq'); if (q) q.focus(); }
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape') { const p = $('#ask-panel'); if (p && !p.hidden) askToggle(false); }
});
async function takeUrgent(id) {   // take the case from the strip, then open it (it leaves the strip once owned)
  await post(`/api/v1/cases/${id}/assign`, {assignee: ME.id}); toast('Case taken - it is yours now'); location.hash = `#/cases/${id}`;
}
async function Overview() {
  const __g = GEN;
  const [o, conns, dr, top, val, dome, urg] = await Promise.all([api('/api/v1/dashboard/overview?days=14'), api('/api/v1/dashboard/connectors'),
    api('/api/v1/metrics/drift'), inDomain('*') ? api('/api/v1/intelligence/risk/top?limit=6') : Promise.resolve([]),
    api('/api/v1/value/scorecard?days=30'), inDomain('*') ? api('/api/v1/dome-score') : Promise.resolve(null),
    api('/api/v1/dashboard/urgent?limit=3')]);
  const c = o.cases, a = o.actions, vm = o.vulnerability || {}, ctx = o.context;
  const bad = conns.filter(x => x.enabled && ['error', 'stale', 'misconfigured'].includes(x.state));
  const perf = o.performance.investigation_enrichment_ms;
  setMainG(__g, page('Overview', `Last ${o.window_days} days across phishing, incidents and vulnerabilities. Every figure is computed from stored records.`,
    btn('Refresh', 'refreshPage', [], 'ghost', 'refresh'),
    `${helloBlock()}${urgentStrip(urg, {take: can('investigate')})}<div class="grid g-kpi">
      ${dome ? kpi('Dome Score', dome.score == null ? '–' : dome.score, `${domeScale(dome.score, dome.bands)}<div>Posture out of 100 · <a href="#/dome-score">Pillars and weights</a></div>`, dome.band === 'weak') : ''}
      ${kpi('Open cases', nf(c.open), Object.entries(c.open_by_domain).map(([k, v]) => `${esc(cap(k))} ${v}`).join(' · ') || 'none')}
      ${kpi('Awaiting approval', nf(a.pending_approval), `<a href="#/approvals">Review queue</a>`, a.pending_approval > 0)}
      ${kpi('Automation rate', pct(a.automation_rate_pct / 100, 1), `${nf(a.autonomous)} of ${nf(a.in_window)} actions ran under policy`)}
      ${kpi('Median time to close', hours(c.median_hours_to_close), 'closed cases in window')}
      ${kpi('Open insights', nf(o.insights.open), Object.entries(o.insights.by_severity).map(([k, v]) => `${esc(k)} ${v}`).join(' · ') || 'none')}
      ${vm.open_findings != null ? kpi('Open vulnerabilities', nf(vm.open_findings), `${nf(vm.sla_breached)} past SLA · ${nf(vm.internet_exposed)} exposed`, vm.sla_breached > 0) : ''}
    </div>
    <div class="mt">${valueCard(val)}</div>
    <div class="grid g-2 mt">
      ${card('New cases per day', stackedBars(o.trend, ['phishing', 'incident', 'vulnerability', 'dlp']), {sub: 'by domain'})}
      ${card('Open cases by severity', donut(c.open_by_severity))}
    </div>
    <div class="grid g-2 mt">
      ${card('Highest-priority insights', o.insights.top.map(i => `<div class="list-row">${chip(i.severity)}<div class="grow"><div class="t-title">${esc(i.title)}</div><div class="t-sub">${esc(cap(i.rule))}</div></div></div>`).join('') || empty('No open insights'),
        {right: go('#/intelligence', 'All insights', 'small')})}
      ${card('Riskiest users and hosts', top.map(p => `<div class="list-row"><div class="grow"><div class="t-title">${entLink(p.entity_id, p.name)}</div><div class="t-sub">${esc(p.dimensions.map(dimLabel).join(' · '))}</div></div>
          <div style="width:90px">${meter(p.score)}</div><span class="score">${Math.round(p.score)}</span></div>`).join('') || empty('No risk signals'))}
    </div>
    <div class="grid g-kpi mt" style="grid-template-columns:repeat(auto-fit,minmax(260px,1fr))">
      ${card('Data quality', `<dl class="kv"><dt>Asset match rate</dt><dd class="strong">${pct(ctx.asset_match_rate.match_rate, 1)}</dd>
        <dt>Identity match rate</dt><dd class="strong">${pct(ctx.identity_match_rate.match_rate, 1)}</dd><dt>Awaiting resolution</dt><dd>${nf(ctx.unresolved_queue)}</dd>
        <dt>Hosts / users</dt><dd>${nf(ctx.entities.asset)} / ${nf(ctx.entities.identity)}</dd><dt>Records correlated</dt><dd>${nf(Object.values(ctx.entities).reduce((a, b) => a + b, 0))}</dd></dl>`)}
      ${card('Integrations', bad.length ? bad.map(x => `<div class="list-row"><span class="grow">${esc(x.tool)}</span>${status(x.state === 'stale' ? 'medium' : 'high', cap(x.state))}</div>`).join('')
        : `<div class="list-row">${status('ok', 'All ' + conns.filter(x => x.enabled).length + ' enabled connectors healthy')}</div>`, {right: go('#/integrations', 'Details', 'small')})}
      ${card('Enrichment latency', Object.keys(perf).length ? `<dl class="kv">${Object.entries(perf).map(([d, x]) => `<dt>${esc(cap(d))} · median</dt><dd class="strong">${nf(Math.round(x.median))} ms</dd><dt>${esc(cap(d))} · p95</dt><dd>${nf(Math.round(x.p95))} ms</dd>`).join('')}</dl>` : empty('No investigations yet'), {sub: 'per investigation'})}
      ${card('Verdict quality', Object.entries(dr.domains).map(([d, x]) => `<div class="list-row"><span class="grow">${esc(cap(d))}</span>${status(x.status === 'stable' ? 'ok' : x.status === 'drift' ? 'critical' : 'info', x.status === 'insufficient_data' ? 'Needs more dispositions' : cap(x.status))}</div>
        ${x.reasons.map(r => `<div class="small muted">${esc(r)}</div>`).join('')}`).join(''), {sub: `recent ${dr.window.recent_days} d vs ${dr.window.baseline_days} d`})}
    </div>`));
}

// The benefits the platform is deployed for, against the organisation's baseline (reporting/value.py). Every figure
// is computed by the server; a lead enters what software cannot measure (baselines, targets, time-study effort).
const VALUE_STATUS = {met: ['ok', 'On target'], improving: ['info', 'Improving'], not_improved: ['high', 'Not improved'],
  no_baseline: ['info', 'Awaiting baseline'], no_data: ['info', 'No data yet']};
const VALUE_SOURCE = {platform: 'measured by the platform', time_study: 'time study', derived: 'derived'};
function valueCard(v) {
  const fmt = (x, u) => x == null ? '–' : u === 'minutes' && x < 1 ? 'under 1 minute' : `${nf(x)}${u === '%' ? ' %' : ' ' + esc(u)}`;
  const rows = v.kpis.map(k => `<tr><td><div class="t-title">${esc(k.label)}</div><div class="t-sub">${esc(VALUE_SOURCE[k.source] || k.source)} · ${esc(k.measured_from)}</div></td>
    <td class="num">${fmt(k.baseline, k.unit)}</td><td class="num strong">${fmt(k.current, k.unit)}</td><td class="num">${fmt(k.target, k.unit)}</td>
    <td>${status(...(VALUE_STATUS[k.status] || ['info', k.status]))}</td></tr>`);
  const keys = [...v.kpis.map(k => [k.id, k.label]), ...Object.entries(v.inputs || {}).map(([k, x]) => [k, x.label])];
  const form = can('approve_policy') && inDomain('*') ? `<details class="mt"><summary>Enter a baseline, target or time-study figure</summary>
    <div class="inline mt" style="flex-wrap:wrap;gap:8px">
      <select id="vkpi" aria-label="KPI">${keys.map(([k, l]) => `<option value="${esc(k)}">${esc(l)}</option>`).join('')}</select>
      <select id="vkind" aria-label="Kind">${['baseline', 'target', 'measured'].map(o => `<option value="${o}">${cap(o)}</option>`).join('')}</select>
      <input class="input" id="vval" type="number" min="0" step="any" style="width:120px" aria-label="Value" placeholder="Value">
      <input class="input" id="vnote" maxlength="500" style="flex:1;min-width:220px" aria-label="Source" placeholder="Source, e.g. ServiceNow tickets Jan-Mar">
      ${btn('Save', 'saveValueInput', [], 'primary')}</div></details>` : '';
  const gate = v.automation_gate_open == null ? '' : `<div class="small muted mt">Automation quality gate (agreement ≥ 90 %, missed threats ≤ 2 %): <b>${v.automation_gate_open ? 'open' : 'not yet met'}</b></div>`;
  return card('Value scorecard', table(['KPI', {h: 'Baseline', num: true}, {h: 'Now', num: true}, {h: 'Target', num: true}, 'Status'], rows,
    {empty: 'No KPIs in your scope'}) + gate + form, {sub: `last ${v.period_days} days against the organisation's baseline`});
}
async function saveValueInput() {
  const value = parseFloat($('#vval').value);
  if (!Number.isFinite(value)) { toast('Enter a number', true); return; }
  await api('/api/v1/value/inputs', {method: 'PUT', body: JSON.stringify({kpi: $('#vkpi').value, kind: $('#vkind').value, value, note: $('#vnote').value.trim()})});
  toast('Saved'); Overview();
}

// ================================================================= Intelligence
let INTEL_FILTER = 'all', INTEL_ALL = false;
async function Intelligence() {
  const __g = GEN;
  const briefing = api('/api/v1/intelligence/brief').catch(() => null);    // may wait for the model: never holds up the screen
  const [ins, top] = await Promise.all([api('/api/v1/intelligence/insights'), api('/api/v1/intelligence/risk/top?limit=10')]);
  const filtered = INTEL_FILTER === 'all' ? ins : ins.filter(i => i.severity === INTEL_FILTER);
  const shown = INTEL_ALL ? filtered : filtered.slice(0, 8);
  const actions = can('investigate') ? btn('Re-correlate', 'refreshIntel', [], '', 'refresh') : '';
  setMainG(__g, page('Intelligence', 'Cross-domain correlation over every data source. Findings are raised by deterministic rules; the analyst assistant only explains, citing evidence.', actions,
    `<div class="grid g-2">
      <div class="stack">
        ${card('Situation brief', `<div id="ibrief"><div class="skeleton"></div><div class="skeleton"></div></div>`, {right: '<span id="ibrief-src"></span>'})}
        ${card('Ask the analyst', `<div class="inline"><input class="input" style="flex:1;min-width:260px" id="iq" data-enter="askIntel" placeholder="e.g. Is jane.doe@acme-demo.com compromised and what should we do first?">
          ${btn('Ask', 'askIntel', [], 'primary')}</div><div id="ia"></div>`)}
        ${card(`Correlated findings <span class="muted">(${ins.length})</span>`, shown.map(i => `
          <div class="list-row" style="align-items:flex-start;padding:14px 0">
            <div>${chip(i.severity)}</div>
            <div class="grow"><div class="t-title">${esc(i.title)}</div>
              <div class="t-sub"${(i.requirements || []).length ? ` title="${esc('Requirements: ' + i.requirements.join(', '))}"` : ''}>${esc(cap(i.rule))} · last confirmed ${dt(i.last_seen)}</div>
              ${i.narrative ? `<p class="small" style="margin:8px 0 6px;color:var(--text-2)">${esc(i.narrative)}</p>` : ''}
              ${(i.next_steps || []).length ? `<div class="small"><span class="strong">Next steps</span><ol style="margin:4px 0 0 18px;padding:0">${i.next_steps.map(n => `<li>${esc(n)}</li>`).join('')}</ol></div>` : ''}
              <details class="mt" style="margin-top:8px"><summary>Evidence (${(i.evidence || []).length})</summary>${(i.evidence || []).map(e => `<div class="ev"><span class="ref">${esc(e.source || '')}</span><span class="small">${esc(e.summary || e.signal || '')} <span class="muted">${esc(e.when ? dt(e.when) : '')}</span></span></div>`).join('')}</details>
            </div>
            <div class="inline">${can('investigate') ? btn('Acknowledge', 'insightAct', [i.id, 'acknowledge'], 'sm') + btn('Dismiss', 'insightAct', [i.id, 'dismiss'], 'sm ghost') : ''}</div>
          </div>`).join('') + (filtered.length > shown.length ? `<div style="padding-top:12px">${btn(`Show all ${filtered.length}`, 'intelAll', [], 'sm')}</div>` : '') || empty('No findings for this filter'),
          {right: `<div class="seg">${['all', 'critical', 'high', 'medium'].map(f => `<button class="${f === INTEL_FILTER ? 'on' : ''}" data-fn="intelFilter" data-args="${arg(f)}">${cap(f)}</button>`).join('')}</div>`})}
      </div>
      ${card('Risk by user and host', top.map(p => `<div class="list-row"><div class="grow"><div class="t-title">${entLink(p.entity_id, p.name)}</div><div class="t-sub">${esc(p.kind)} · ${esc(p.dimensions.map(dimLabel).join(', '))}</div>
        <div style="margin-top:6px">${meter(p.score)}</div></div><span class="score">${Math.round(p.score)}</span></div>`).join('') || empty('No risk signals yet'), {sub: 'time-decayed, explainable'})}
    </div>`));
  const b = await briefing;
  if (__g !== GEN || !$('#ibrief')) return;           // the person has moved on
  $('#ibrief').innerHTML = b ? `<div class="prose">${esc(b.summary)}</div>` : empty('The brief could not be prepared - the findings below are complete');
  if (b) $('#ibrief-src').innerHTML = chip(b.source === 'llm' ? 'AI narrative' : 'Platform summary', 'plain');
}
async function askIntel() {
  const q = $('#iq').value.trim(); if (!q) return;
  $('#ia').innerHTML = `<div class="inline muted mt"><span class="spin"></span> Gathering evidence…</div>`;
  const r = await post('/api/v1/intelligence/ask', {question: q});
  $('#ia').innerHTML = askAnswerHtml(r);
}
// The assistant's answer: the text, the cited evidence behind it and how it was looked up (Intelligence, Ask CyberDome)
function askAnswerHtml(r) {
  return `<div class="divider"></div><div class="prose">${esc(r.answer)}</div>
    ${(r.claims || []).length ? (() => { const row = c => `<div class="${c.kind === 'fact' ? 'fact' : 'inf'}">${esc(c.text)} ${(c.evidence_ids || []).map(x => `<abbr class="cite">${esc(x)}</abbr>`).join(' ')}</div>`;
      return `<div class="mt small"><div class="strong" style="margin-bottom:4px">Evidence behind the answer</div>${r.claims.slice(0, 6).map(row).join('')}${r.claims.length > 6 ? `<details><summary>${r.claims.length - 6} more</summary>${r.claims.slice(6).map(row).join('')}</details>` : ''}</div>`; })() : ''}
    <div class="small muted mt">How this was answered: ${r.planner === 'llm' ? 'AI-planned look-ups' : 'rule-based look-ups'} · ${(r.tool_calls || []).map(t => `<span class="tag">${esc(t.tool)}</span>`).join('')}</div>${llmNotice(r)}`;
}
async function refreshIntel() { await post('/api/v1/intelligence/refresh'); toast('Correlation refreshed'); Intelligence(); }
async function insightAct(id, verb) { await post(`/api/v1/intelligence/insights/${id}/${verb}`); toast(`Insight ${verb}d`); Intelligence(); }
function intelFilter(f) { INTEL_FILTER = f; INTEL_ALL = false; Intelligence(); }
function intelAll() { INTEL_ALL = true; Intelligence(); }

// ================================================================= Cases
let CASE_FILTER = 'all';
let OWNER_FILTER = 'all';
let CASE_OFFSET = 0;
// "Showing 1-500 of 1,240" with Newer / Older when a list is longer than one page
function pager(offset, count, total, fn, noun) {
  if (offset === 0 && count >= total) return '';
  const size = Math.max(count, 1);
  return `<div class="inline small muted" style="padding:10px 14px;gap:10px">Showing ${nf(count ? offset + 1 : 0)}-${nf(offset + count)} of ${nf(total)} ${noun}.
    ${offset > 0 ? btn('Newer', fn, [Math.max(0, offset - size)], 'sm') : ''}${offset + count < total ? btn('Older', fn, [offset + count], 'sm') : ''}</div>`;
}
async function Cases(id) {
  const __g = GEN;
  if (id) return CaseDetail(id);
  const qs = new URLSearchParams();
  if (CASE_FILTER !== 'all') qs.set('domain', CASE_FILTER);
  if (OWNER_FILTER !== 'all') qs.set('assignee', OWNER_FILTER);
  if (CASE_OFFSET) qs.set('offset', CASE_OFFSET);
  const [cs, csum] = await Promise.all([api('/api/v1/cases' + (qs.toString() ? '?' + qs : '')), api('/api/v1/cases/summary')]);
  const shown = OWNER_FILTER !== 'all' ? csum[OWNER_FILTER === 'me' ? 'mine' : 'unassigned']
    : CASE_FILTER === 'all' ? csum.total : (csum.by_domain[CASE_FILTER] || 0);
  const rows = cs.map(c => `
    <tr class="click" data-fn="goTo" data-args="${arg('#/cases/' + c.id)}"><td>${chip(c.severity)}</td>
      <td><div class="t-title">${esc(c.title)}</div><div class="t-sub">${esc(domLabel(c.domain))}${wlBadges(c.watchlists)}</div></td>
      <td>${esc(cap(c.verdict || 'pending'))}</td><td class="num">${c.confidence != null ? pct(c.confidence) : '–'}</td>
      <td>${esc(cap(c.status))}</td><td class="small">${c.assignee ? esc(c.assignee) : '<span class="muted">unassigned</span>'}</td><td class="muted">${dt(c.created_at)}</td></tr>`);
  const actions = (can('investigate') && inDomain('incident') ? btn('Run incident pipeline', 'runInc', [], '', 'play') : '') +
    (can('investigate') && inDomain('phishing') && offered('phishing') ? btn('Pull reported email', 'runPh', [], '', 'phishing') : '');
  // only the domains this deployment offers (core/scope.py): NAM's has no phishing or vulnerability cases
  const caseDomains = ['all', 'phishing', 'incident', 'vulnerability', 'dlp'].filter(f =>
    ({phishing: offered('phishing'), vulnerability: offered('vulnerabilities')})[f] ?? true);
  setMainG(__g, page('Cases', 'Investigations across all domains. Open a case for the evidence, reasoning and recommended actions.', actions,
    card(null, `<div style="padding:12px 14px;border-bottom:1px solid var(--border)"><div class="seg">${caseDomains.map(f =>
      `<button class="${f === CASE_FILTER ? 'on' : ''}" data-fn="caseFilter" data-args="${arg(f)}">${domLabel(f)} <span class="muted">${f === 'all' ? csum.total : (csum.by_domain[f] || 0)}</span></button>`).join('')}</div>
      <div class="seg" style="margin-left:10px" role="group" aria-label="Owner">${[['all', 'Everyone', csum.total], ['me', 'Mine', csum.mine], ['unassigned', 'Unassigned', csum.unassigned]].map(([f, label, n]) =>
      `<button class="${f === OWNER_FILTER ? 'on' : ''}" data-fn="ownerFilter" data-args="${arg(f)}">${label} <span class="muted">${n}</span></button>`).join('')}</div></div>` +
      table([{h: 'Severity'}, {h: 'Case'}, {h: 'Verdict'}, {h: 'Confidence', num: 1}, {h: 'Status'}, {h: 'Owner'}, {h: 'Opened'}], rows, {empty: OWNER_FILTER === 'me' ? 'No cases assigned to you.' : 'No cases yet - run a pipeline to ingest alerts and reported email.'}) +
      pager(CASE_OFFSET, cs.length, shown, 'casePage', 'cases'), {flush: true})));
}
function caseFilter(f) { CASE_FILTER = f; CASE_OFFSET = 0; Cases(); }
function casePage(o) { CASE_OFFSET = Math.max(0, Number(o) || 0); Cases(); }
function ownerFilter(f) { OWNER_FILTER = f; CASE_OFFSET = 0; Cases(); }
async function runInc() {
  toast('Running incident pipeline…');
  const r = await post('/api/v1/incidents/run');
  const down = (r.errors || []).length ? ` ${r.errors.length} tool(s) did not answer - shown as unavailable.` : '';
  toast(r.new_incidents ? `${r.new_incidents} new incident(s), ${r.investigated.length} investigated.${down}`
    : `No new alerts since the last run - every incident is already investigated.${down}`, !!down);
  render();
}
async function runPh() {
  toast('Pulling reported email…');
  const r = await post('/api/v1/phishing/ingest');
  const n = (r.processed || []).length;
  toast(n ? `${n} new reported e-mail(s) analysed.` : 'No new reported e-mail - every report in the mailbox is already analysed.');
  render();
}

async function CaseDetail(id) {
  const __g = GEN;
  const v = await api('/api/v1/cases/' + encodeURIComponent(id));
  const c = v.case, a = v.assessment || {};
  const un = (v.completeness && v.completeness.unavailable) || [];
  const acts = [...v.actions].sort((x, y) => (x.priority || 99) - (y.priority || 99));
  const astat = x => (x.result || {}).awaiting_second_approval && x.status === 'pending_approval' ? status('medium', 'Awaiting second approval')
    : status(x.status === 'executed' ? 'ok' : ['rejected', 'rolled_back'].includes(x.status) ? 'info' : x.status === 'failed' ? 'critical' : 'medium', cap(x.status));
  // the rank in the recommended order (contain first, communicate last); the stored priority is a sort weight, not a rank
  const actRow = (x, i) => `<tr><td class="num muted" title="recommended order">${i + 1}</td>
    <td style="min-width:190px"><div class="t-title mono" style="overflow-wrap:anywhere">${esc(x.action_type)}</div><div class="small" style="margin-top:3px;color:var(--text-2);overflow-wrap:anywhere">${esc(x.rationale)}</div>
      <div class="t-sub">L${esc(x.level)}${x.blast_radius ? ' · blast radius: ' + esc(x.blast_radius) : ''}${x.reversible === false ? ' · not reversible' : ''}</div>
      ${(x.policy_reasons || []).slice(1).map(r => `<div class="t-sub">${esc(r)}</div>`).join('')}</td>
    <td class="small wrap" style="min-width:110px">${moreList(x.targets.map(t => esc(t.name || t.recipient || t.id)))}</td>
    <td>${astat(x)}${x.approver ? `<div class="t-sub">${esc(x.approver)}</div>` : ''}</td>
    <td><div class="inline" style="flex-wrap:wrap;gap:6px">${['recommended', 'pending_approval'].includes(x.status) ? decideButtons(x, id) :
      x.status === 'executed' && can('rollback_action') ? btn('Roll back', 'act', [x.id, 'rollback', id], 'sm') : ''}</div></td></tr>`;
  const intel = v.intelligence || {};
  // phishing: which analysis ran, the trained models' verdict next to the rules', and every model's score
  const bd = a.backend_detail || {}, backend = (v.completeness || {}).analysis_backend;
  const MODEL = {header_agent: 'Header', content_agent: 'Content (text model)', url_agent: 'URLs', attachment_agent: 'Attachments',
    sandbox_agent: 'Sandbox', user_behavior_agent: 'User behaviour'};
  const analysisCard = c.domain !== 'phishing' || !backend ? '' : card('Analysis', bd.engine
    ? `<div class="inline small" style="gap:18px;margin-bottom:10px;flex-wrap:wrap"><span>ML models ${chip(bd.engine.verdict, 'plain')} ${pct(bd.engine.score)}</span><span>Rules ${chip(bd.heuristic.verdict, 'plain')} ${pct(bd.heuristic.score)}</span></div>` +
      Object.entries(bd.engine.agent_scores || {}).map(([k, s]) => { const rel = (bd.model_reliability || {})[k];
        return `<div class="list-row small"><span class="grow">${esc(MODEL[k] || cap(k))}${rel ? ` <span class="tag" title="${esc(rel.note)}">${esc(rel.level)} reliability</span>` : ''}</span><div style="width:90px">${meter((s || 0) * 100)}</div><span class="score">${Math.round((s || 0) * 100)}</span></div>`; }).join('') +
      ((bd.corroborated_by || []).length ? `<div class="t-sub" style="margin-top:6px">Confirmed by: ${esc(bd.corroborated_by.map(k => MODEL[k] || k).join(', '))}</div>` : '') +
      ((v.completeness.missing_agents || []).length ? `<div class="t-sub" style="margin-top:6px">Did not answer: ${esc(v.completeness.missing_agents.join(', '))}</div>` : '') +
      (bd.fusion_note ? `<div class="t-sub" style="margin-top:8px">${esc(bd.fusion_note)}</div>` : '')
    : `<div class="small">Rule-based analyser${bd.engine_error ? ` only - the ML models could not run (${esc(String(bd.engine_error).slice(0, 140))})` : ' only (the ML models are not installed or switched off)'}.</div>`,
    {sub: bd.engine ? 'trained models and rules each give a verdict; the more severe one counts' : ''});
  // incident severity is computed by fixed rules (IncidentService._score): show every rule that applied
  const sevWhy = (cs, f) => {
    const CTX = {internet_exposed: 'internet-facing', business_critical: 'business-critical'};
    const rows = [`The tool rated the alert <b>${esc(f.base_alert_severity || 'unknown')}</b> - the starting point.`];
    if (f.deception_hit) rows.push('A decoy was touched (deception hit): <b>raised to critical</b> - decoys have no business use.');
    if (f.kev_exposure_boost) rows.push('A host in the case carries a vulnerability on the CISA known-exploited list: <b>one level up</b>.');
    if ((f.exposed_or_critical_host_with_kev || []).length) rows.push(`That host is ${esc(f.exposed_or_critical_host_with_kev.map(k => CTX[k] || k).join(' and '))}: <b>at least high</b>.`);
    const sig = [f.risky_signin && 'risky sign-in', f.mailbox_rule && 'suspicious mailbox rule', f.privileged_credential_access && 'privileged credential access',
      f.destination_reached && 'malicious destination reached'].filter(Boolean);
    if (sig.length) rows.push(`Signals found: ${esc(sig.join(', '))}.`);
    const dims = f.corroborating_dimensions || [];
    rows.push(`Corroborated in ${dims.length} area(s)${dims.length ? ` (${esc(dims.map(dimLabel).join(', '))})` : ''}${dims.length >= 3 ? ': three or more make it <b>at least high</b>' : ''}; confidence is 35 % + 10 % per area, at most 95 %.`);
    return `<h3 class="small strong" style="margin:16px 0 4px">Why ${esc(cs.severity)} - computed by fixed rules, the same evidence always gives the same result</h3>
      <ul class="small" style="margin:0;padding-left:18px">${rows.map(r => `<li>${r}</li>`).join('')}</ul>
      <div class="t-sub">Result: severity ${esc(cs.severity)}, confidence ${pct(cs.confidence)}.</div>`;
  };
  setMainG(__g, `<div class="page-head"><div>
      <div class="inline" style="margin-bottom:8px"><a href="#/cases" class="small" aria-label="Back to cases" title="Back to cases">${icon('back', '')}</a>${chip(c.severity)}${chip(c.verdict || 'pending', 'plain')}<span class="muted small">${esc(domLabel(c.domain))} · ${esc(cap(c.status))} · opened ${dt(c.created_at)}</span></div>
      <h1>${esc(c.title)}</h1><p>Confidence ${pct(c.confidence)} ·
        owner <b>${c.assignee ? esc(c.assignee) : 'unassigned'}</b>
        ${can('investigate') && c.assignee !== ME.id.toLowerCase() ? btn('Take case', 'assignCase', [id, 'me'], 'sm') : ''}
        ${can('investigate') && c.assignee && (c.assignee === ME.id.toLowerCase() || can('approve_high_impact')) ? btn('Unassign', 'assignCase', [id, ''], 'sm ghost') : ''}</p></div>
      <div class="actions"><a class="btn primary" href="#/story/${encodeURIComponent(id)}">${icon('intel')}Attack story</a>${btn('Investigation record', 'dl', [`/api/v1/cases/${encodeURIComponent(id)}/report`], '', 'download')}</div></div>
    ${wlCallout(v.watchlists)}
    ${un.length ? `<div class="callout"><b>Incomplete picture.</b>&nbsp;Unavailable sources: ${un.map(u => esc(u.source)).join(', ')}. Conclusions below exclude them.</div>` : ''}
    <div class="grid g-2">
      <div class="stack">
        ${card('Assessment', `<div class="prose">${esc(c.summary)}</div>${a.narration_pending ? '<div class="t-sub" style="margin-top:6px">The written explanation is being prepared; the verdict, evidence and recommendations below are final. Refresh in a moment.</div>' : ''}
          ${(a.facts || []).length ? `<h3 class="small strong" style="margin:16px 0 4px">Facts</h3>${a.facts.map(x => `<div class="fact small">${esc(x.text)} ${cite(x)}</div>`).join('')}` : ''}
          ${(a.inferences || []).length ? `<h3 class="small strong" style="margin:16px 0 4px">Inferences</h3>${a.inferences.map(x => `<div class="inf small">${esc(x.text)} ${cite(x)}</div>`).join('')}` : ''}
          ${c.domain === 'incident' && a.scoring ? sevWhy(c, a.scoring) : ''}
          ${(a.mitre || []).length ? `<h3 class="small strong" style="margin:16px 0 6px">MITRE ATT&amp;CK</h3>${a.mitre.map(m => `<span class="tag">${esc(m.technique)} ${esc(m.name || '')}</span>`).join('')}` : ''}`,
          {sub: 'hover a reference to see the evidence it cites; click it to jump there'})}
        ${analysisCard}
        ${card(`Recommended actions <span class="muted">(${acts.length})</span>`, table(['#', 'Action and rationale', 'Targets', 'Status', ''], acts.map(actRow), {empty: 'No actions recommended'}), {flush: true})}
        ${card('Evidence', Object.entries(v.evidence).map(([d, items]) => `<div class="small strong" style="margin:10px 0 2px;text-transform:capitalize">${esc(cap(d))}</div>` +
          items.map(i => `<div class="ev" data-ref="${esc(i.ref || '')}"><span class="ref">${esc(i.ref || '')}</span><div class="grow small"><span class="muted">${esc(i.source)}</span> · ${esc(i.summary)}
            ${i.type !== 'fact' ? chip('inference', 'plain') : ''} ${i.deep_link ? `<a target="_blank" rel="noopener noreferrer" href="${esc(safeUrl(i.deep_link))}">open in tool</a>` : ''}</div></div>`).join('')).join('') || empty('No evidence'))}
      </div>
      <div class="stack">
        ${(intel.entity_risk || []).length || (intel.insights || []).length ? card('Cross-domain context',
          (intel.entity_risk || []).map(r => `<div class="list-row"><span class="grow">${entLink(r.entity_id, r.name)}</span><div style="width:70px">${meter(r.score)}</div><span class="score">${Math.round(r.score)}</span></div>`).join('') +
          (intel.insights || []).map(i => `<div class="list-row" style="align-items:flex-start">${chip(i.severity)}<div class="grow small">${esc(i.title)}</div></div>`).join('')) : ''}
        ${card('Entities', v.entities.map(e => `<div class="list-row"><span class="tag">${esc(e.kind)}</span><div class="grow"><div class="t-title">${['asset', 'identity'].includes(e.kind) ? entLink(e.id, e.name) : esc(e.name)}</div>
          <div class="t-sub">${esc(e.role)} · seen by ${esc(e.seen_by.join(', ') || '–')}</div></div></div>`).join('') || empty('No entities'))}
        ${can('investigate') ? card('Analyst decision', `<div class="stack" style="gap:10px"><select id="dv" aria-label="Analyst verdict">${['true_positive', 'malicious', 'suspicious', 'false_positive', 'benign'].map(o => `<option value="${o}">${cap(o)}</option>`).join('')}</select>
          <textarea id="dr" rows="3" placeholder="Reasoning (used as feedback for tuning)"></textarea>${btn('Record decision', 'decide', [id], 'primary')}</div>
          ${v.dispositions.map(d => `<div class="list-row small"><span class="grow">${esc(d.analyst)}: <b>${esc(cap(d.verdict))}</b> - ${esc(d.reasoning)}</span><span class="muted">${dt(d.at)}</span></div>`).join('')}`) : ''}
        ${card(`Analyst notes <span class="muted">(${(v.notes || []).length})</span>`, (can('investigate') ? `<div class="stack" style="gap:8px;margin-bottom:10px">
          <textarea id="note-text" rows="3" maxlength="4000" aria-label="New note" placeholder="Add a note for the team (notes are kept, never edited)"></textarea>${btn('Add note', 'addNote', [id], 'primary')}</div>` : '') +
          ((v.notes || []).map(n => `<div class="list-row small" style="align-items:flex-start"><div class="grow"><div class="t-sub">${esc(n.author)} · ${dt(n.at)}</div><div style="white-space:pre-wrap">${esc(n.text)}</div></div></div>`).join('') || empty('No notes yet')))}
        ${card('Timeline', v.timeline.slice(-30).reverse().map(t => `<div class="tl-row"><div class="tl-meta"><span class="mono muted">${dt(t.ts)}</span><span class="tag">${esc(t.tool || '')}</span></div><div class="tl-title">${esc(t.title)}</div></div>`).join('') || empty('No events'))}
        ${card('Audit trail', `<details><summary>${v.audit.length} audited events</summary>${v.audit.map(x => `<div class="list-row small"><span class="mono muted">#${x.seq}</span><span class="grow">${esc(x.event)}</span><span class="muted">${esc(x.actor)}</span></div>`).join('')}</details>`)}
      </div>
    </div>`);
}
async function act(aid, verb, cid) {
  const r = await post(`/api/v1/actions/${aid}/${verb}`, {note: 'via console'});
  toast(verb === 'approve' && (r.result || {}).awaiting_second_approval && r.status === 'pending_approval' ? 'First approval recorded - a second lead must approve before it runs'
    : `Action ${verb === 'approve' ? `approved - ${cap(r.status || 'done')}` : verb === 'reject' ? 'rejected' : 'rolled back'}`); refreshStatus(); cid ? CaseDetail(cid) : Approvals(); }
async function assignCase(id, who) { await post(`/api/v1/cases/${id}/assign`, {assignee: who === 'me' ? ME.id : (who || null)}); toast(who ? 'Case assigned' : 'Case unassigned'); CaseDetail(id); }
async function addNote(id) { const t = $('#note-text').value.trim(); if (!t) { toast('Write a note first', true); return; } await post(`/api/v1/cases/${id}/notes`, {text: t}); toast('Note added'); CaseDetail(id); }
async function decide(id) { await post(`/api/v1/cases/${id}/disposition`, {verdict: $('#dv').value, reasoning: $('#dr').value}); toast('Decision recorded'); CaseDetail(id); }

// ================================================================= Search
async function Search(q) {
  const __g = GEN;
  q = (q || '').trim();
  const box = $('#global-q'); if (box) box.value = q;
  if (q.length < 2) { setMainG(__g, page('Search', 'Type at least two characters in the search box.', '', empty('Nothing to search for'))); return; }
  const r = await api('/api/v1/search?q=' + encodeURIComponent(q));
  const group = (title, rows, empty_) => card(`${title} <span class="muted">(${rows.length})</span>`, rows.join('') || empty(empty_));
  const sections = [
    group('Cases', r.cases.map(c => `<div class="list-row click" data-fn="goTo" data-args="${arg('#/cases/' + c.id)}">${chip(c.severity)}<div class="grow"><div class="t-title">${esc(c.title)}</div><div class="t-sub">${esc(domLabel(c.domain))} · ${esc(cap(c.status))}${c.assignee ? ' · ' + esc(c.assignee) : ''}</div></div></div>`), 'No matching cases'),
  ];
  if (r.entities) sections.push(group('People, hosts and indicators', r.entities.map(e => `<div class="list-row"><span class="tag">${esc(e.kind)}</span><div class="grow">${['asset', 'identity'].includes(e.kind) ? entLink(e.id, e.name) : esc(e.name)}</div></div>`), 'No matching people, hosts or indicators'));
  if (r.insights) sections.push(group('Correlated findings', r.insights.map(i => `<div class="list-row">${chip(i.severity)}<div class="grow small">${esc(i.title)}</div><span class="muted small">${esc(cap(i.status))}</span></div>`), 'No matching findings'));
  if (r.findings) sections.push(group('Vulnerabilities', r.findings.map(f => `<div class="list-row"><span class="tag">${esc(f.priority)}</span><div class="grow"><div class="t-title mono">${esc(f.cve)}</div><div class="t-sub">${esc(f.asset)} · ${esc(cap(f.status))}</div></div></div>`), 'No matching vulnerabilities'));
  setMainG(__g, page(`Search: “${esc(q)}”`, 'Matches in cases, identifiers from every connected tool, correlated findings and vulnerabilities - limited to what your role and data scope allow.', '',
    `<div class="grid g-2">${sections.join('')}</div>`));
}

// ================================================================= Entity 360
async function Entity(id) {
  const __g = GEN;
  const e = await api('/api/v1/entities/' + encodeURIComponent(id) + '/360');
  const r = e.risk;
  setMainG(__g, `<div class="page-head"><div class="ph-main"><div class="inline" style="margin-bottom:8px"><span class="tag">${esc(e.kind)}</span>${r && r.score > 0 ? chip(r.band) : chip('no risk signals', 'plain')}</div>
      <h1>${esc(e.name)}</h1><p>Seen by ${esc(e.seen_by.join(', ') || '–')}</p></div>
      ${r ? `<div class="ph-score"><div class="card kpi"><div class="label">Risk score</div><div class="value">${Math.round(r.score)}<span class="muted" style="font-size:14px">/100</span></div><div class="foot">${esc(r.dimensions.map(dimLabel).join(' · '))}</div></div></div>` : ''}</div>
    <div class="grid g-2">
      <div class="stack">
        ${card('Why this score', (r && r.factors.length) ? (r.points != null ? `<div class="small muted" style="margin-bottom:8px">Each signal adds risk points (below, fading with age). The points add up to <b>${nf(Math.round(r.points))}</b>; the score is 100 × (1 − e<sup>−points ÷ ${esc(r.points_scale)}</sup>) - every signal raises it, each by less as the total grows, so ${esc(r.points_scale)} points give 63 and it never passes 100.</div>` : '') + r.factors.map(f => `<div class="list-row" style="align-items:flex-start"><span class="score mono" style="min-width:42px">+${Math.round(f.decayed)}</span>
          <div class="grow"><div class="t-title">${esc(cap(f.signal))}</div><div class="t-sub">${esc(f.detail)}</div></div><span class="tag">${esc(f.source)}</span><span class="muted small">${dt(f.when)}</span></div>`).join('') : empty('No risk factors in the window'),
          {sub: 'weights decay with age', right: r && r.points != null ? `<span class="small muted" title="score = 100 × (1 − e^(−points ÷ ${esc(r.points_scale)})): each signal adds, each adds less as the total grows, and the score never passes 100">${nf(Math.round(r.points))} points → score ${Math.round(r.score)} <span class="mono">ⓘ</span></span>` : ''})}
        ${card('Timeline across tools', e.timeline.slice(-40).reverse().map(t => `<div class="tl-row"><div class="tl-meta"><span class="mono muted">${dt(t.ts)}</span><span class="tag">${esc(t.tool || '')}</span></div><div class="tl-title">${esc(t.title)}</div></div>`).join('') || empty('No events'))}
      </div>
      <div class="stack">
        ${card('Identifiers', `<dl class="kv">${Object.entries(e.keys).map(([k, v]) => `<dt>${esc(cap(k))}</dt><dd class="mono">${esc(v)}</dd>`).join('')}</dl>`)}
        ${card('Cases', e.cases.map(c => `<div class="list-row">${chip(c.severity)}<div class="grow small">${caseLink(c.id, c.title)}<div class="t-sub">${esc(domLabel(c.domain))} · ${esc(cap(c.status))}</div></div></div>`).join('') || empty('No cases'))}
        ${e.insights.length ? card('Insights', e.insights.map(i => `<div class="list-row">${chip(i.severity)}<span class="grow small">${esc(i.title)}</span></div>`).join('')) : ''}
        ${e.vulnerabilities.length ? card('Vulnerabilities', e.vulnerabilities.map(x => `<div class="list-row">${pchip(x.band)}<span class="grow mono small">${esc(x.cve)}</span><span class="small muted">${esc(cap(x.status))}</span></div>`).join('')) : ''}
        ${card('Related', Object.entries(e.related).map(([k, xs]) => `<div class="small strong" style="margin:8px 0 2px">${esc(cap(k))}</div>` +
          xs.slice(0, 15).map(x => `<div class="list-row small"><span class="grow">${k === 'indicator' ? esc(x.name) : entLink(x.id, x.name)}</span><span class="muted">${esc(x.rel)}</span></div>`).join('')).join('') || empty('Nothing related'))}
        ${card('Per-tool attributes', `<details><summary>${Object.keys(e.per_tool).length} tools</summary>${Object.entries(e.per_tool).map(([t, attrs]) => `<div class="small strong" style="margin:10px 0 4px">${esc(t)}</div><dl class="kv">${Object.entries(attrs).slice(0, 14).map(([k, v]) => `<dt>${esc(cap(k))}</dt><dd>${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</dd>`).join('')}</dl>`).join('')}</details>`)}
      </div>
    </div>`);
}

// ================================================================= Approvals
let APPROVAL_FILTER = 'all';
let APPROVAL_OFFSET = 0;
async function Approvals() {
  const __g = GEN;
  const scope = APPROVAL_FILTER === 'all' ? '' : APPROVAL_FILTER === 'mine' ? '&mine=true' : '&domain=' + encodeURIComponent(APPROVAL_FILTER);
  const [xs, sm] = await Promise.all([api('/api/v1/actions?status=recommended,pending_approval' + scope + (APPROVAL_OFFSET ? '&offset=' + APPROVAL_OFFSET : '')),
    api('/api/v1/actions/summary?status=recommended,pending_approval')]);
  const doms = Object.keys(sm.by_domain).sort();
  const count = f => f === 'all' ? sm.total : f === 'mine' ? (sm.mine || 0) : (sm.by_domain[f] || 0);
  const total = count(APPROVAL_FILTER);
  const types = Object.entries(sm.by_type || {}).slice(0, 8);
  setMainG(__g, page('Approvals', 'Actions the platform recommends. Nothing here runs until someone with the right role approves it; four-eyes actions need two different people.', '',
    `<div class="grid g-2">
      ${card('Waiting by domain', donut(sm.by_domain), {sub: `${nf(sm.total)} actions awaiting a decision`})}
      ${card('Waiting by action type', hbars(types.map(([t, n]) => ({label: t, values: {actions: n}})), ['actions'], {label: 'actions by type', empty: 'Nothing is waiting'}))}
    </div><div class="mt"></div>` +
    card(null, `<div style="padding:12px 14px;border-bottom:1px solid var(--border)"><div class="seg">${['all', 'mine', ...doms].map(f =>
      `<button class="${f === APPROVAL_FILTER ? 'on' : ''}" data-fn="approvalFilter" data-args="${arg(f)}"${f === 'mine' ? ' title="Actions on the cases you have taken"' : ''}>${esc(f === 'mine' ? 'My cases' : cap(f))} <span class="muted">${count(f)}</span></button>`).join('')}</div></div>` +
      table(['Action', 'Targets', 'Rationale', 'Policy', ''], xs.map(x => `<tr>
      <td class="nowrap"><div class="t-title mono">${esc(x.action_type)}</div><div class="t-sub">${esc(cap(x.domain))} · L${esc(x.level)}</div>${(x.result || {}).tuning_demoted ? `<div class="t-sub" title="${esc(x.result.tuning_demoted.why)}">Usually rejected here (rule #${esc(x.result.tuning_demoted.rule)})</div>` : ''}</td>
      <td class="small wrap">${actTargets(x)}</td><td class="small wrap">${esc(x.rationale)}${actOrigin(x)}</td>
      <td class="small muted">${(x.policy_reasons || []).slice(1).map(esc).join('<br>') || 'recommend (L2)'}${(x.result || {}).awaiting_second_approval && x.status === 'pending_approval' ? `<div class="t-sub" style="color:var(--high)">First approval by ${esc(x.approver)} - a second lead must approve</div>` : ''}</td>
      <td><div class="inline" style="flex-wrap:wrap;gap:6px">${decideButtons(x)}
        <button class="btn sm ghost" data-fn="actDetail" data-args="${arg(x.id)}" aria-expanded="false" aria-controls="ad-${esc(x.id)}">Why and what</button></div></td></tr>
      <tr class="adetail" id="ad-${esc(x.id)}" hidden><td colspan="5"><div class="adbox" aria-live="polite"></div></td></tr>`),
      {empty: APPROVAL_FILTER === 'mine' ? 'Nothing is waiting on the cases you have taken. Take a case from Cases to see its actions here.' : 'Nothing is waiting for approval.'}) +
      pager(APPROVAL_OFFSET, xs.length, total, 'approvalPage', 'actions'), {flush: true})));
}
// Approve / Reject only where this person's approval can count: a high-impact action needs a lead, and the first
// approver of a four-eyes action waits for someone else (the server refuses both anyway; the screen says so up front)
function decideButtons(x, ...back) {
  if (!['recommended', 'pending_approval'].includes(x.status) || !can('approve_action')) return '';
  const r = x.result || {}, reject = btn('Reject', 'act', [x.id, 'reject', ...back], 'sm');
  if (r.high_impact && !can('approve_high_impact')) return `<span class="small muted" title="High-impact action: a lead approves it">Needs a lead's approval</span>${reject}`;
  if (r.awaiting_second_approval && x.status === 'pending_approval' && String(x.approver || '').toLowerCase() === String(window.ME.id || '').toLowerCase())
    return `<span class="small muted">You approved first - a second lead must approve</span>`;
  return btn('Approve', 'act', [x.id, 'approve', ...back], 'sm primary') + reject;
}
// what an action was raised on: its case (severity and title) or, for a remediation ticket, its campaign
const actOrigin = x => x.case ? `<div class="t-sub origin">${chip(x.case.severity)} ${caseLink(x.case.id, x.case.title)}</div>`
  : x.campaign ? `<div class="t-sub origin">Remediation campaign ${go('#/vulnerabilities', x.campaign.cve || x.campaign.title)} · ${esc(cap(x.campaign.status))}</div>` : '';
// a ticket has no targets: the team it goes to is who it acts on
const actTargets = x => x.targets.length ? moreList(x.targets.map(t => esc(t.name || t.recipient || t.id)))
  : (x.params || {}).group ? `<span class="muted">team</span> ${esc(x.params.group)}` : '<span class="muted">-</span>';
// "Why and what": the evidence the action cites, what the tool will be asked to do and the impact - fetched on first open
async function actDetail(id) {
  const row = document.getElementById('ad-' + id);
  if (!row) return;
  const open = row.hidden;
  row.hidden = !open;
  const b = document.querySelector(`[aria-controls="ad-${CSS.escape(id)}"]`);
  if (b) b.setAttribute('aria-expanded', String(open));
  if (!open || row.dataset.loaded) return;
  const box = row.querySelector('.adbox');
  box.innerHTML = '<div class="small muted">Loading…</div>';
  const c = await api('/api/v1/actions/' + encodeURIComponent(id) + '/context');
  row.dataset.loaded = '1';
  box.innerHTML = actContext(c);
}
function actContext(c) {
  const a = c.action, p = a.params || {};
  const shown = new Set(['title', 'description', 'group', 'correlation_id']);
  const extra = Object.entries(p).filter(([k, v]) => !shown.has(k) && v !== null && v !== '' && typeof v !== 'object');
  const why = c.evidence.length ? c.evidence.map(e => `<div class="list-row small" style="align-items:flex-start"><span class="mono strong" style="min-width:34px">${esc(e.ref)}</span>
      <div class="grow">${esc(e.summary)}<div class="t-sub">${esc(e.source)}${e.observed_at ? ' · ' + dt(e.observed_at) : ''}${e.type === 'inference' ? ' · inference' : ''}</div></div></div>`).join('')
    : `<div class="small muted">${c.campaign ? `Raised by the remediation campaign for ${esc(c.campaign.cve || c.campaign.title)}: priority, owner and due date come from the scanner findings in the ticket.`
      : c.case ? 'This action cites no case evidence; see the case for the full picture.' : 'Raised outside a case from the findings named in the request below.'}</div>`;
  const targets = a.targets.map(t => `<div class="list-row small"><span class="grow" style="overflow-wrap:anywhere">${esc(t.name || t.recipient || t.value || t.id)}</span>
      ${t.criticality ? `<span class="muted">${esc(t.criticality)}</span>` : ''}${(t.tags || []).map(g => `<span class="tag">${esc(g)}</span>`).join('')}</div>`).join('');
  const impact = [c.destructive ? chip('destructive', 'high plain') : '', c.reversible ? chip('reversible', 'ok plain') : chip('not reversible', 'plain'),
    c.blast_radius ? `<span class="small">blast radius: ${esc(c.blast_radius)}</span>` : '', c.expected_impact ? `<span class="small">${esc(c.expected_impact)}</span>` : ''].filter(Boolean).join(' ');
  return `<div class="grid g-2 adgrid">
    <div><div class="small strong">Why</div>${actOrigin(c)}<div class="mt-s">${why}</div></div>
    <div><div class="small strong">What happens if approved</div>
      <div class="small" style="margin:4px 0">${esc(c.description || a.action_type)}${c.tool ? ` - via <b>${esc(c.tool)}</b>` : ''}</div>
      ${targets}${p.group ? `<div class="small">Sent to team <b>${esc(p.group)}</b>${p.priority ? ` · priority ${esc(p.priority)}` : ''}</div>` : ''}
      ${p.title || p.description ? `<div class="adpre" tabindex="0" role="region" aria-label="${esc(p.title || 'Description')}"><div class="strong">${esc(p.title || '')}</div>${esc(p.description || '')}</div>` : ''}
      ${extra.length ? `<dl class="kv small">${extra.map(([k, v]) => `<dt>${esc(cap(k))}</dt><dd>${esc(v)}</dd>`).join('')}</dl>` : ''}
      <div class="inline mt-s" style="flex-wrap:wrap;gap:6px">${impact}</div>
      ${(a.policy_reasons || []).map(r => `<div class="t-sub">${esc(r)}</div>`).join('')}
      ${c.precondition_failures.length ? `<div class="t-sub" style="color:var(--high)">Preconditions not met: ${esc(c.precondition_failures.join('; '))}</div>` : ''}
      <div class="t-sub mt-s">Recommended by ${esc(a.requested_by)} · ${dt(a.created_at)}</div></div></div>`;
}
function approvalFilter(f) { APPROVAL_FILTER = f; APPROVAL_OFFSET = 0; Approvals(); }
function approvalPage(o) { APPROVAL_OFFSET = Math.max(0, Number(o) || 0); Approvals(); }

// ================================================================= Phishing
async function Phishing() {
  const __g = GEN;
  const m = await api('/api/v1/phishing/metrics');
  const clickers = Object.entries(m.clickers || {}).sort((a, b) => b[1] - a[1]);
  setMainG(__g, page('Phishing', 'User-reported email: analysis, campaign scope, who clicked, endpoint and identity impact, gated remediation.',
    (can('investigate') ? btn('Pull reporting mailbox', 'runPh', [], '', 'refresh') : '') + go('#/suppliers', 'Supplier risk', 'btn'),
    `<div class="grid g-kpi">${kpi('Reported', nf(m.reported))}${kpi('Auto-closed', nf(m.auto_closed), `${nf(m.sampled_for_qa)} sampled for QA`)}
      ${kpi('Campaigns', nf(m.campaigns))}${kpi('Repeat clickers', nf((m.repeat_clickers || []).length), '', (m.repeat_clickers || []).length > 0)}
      ${kpi('Time to containment', m.time_to_containment_minutes && m.time_to_containment_minutes.median != null ? Math.round(m.time_to_containment_minutes.median) + ' min' : '–', m.time_to_containment_minutes && m.time_to_containment_minutes.median != null ? 'median, report to first containment' : 'no containment executed yet')}</div>
    <div class="grid g-3 mt">
      ${card('Verdict mix', donut(m.verdict_mix, {malicious: 'var(--c-critical)', suspicious: 'var(--c-high)', spam: 'var(--c-medium)', safe: 'var(--c-low)'}))}
      ${card('Users who clicked', hbars(clickers.slice(0, 8).map(([u, n]) => ({label: u, values: {clicks: n}})), ['clicks'],
        {label: 'clicks per user', empty: 'No clicks recorded'}), {sub: (m.repeat_clickers || []).length ? `${(m.repeat_clickers || []).length} clicked more than one campaign` : 'campaigns clicked per user'})}
      ${can('investigate') ? card('Analyse a message', `<div class="stack" style="gap:10px"><input type="file" id="eml" aria-label="Email file to analyse (.eml)" accept=".eml,message/rfc822" class="input" style="padding:5px">
        ${btn('Analyse', 'upload', [], 'primary')}<div class="small muted">The original is stored encrypted; the verdict, evidence and recommended actions open as a case.</div></div>`) : ''}
    </div>
    <div class="grid g-2 mt">
      ${card('Most active reporters', hbars((m.top_reporters || []).map(([u, n]) => ({label: u, values: {reports: n}})), ['reports'],
        {label: 'reports per person', empty: 'No reports yet'}), {sub: 'people who report suspicious e-mail - worth recognising'})}
      ${card('How reports were handled', hbars([{label: 'Closed automatically (QA-sampled)', values: {safe: m.auto_closed || 0}},
        {label: 'Analysed by the platform', values: {reports: Math.max(0, (m.reported || 0) - (m.auto_closed || 0))}},
        {label: 'Part of a campaign', values: {suspicious: m.campaigns || 0}}], ['safe', 'reports', 'suspicious'], {label: 'report handling'}))}
    </div>`));
}
async function upload() {
  const f = $('#eml').files[0]; if (!f) { toast('Choose an .eml file first', true); return; }
  const fd = new FormData(); fd.append('file', f);
  const r = await fetch('/api/v1/phishing/submit', {method: 'POST', headers: {Authorization: 'Bearer ' + TOKEN}, body: fd});
  if (!r.ok) { toast((await r.text()).slice(0, 200), true); return; }
  const v = await r.json(); toast('Analysis complete'); location.hash = '#/cases/' + (v.case ? v.case.id : v.case_id);
}

async function Suppliers() {
  const __g = GEN;
  const r = await api('/api/v1/phishing/suppliers?days=90');
  const st = {ok: 'ok', watch: 'medium', at_risk: 'high', critical: 'critical'};
  setMainG(__g, page('Supplier risk', `Vendor email compromise, impersonation and payment-diversion signals for ${r.configured} key suppliers over ${r.window_days} days. Suppliers are configured in <code>config/suppliers.yaml</code>.`, '',
    `<div class="stack">${Object.entries(r.suppliers).map(([n, v]) => card(`${esc(n)}`, v.findings.map(f => `<div class="list-row" style="align-items:flex-start">${chip(f.severity)}
        <div class="grow"><div class="t-title">${esc(cap(f.type.replace('supplier_', '')))}</div><div class="t-sub">${esc(f.detail)}</div><div class="t-sub">${esc(f.sender)} · ${caseLink(f.case_id, 'open case')}</div></div></div>`).join('') || `<span class="muted small">No findings. ${nf(v.messages || 0)} message(s) analysed.</span>`,
      {sub: `${esc(v.domains.join(', '))} · criticality ${esc(v.criticality)}`, right: `<span class="chip ${st[v.status]}">${esc(cap(v.status))}</span>`})).join('')}</div>`));
}

// ================================================================= Vulnerabilities
// a list a person can take in at real-tenant volume: the count, the first few, how many more (the rest on hover)
const names = (xs, n = 6) => !xs || !xs.length ? 'none' : `<b>${nf(xs.length)}</b> · ${moreList(xs.map(esc), n, ', ', k => `and ${nf(k)} more`)}`;
async function Vulnerabilities(id) {
  if (id) return VulnDetail(id);
  const __g = GEN;
  const [m, f, cov] = await Promise.all([api('/api/v1/vm/metrics'), api('/api/v1/vm/findings'), api('/api/v1/vm/coverage')]);
  const acts = (can('investigate') ? btn('Refresh from scanners', 'vmRefresh', [], '', 'refresh') + btn('Sync tickets', 'ticketSync', [], '') : '') + go('#/cloud', 'Cloud posture', 'btn');
  setMainG(__g, page('Vulnerabilities', 'Rapid7, CrowdStrike, Wiz and Defender findings resolved to one record per asset and CVE, prioritised on exploitability and exposure.', acts,
    `<div class="grid g-kpi">${kpi('Open findings', nf(m.open))}${kpi('CISA KEV', nf(m.kev_open), 'known exploited', m.kev_open > 0)}
      ${kpi('Internet-exposed', nf(m.internet_exposed_open))}${kpi('Past SLA', nf(m.sla_breached), '', m.sla_breached > 0)}${kpi('Asset match rate', pct(m.asset_match_rate, 1), 'across scanners')}</div>
    <div class="grid g-3 mt">
      ${card('Open by priority', donut(m.by_priority, CHART_COLOR), {sub: 'exploitability, exposure, criticality'})}
      ${card('Open findings by team', hbars(Object.entries(m.per_team || {}).filter(([, v]) => v.open).sort((a, b) => b[1].open - a[1].open)
        .map(([t, v]) => ({label: t, values: {'past SLA': v.sla_breached || 0, 'within SLA': (v.open || 0) - (v.sla_breached || 0)}})), ['past SLA', 'within SLA'],
        {label: 'open findings by team', empty: 'No open findings'}))}
      ${card('Age of open findings', columns(['0-7', '8-30', '31-90', '90+'].map((k, i) => ({label: k + ' d', value: (m.ageing || {})[k] || 0,
        color: ['var(--c-low)', 'var(--c-medium)', 'var(--c-high)', 'var(--c-critical)'][i]})), {label: 'open findings by age'}), {sub: 'days since first seen'})}
    </div>
    <div class="grid g-2 mt">
      ${card('Ask about exposure', `<div class="inline"><input class="input" style="flex:1;min-width:260px" id="vq" data-enter="vmAsk" placeholder="e.g. which internet-facing hosts have KEV vulnerabilities?">${btn('Query', 'vmAsk', [], 'primary')}</div><div id="vqa"></div>`)}
      ${card('Coverage gaps', `<dl class="kv"><dt>No EDR</dt><dd>${names(cov.missing_edr)}</dd><dt>Not in CMDB</dt><dd>${names(cov.not_in_cmdb)}</dd><dt>Resolution queue</dt><dd>${nf(cov.unresolved_queue)}</dd></dl>`)}
    </div>
    <div class="mt">${card(`Findings <span class="muted">(${f.length})</span>`, table(['Priority', 'CVE', 'Asset', 'Owner', 'SLA due', 'Seen by', 'Status', ''], f.map(x => `<tr>
      <td>${pchip(x.priority)}</td><td class="mono"><a href="#/vulnerabilities/${encodeURIComponent(x.id)}" title="Details: CVE, priority, scanners, fix">${esc(x.cve)}</a></td>
      <td><div class="t-title">${x.asset_id ? entLink(x.asset_id, x.asset) : esc(x.asset)}</div>${x.internet_exposed ? '<div class="t-sub">internet-exposed</div>' : ''}</td>
      <td class="small">${esc(x.team || 'unknown')}</td><td class="mono small">${day(x.sla_due)}</td><td class="small muted">${esc(Object.keys(x.sources).join(', '))}</td><td>${esc(cap(x.status))}</td>
      <td>${x.campaign_id ? '<span class="muted small">In campaign</span>' : can('request_action') ? btn('Start campaign', 'campaign', [x.cve], 'sm') : ''}</td></tr>`), {empty: 'No findings - refresh from scanners.'}), {flush: true})}</div>`));
}
async function vmRefresh() { toast('Refreshing from scanners…'); await post('/api/v1/vm/refresh'); toast('Vulnerability data refreshed'); Vulnerabilities(); }
async function ticketSync() { const r = await post('/api/v1/vm/tickets/sync'); toast(`Tickets checked ${r.checked} · verified ${r.verified} · false closures ${r.false_closures}`); }
async function campaign(cve) { const r = await post('/api/v1/vm/campaigns', {cve, notify_via: 'ticket'}); toast(`Campaign created for ${cve}; notifications await approval`); Vulnerabilities(...route().params); return r; }
// how each input moved the priority score (the components are computed by the platform and add up to the score)
const PRIORITY_INPUTS = [['cvss_component', 'CVSS base score', f => f.cvss], ['epss_component', 'Exploit likelihood (EPSS)', f => f.epss != null ? pct(f.epss, 1) : null],
  ['kev_component', 'Known exploited (CISA KEV)', f => f.kev ? 'yes' : 'no'], ['exposure_component', 'Internet-exposed', f => f.internet_exposed ? 'yes' : 'no'],
  ['criticality_component', 'Asset criticality', f => f.asset_criticality], ['ransomware_component', 'Used in ransomware', f => f.ransomware_use ? 'yes' : 'no']];
// the official pages behind the figures: NVD (description, CVSS), CISA's KEV catalogue, FIRST's EPSS score -
// built from a well-formed CVE id only
const cveSources = (cve, i) => {
  if (!/^CVE-\d{4}-\d{4,7}$/.test(cve || '')) return '';
  const a = (href, label) => `<a target="_blank" rel="noopener noreferrer" href="${esc(href)}">${esc(label)}</a>`;
  return `<div class="small strong mt-s">Sources</div><div class="inline small" style="flex-wrap:wrap;gap:6px 14px">
    ${a(`https://nvd.nist.gov/vuln/detail/${cve}`, 'NVD record (description, CVSS)')}
    ${i.kev ? a(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${cve}`, 'CISA KEV catalogue') : ''}
    ${a(`https://api.first.org/data/v1/epss?cve=${cve}`, 'FIRST EPSS score')}
    ${a(`https://www.cve.org/CVERecord?id=${cve}`, 'CVE.org record')}</div>`;
};
async function VulnDetail(id) {
  const __g = GEN;
  const f = await api('/api/v1/vm/findings/' + encodeURIComponent(id));
  const i = f.intel || {}, fx = f.factors || {};
  const overdue = f.sla_due && f.status !== 'closed' && new Date(f.sla_due) < new Date();
  const inputs = PRIORITY_INPUTS.filter(([k]) => fx[k] != null).map(([k, label, v]) => `<tr><td>${esc(label)}</td><td class="mono">${esc(v(fx) ?? '–')}</td><td class="num mono">+${esc(Number(fx[k]).toFixed(3))}</td></tr>`);
  const others = Object.entries(fx).filter(([k, v]) => k.endsWith('_component') && !PRIORITY_INPUTS.some(([p]) => p === k) && v != null)
    .map(([k, v]) => `<tr><td>${esc(cap(k.replace(/_component$/, '').replace(/_/g, ' ')))}</td><td></td><td class="num mono">+${esc(Number(v).toFixed(3))}</td></tr>`);
  const seen = Object.entries(f.sources || {}).map(([t, d]) => `<tr><td><span class="tag">${esc(t)}</span></td><td>${esc(cap(d.status || '–'))}</td>
    <td class="mono small">${dt(d.last_seen)}</td><td class="mono small">${esc(d.cvss ?? '–')}</td><td class="small">${esc(d.product || '–')}${d.tool_exception ? '<div class="t-sub">exception held in the tool</div>' : ''}</td>
    <td>${d.deep_link ? `<a target="_blank" rel="noopener noreferrer" href="${esc(safeUrl(d.deep_link))}">open in tool</a>` : ''}</td></tr>`);
  const acts = f.campaign ? '' : can('request_action') && f.status !== 'closed' ? btn('Start campaign', 'campaign', [f.cve], 'primary') : '';
  setMainG(__g, `<div class="page-head"><div class="ph-main"><div class="inline" style="margin-bottom:8px">${pchip(f.priority)}${i.kev ? chip('known exploited', 'critical') : ''}${f.internet_exposed ? chip('internet-exposed', 'high plain') : ''}<span class="tag">${esc(cap(f.status))}</span></div>
      <h1 class="mono">${esc(f.cve)}</h1><p>${esc(f.title || f.product || '')}${f.title && f.product ? ' · ' + esc(f.product) : ''} on ${f.asset_id ? entLink(f.asset_id, f.asset) : esc(f.asset)}</p></div>
      ${acts ? `<div class="actions">${acts}</div>` : ''}</div>
    <div class="grid g-kpi">${kpi('Priority score', Number(f.score).toFixed(3), esc(f.priority) + ' · computed below')}${kpi('CVSS', i.cvss ?? '–', esc(cap(i.severity || '')))}
      ${kpi('Exploit likelihood', i.epss != null ? pct(i.epss, 1) : '–', i.epss_percentile != null ? 'EPSS, ' + pct(i.epss_percentile, 0) + ' percentile' : 'EPSS')}
      ${kpi('CISA KEV', i.kev ? 'Listed' : 'Not listed', i.kev ? `added ${esc(i.kev_date_added || '–')}${i.kev_due ? ' · federal due ' + esc(i.kev_due) : ''}` : '', !!i.kev)}
      ${kpi('SLA due', day(f.sla_due), overdue ? 'past due' : f.sla_due ? 'open' : '', overdue)}</div>
    <div class="grid g-2 mt"><div class="stack">
      ${card('About this vulnerability', `<div class="prose">${esc(i.description || 'No description from NVD yet.')}</div>${i.ransomware_use ? '<div class="t-sub" style="color:var(--high);margin-top:6px">Known to be used in ransomware campaigns (CISA KEV).</div>' : ''}
        ${cveSources(f.cve, i)}
        ${(i.exploit_refs || []).length ? `<div class="small strong mt-s">Public exploit references <span class="muted" style="font-weight:400">(links NVD tags “Exploit”)</span></div>${moreList(i.exploit_refs.map(u => `<a target="_blank" rel="noopener noreferrer" style="overflow-wrap:anywhere" href="${esc(safeUrl(u))}">${esc(u)}</a>`), 3)}` : ''}`,
        {sub: i.fetched_at ? 'NVD, EPSS and CISA KEV · fetched ' + dt(i.fetched_at) : 'NVD, EPSS and CISA KEV'})}
      ${card('Why this priority', table(['Input', 'Value', 'Adds'], [...inputs, ...others, `<tr><td class="strong">Priority score</td><td>${pchip(f.priority)}</td><td class="num mono strong">${esc(Number(f.score).toFixed(3))}</td></tr>`]), {flush: true, sub: 'computed by the platform, not the model'})}
      ${card('Seen by', table(['Scanner', 'Status', 'Last seen', 'CVSS', 'Product', ''], seen, {empty: 'No scanner record'}), {flush: true, sub: 'one finding, consolidated from every tool that reports it'})}
    </div><div class="stack">
      ${card('Fix', `<div class="prose">${esc(f.remediation || 'No fix published by the scanners yet - apply the vendor fix or upgrade.')}</div>
        <div class="t-sub mt-s">${f.campaign ? `In remediation campaign “${esc(f.campaign.title)}” · ${esc(cap(f.campaign.status))}${f.campaign.target_date ? ' · target ' + day(f.campaign.target_date) : ''}` : 'Not in a remediation campaign yet.'}</div>`)}
      ${card('Ownership', `<dl class="kv"><dt>Owner</dt><dd>${esc(f.owner || 'unknown')}</dd><dt>Team</dt><dd>${esc(f.team || 'unknown')}</dd><dt>Environment</dt><dd>${esc(f.environment || '–')}</dd>
        <dt>Criticality</dt><dd>${esc(f.criticality || '–')}</dd><dt>Location</dt><dd>${esc(f.location || '–')}</dd></dl>`)}
      ${card('History', `<dl class="kv"><dt>First seen</dt><dd>${dt(f.first_seen)}</dd><dt>Last seen</dt><dd>${dt(f.last_seen)}</dd><dt>Reopened</dt><dd>${nf(f.reopened_count)} time(s)</dd>${f.closed_at ? `<dt>Closed</dt><dd>${dt(f.closed_at)}</dd>` : ''}</dl>
        ${f.validations.length ? `<div class="small strong mt-s">Fix validations</div>` + f.validations.map(v => `<div class="list-row small"><span class="grow">${esc(cap(v.result))}${v.false_closure ? ' - <b>false closure</b> (ticket closed, scanners still see it)' : ''}</span><span class="muted">${dt(v.checked_at)}</span></div>`).join('') : ''}
        ${f.exceptions.length ? `<div class="small strong mt-s">Exceptions</div>` + f.exceptions.map(e => `<div class="list-row small"><span class="grow">${esc(cap(e.status))}: ${esc(e.justification)}<div class="t-sub">${esc(e.requested_by)}${e.approver ? ' · approved by ' + esc(e.approver) : ''} · until ${day(e.expires_at)}</div></span></div>`).join('') : ''}`)}
      ${card(`Same CVE on other assets <span class="muted">(${f.other_assets.length})</span>`, f.other_assets.map(o => `<div class="list-row">${pchip(o.priority)}<span class="grow"><a href="#/vulnerabilities/${encodeURIComponent(o.id)}">${esc(o.asset)}</a><div class="t-sub">${esc(o.team || 'unknown team')}</div></span><span class="small muted">${esc(cap(o.status))}</span></div>`).join('') || empty('Only this asset'))}
    </div></div>`);
}
async function vmAsk() {
  const q = $('#vq').value.trim(); if (!q) return;
  const r = await post('/api/v1/vm/query', {question: q});
  $('#vqa').innerHTML = `<div class="divider"></div><div>${esc(r.answer)}</div><div class="small muted mt">Filter used: <code>${esc(JSON.stringify(r.generated_filter))}</code></div>
    <div class="mt">${table(['CVE', 'Asset', 'Priority', 'Owner'], r.records.slice(0, 20).map(x => `<tr><td class="mono">${esc(x.cve)}</td><td>${esc(x.asset)}</td><td>${pchip(x.priority)}</td><td class="small">${esc(x.team || '')}</td></tr>`), {empty: 'No matching records'})}</div>`;
}

async function Cloud() {
  const __g = GEN;
  const [r, own] = await Promise.all([api('/api/v1/vm/misconfigurations'), api('/api/v1/ownership')]), m = r.metrics;
  setMainG(__g, page('Cloud posture', 'Wiz misconfigurations run through the remediation lifecycle: owner, SLA, ticket, and closure validated against Wiz.',
    can('request_action') ? btn('Route to owners', 'misRoute', [], 'primary') : '',
    `<div class="grid g-kpi">${kpi('Open', nf(m.open))}${kpi('Past SLA', nf(m.overdue), '', m.overdue > 0)}${kpi('False closures', nf(m.false_closures), 'fix claimed, Wiz still reports it', m.false_closures > 0)}
      ${kpi('Teams involved', nf(Object.keys(m.by_team).length))}</div>
    <div class="grid g-2 mt">
      ${card('Open by severity', donut(r.items.reduce((a, x) => (a[x.severity] = (a[x.severity] || 0) + 1, a), {})))}
      ${card('Open by owner', hbars(Object.entries(r.items.reduce((a, x) => { const k = x.owner || 'unassigned'; a[k] = a[k] || {overdue: 0, 'on time': 0};
          a[k][x.sla_due && new Date(x.sla_due) < new Date() ? 'overdue' : 'on time'] += 1; return a; }, {})).map(([k, v]) => ({label: k, values: v})),
        ['overdue', 'on time'], {label: 'misconfigurations by owner', empty: 'No open misconfiguration'}))}
    </div>
    <div class="mt">${card('Misconfigurations', table(['Severity', 'Rule', 'Resource', 'Owner', 'Status', 'SLA due', ''], r.items.map(x => `<tr>
      <td>${chip(x.severity)}</td><td class="small">${esc(x.rule)}</td><td><div class="t-title">${esc(x.resource)}</div><div class="t-sub">${esc(x.resource_type)} · ${esc(x.cloud)} ${esc(x.subscription)}</div></td>
      <td class="small">${esc(x.platform_team || 'Unknown owner')}</td><td class="nowrap">${esc(cap(x.status))}${x.reopened ? ` ${chip('reopened ' + x.reopened, 'high plain')}` : ''}</td>
      <td class="mono small nowrap" style="${x.overdue ? 'color:var(--crit)' : ''}">${day(x.sla_due)}</td>
      <td><div class="inline">${can('investigate') ? btn('Mark fixed', 'misVerb', [x.id, 'fixed'], 'sm') + btn('Validate', 'misVerb', [x.id, 'validate'], 'sm') : ''}</div></td></tr>`), {empty: 'No misconfigurations'}), {flush: true})}</div>
    <div class="mt">${ownershipCard(own, r.items.filter(x => !x.platform_team).length)}</div>`));
}
function ownershipCard(o, unowned) {
  const manage = can('manage_ownership'), SHOW = 200;
  const head = o.count ? `Version ${nf(o.version)} · ${nf(o.count)} row(s) from ${esc(o.filename || 'an upload')} · by ${esc(o.set_by)} on ${day(o.set_at)}${o.note ? ` - ${esc(o.note)}` : ''}`
    : 'No mapping uploaded - owners come only from the CMDB connectors.';
  const rows = table(['Resource / host', 'Subscription / account', 'Cloud · type', 'Team', 'Owner', 'Env · criticality'], o.rows.slice(0, SHOW).map(x => `<tr>
      <td class="mono small" style="overflow-wrap:anywhere;max-width:240px">${esc(x.name || '-')}</td><td class="mono small" style="overflow-wrap:anywhere;max-width:200px">${esc(x.subscription || '-')}</td>
      <td class="small">${esc([x.cloud, x.resource_type].filter(Boolean).join(' · ') || 'any')}</td><td class="small strong">${esc(x.team)}</td>
      <td class="small">${esc(x.owner || '')}</td><td class="small">${esc([x.environment, x.criticality].filter(Boolean).join(' · '))}</td></tr>`), {empty: 'No rows.'})
    + (o.count > SHOW ? `<div class="t-sub" style="padding:8px 16px">The first ${nf(SHOW)} of ${nf(o.count)} are shown - export the mapping for all of them.</div>` : '');
  const form = manage ? `<div class="stack" style="gap:10px;padding:12px 16px">
      <input type="file" id="own-file" class="input" style="padding:5px" aria-label="Excel or CSV ownership file" accept=".xlsx,.csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,text/csv">
      <input class="input" id="own-note" maxlength="500" aria-label="Why" placeholder="Why (kept in the audit log)">
      <div class="inline" style="gap:8px">${btn('Preview', 'ownUpload', [true], '')}${btn('Upload and apply', 'ownUpload', [false], 'primary')}${o.count ? btn('Clear the mapping', 'ownClear', [], 'ghost') : ''}</div>
      <div class="t-sub">Excel (.xlsx - every sheet) or CSV, up to ${nf(o.max_rows)} rows; an upload replaces the mapping (the history is kept). A header row names the columns:
        <b>Resource</b> / <b>Hostname</b> (wildcards <span class="mono">*</span> <span class="mono">?</span> allowed) and/or <b>Subscription</b> / <b>Account</b> / <b>Project</b>, the <b>Team</b> (required),
        and optionally <b>Owner</b>, <b>Environment</b>, <b>Criticality</b> (critical, high, medium, low), <b>Cloud</b> and <b>Resource type</b> to narrow a row.
        An exact name beats a pattern, a pattern beats a subscription. It fills the gaps the CMDB leaves and never overrides it.</div>
      <div id="own-out"></div></div>` : '';
  return card(`Ownership mapping <span class="muted">(${nf(o.count)})</span>`,
    `<div class="small muted" style="padding:12px 16px 4px">${head}${unowned ? ` · <b>${nf(unowned)}</b> open misconfiguration(s) have no owner` : ''}</div>${form}${rows}`,
    {flush: true, sub: 'which team owns which cloud resources and hosts - for what the CMDB does not hold (Wiz resources)',
     right: btn('Export CSV', 'dl', ['/api/v1/ownership/export'], 'sm', 'download')});
}
async function ownUpload(dry) {
  const f = ($('#own-file') || {}).files?.[0];
  if (!f) { toast('Choose an Excel or CSV file first', true); return; }
  if (f.size > 5e6) { toast('The file is larger than 5 MB - split it', true); return; }
  if (!dry && !confirm(`Replace the ownership mapping with ${f.name}? The previous version stays in the history.`)) return;
  const bytes = new Uint8Array(await f.arrayBuffer()); let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  const r = await post('/api/v1/ownership/upload', {content_b64: btoa(bin), filename: f.name, note: $('#own-note').value.trim(), dry_run: !!dry});
  const c = r.coverage || {};
  const html = `<div class="callout ${r.problem_count ? '' : 'info'}"><div><b>${dry ? 'Preview - nothing has changed yet' : 'Uploaded and applied'}.</b>
      ${nf(r.rows)} row(s) for ${nf(Object.keys(r.by_team).length)} team(s): ${nf(r.added)} new, ${nf(r.removed)} no longer in the file.
      ${c.misconfigurations_without_owner != null ? `It gives an owner to ${nf(c.misconfigurations_covered)} of ${nf(c.misconfigurations_without_owner)} unowned misconfiguration(s) and ${nf(c.findings_covered)} of ${nf(c.findings_without_owner)} unowned finding(s).` : ''}
      ${(c.still_without_owner || []).length ? `<div class="small mt">Still without an owner: <span class="mono">${c.still_without_owner.map(esc).join(', ')}</span></div>` : ''}
      ${r.problem_count ? `<div class="small strong mt">${nf(r.problem_count)} row(s) cannot be used:</div><ul class="small" style="margin:4px 0;padding-left:18px">${r.problems.slice(0, 50).map(p => `<li>${esc(p.where || '')}: <span class="mono">${esc(p.value)}</span> - ${esc(p.problem)}</li>`).join('')}</ul>` : ''}</div></div>`;
  if (!dry) { toast('Ownership mapping updated - owners re-applied'); await Cloud(); }
  const out = $('#own-out'); if (out) out.innerHTML = html;
}
async function ownClear() {
  const why = prompt('Clear the ownership mapping? Owners then come only from the CMDB. Why?');
  if (why === null) return;
  await post('/api/v1/ownership/clear', {reason: why});
  toast('Ownership mapping cleared'); Cloud();
}
async function misRoute() { const r = await post('/api/v1/vm/misconfigurations/route'); toast(Object.keys(r.routed).length ? `Routed to ${Object.keys(r.routed).join(', ')} - tickets await approval` : 'Nothing new to route'); Cloud(); }
async function misVerb(id, verb) { const r = await post(`/api/v1/vm/misconfigurations/${id}/${verb}`); toast(r.result ? `Validation: ${cap(r.result)}${r.false_closure ? ' (false closure - reopened)' : ''}` : `Marked ${cap(r.status)}`); Cloud(); }

// ================================================================= Coverage & Shadow IT
async function Coverage() {
  const __g = GEN;
  const c = await api('/api/v1/dashboard/attack-coverage'), s = c.summary;
  setMainG(__g, page('ATT&CK coverage', `What the enabled tools can detect, and what has actually fired. Tools: ${esc(c.enabled_detection_tools.join(', '))}.`, '',
    `<div class="grid g-kpi">${kpi('Weighted coverage', s.weighted_coverage_pct + '%', `${s.covered} of ${s.techniques} techniques`)}${kpi('Priority blind spots', nf(s.priority_blind_spots), 'no enabled tool detects these', s.priority_blind_spots > 0)}
      ${kpi('Single-source', nf(s.single_source_priority), 'one tool down = blind')}${kpi('Firing', nf(s.firing), 'observed in alerts and cases')}</div>
    <div class="mt">${card('Matrix', `<div class="legend" style="margin:0 0 12px"><span><i style="background:var(--low-bd)"></i>Full</span><span><i style="background:var(--med-bd)"></i>Partial</span><span><i style="background:var(--crit-bd)"></i>Priority blind spot</span><span>● times observed · hover for tools</span></div>
      <div class="matrix">${c.tactics.map(t => `<div class="tactic"><div class="col-h">${esc(t.name)}<small>${t.coverage_pct}%</small></div>
        ${t.techniques.map(x => `<div class="tech ${x.coverage === 'full' ? 'full' : x.coverage === 'partial' ? 'partial' : x.priority ? 'blind' : ''}" title="${esc(`${x.technique} ${x.name}\nDetected by: ${Object.entries(x.detected_by).map(([k, v]) => k + ' (' + v + ')').join(', ') || 'nothing enabled'}\nObserved: ${x.observed}`)}">
          ${x.observed ? `<span class="fired">●${x.observed}</span>` : ''}<b>${esc(x.technique)}</b>${esc(x.name)}</div>`).join('')}</div>`).join('')}</div>`)}</div>
    ${c.priority_blind_spots.length ? `<div class="mt">${card('Blind spots to close', c.priority_blind_spots.map(b => `<div class="list-row"><span class="tag">${esc(b.technique)}</span><span class="grow">${esc(b.name)}</span></div>`).join(''))}</div>` : ''}`));
}

async function ShadowIt() {
  const __g = GEN;
  const r = await api('/api/v1/dashboard/shadow-it?since=-7days');
  if (!r.available) { setMainG(__g, page('Shadow IT', esc(r.reason), '', '')); return; }
  const s = r.summary;
  setMainG(__g, page('Shadow IT', `Unsanctioned services and risky destinations from Umbrella DNS activity over the last ${esc(String(r.window).replace(/^-/, '').replace('days', ' days').replace('hours', ' hours'))}. Sanctioned services live in <code>config/sanctioned_services.yaml</code>; rows are aggregated, not stored.`, '',
    `<div class="grid g-kpi">${kpi('Unsanctioned services', nf(s.unsanctioned_services))}${kpi('High-risk services', nf(s.high_risk_services), '', s.high_risk_services > 0)}
      ${kpi('Users involved', nf(s.users_on_unsanctioned_services))}${kpi('Risky sites reached', nf(s.risky_destinations_reached), '', s.risky_destinations_reached > 0)}</div>
    <div class="grid g-2 mt">
      ${card('Unsanctioned services', table(['Service', 'Categories', 'Risk', {h: 'Users', num: 1}, {h: 'Requests', num: 1}, {h: 'Blocked', num: 1}], r.unsanctioned_services.map(x => `<tr>
        <td class="t-title">${esc(x.service)}</td><td class="small muted">${esc(x.categories.join(', '))}</td><td>${chip(x.risk)}</td><td class="num" title="${esc(x.user_list.join(', '))}">${x.users}</td><td class="num">${x.requests}</td><td class="num">${x.blocked}</td></tr>`)), {flush: true})}
      ${card('By category', Object.entries(r.by_category).map(([k, v]) => `<div class="list-row"><span class="grow">${esc(cap(k).replace(/\bai\b/i, 'AI').replace(/\bvpn\b/i, 'VPN'))}</span><span class="score">${v}</span></div>`).join('') || empty('None'), {sub: 'DNS requests'})}
    </div>
    <div class="mt">${card('Risky destinations', table(['Domain', 'Categories', 'Outcome', 'Users', 'Hosts'], r.risky_destinations.map(x => `<tr><td class="mono small">${esc(x.domain)}</td><td class="small">${esc(x.categories.join(', '))}</td>
      <td>${x.status === 'reached' ? status('critical', 'Reached') : status('ok', 'Blocked')}</td><td class="small">${esc(x.users.join(', '))}</td><td class="small">${esc(x.hosts.join(', '))}</td></tr>`)), {flush: true})}</div>`));
}

// ================================================================= Integrations
const CAP_STATE = {ok: ['ok', 'Working'], off: ['info', 'Off by setting'], not_installed: ['info', 'Not installed'], broken: ['high', 'Cannot run']};
function capabilitiesCard(c) {
  // what this server can actually do: a library that cannot load used to show only as a warning in the server log
  // shown only when something is broken (the top-bar pill, /health and a finding say so too); nothing when all is well
  if (!c) return '';
  const bad = c.capabilities.filter(x => x.state === 'broken');
  if (!bad.length) return '';
  const rows = bad.map(x => `<div class="list-row"><span class="grow"><b>${esc(x.label)}</b>
      ${x.state === 'ok' ? '' : `<div class="t-sub">${esc(x.detail)}</div>`}
      ${x.state === 'broken' ? `<div class="t-sub">Impact: ${esc(x.impact)}</div><div class="t-sub"><b>Fix:</b> ${esc(x.fix)}</div>` : ''}</span>
      ${status(CAP_STATE[x.state][0], CAP_STATE[x.state][1])}</div>`).join('');
  return `<div class="mb">${card('Platform capabilities', `<div class="callout danger mb"><div><b>${bad.length} capabilit${bad.length === 1 ? 'y' : 'ies'} cannot run on this server</b> - analysis continues without ${bad.length === 1 ? 'it' : 'them'}; the fix is below.</div></div>` + rows,
    {sub: 'optional analysis libraries that are installed but unable to load'})}</div>`;
}
const STAGE_HELP = {fake: 'Sample data, no credentials', record: 'Live reads; responses saved (sanitised) as test fixtures; no actions',
  read: 'Live reads; recommendations appear as manual steps', recommend: 'Actions offered; a person approves every one (never above L2)',
  automate: 'Actions follow the automation policy'};
const STAGE_K = {fake: 'info', record: 'medium', read: 'medium', recommend: 'ok', automate: 'ok'};
const PF_K = {ok: 'ok', info: 'info', warning: 'medium', error: 'high', skipped: 'info'};
const fmtVal = v => v === null || v === undefined || v === '' ? '–' : typeof v === 'object' ? JSON.stringify(v) : String(v);
// how this viewer likes the connectors shown: 'list' (the table) or 'tiles' (square cards) - remembered in this browser
// only; a blocked storage simply means the default each time
function connView() {
  let v = 'list';
  try { v = localStorage.getItem('soc_conn_view') === 'tiles' ? 'tiles' : 'list'; } catch (e) { /* storage blocked: default */ }
  return v;
}
function setConnView(v) {
  try { localStorage.setItem('soc_conn_view', v === 'tiles' ? 'tiles' : 'list'); } catch (e) { /* not remembered: still switches */ }
  window.__connView = v === 'tiles' ? 'tiles' : 'list';
  Integrations();
}
async function Integrations() {
  const __g = GEN;
  const canCheck = can('read_audit') && window.ME.domains.includes('*');
  const [cs, jr, sc, nt, cfg, capm, caps] = await Promise.all([api('/api/v1/dashboard/connectors'), api('/api/v1/jobs?limit=200'),
    canCheck ? api('/api/v1/admin/self-check') : Promise.resolve(null),
    canCheck ? api('/api/v1/admin/notifications') : Promise.resolve(null),
    can('read_audit') ? api('/api/v1/config/connectors') : Promise.resolve(null),
    api('/api/v1/capabilities').catch(() => null), api('/api/v1/admin/capabilities').catch(() => null)]);
  window.__cfg = cfg;
  const view = window.__connView || connView();
  const provides = Object.fromEntries(((capm || {}).connectors || []).map(c => [c.tool, c.provides]));
  const byName = cfg ? Object.fromEntries(cfg.connectors.map(c => [c.name, c])) : {};
  const last = {}; jr.runs.forEach(r => { if (!last[r.job]) last[r.job] = r; });
  const stc = {healthy: 'ok', on_demand: 'info', stale: 'medium', error: 'high', misconfigured: 'high', disabled: 'info'};
  const jst = {ok: 'ok', error: 'high', dead_letter: 'critical'};
  const manage = can('manage_connectors');
  const pfCell = c => { const p = (byName[c.name] || {}).last_preflight; return p ? `<div class="t-sub">Preflight: ${status(p.ok ? (p.warnings ? 'medium' : 'ok') : 'high', cap(p.verdict))} <span class="muted">${dt(p.ran_at)}</span></div>` : ''; };
  const fileProblems = cfg && cfg.file_problems.length ? `<div class="callout danger mb"><div><b>Configuration file problems</b> - these entries are ignored until fixed (<span class="mono">python -m soc_platform config check</span> lists them all):
      ${cfg.file_problems.map(p => `<div class="small">${esc(p.where)}: ${esc(p.message)}${p.fix ? ' - ' + esc(p.fix) : ''}</div>`).join('')}</div></div>` : '';
  const pending = cfg && cfg.pending.length ? `<div class="mb">${card('Configuration changes awaiting approval', cfg.pending.map(v => pendingRow(v)).join(''), {sub: 'proposed by one person, approved by another; a newer approved change makes older proposals stale'})}</div>` : '';
  setMainG(__g, page('Integrations', 'Connect, roll out and monitor every security tool: stage, preflight checks, data freshness and scheduled jobs.',
    cfg ? `<span class="status-pill"><span class="dot"></span>${cfg.active_version ? `Configuration version ${esc(cfg.active_version)}` : 'Configuration from file'}</span>` : '',
    `${fileProblems}${pending}${capabilitiesCard(caps)}<div id="cfgpanel"></div>
    ${sc ? `<div class="mb">${card('Platform self-check', `<div class="inline" style="margin-bottom:${sc.ok ? 0 : 10}px">${status(sc.ok ? 'ok' : 'high', sc.ok ? 'Consistent' : 'Attention')}<span class="small">${sc.passed} of ${sc.total} checks pass - the same figures agree on every screen, report and answer; every stored reference resolves; nothing is duplicated; the audit chain verifies.</span></div>` +
      sc.checks.filter(c => !c.ok).map(c => `<div class="list-row small"><span class="grow"><b>${esc(c.check)}</b></span><span class="mono muted">${esc(JSON.stringify(c.detail)).slice(0, 160)}</span></div>`).join(''), {sub: 'runs hourly; a failure raises a finding'})}</div>` : ''}
    ${card(`Connectors <span class="muted">(${cs.filter(c => c.enabled).length} enabled)</span>`, view === 'tiles' ? connTiles(cs, {cfg, manage, stc, pfCell, provides}) : table(['Tool', 'Stage', 'State', 'Streams · age / expected', ''], cs.map(c => `<tr>
      <td><div class="t-title">${esc(c.tool)}</div><div class="t-sub">${esc(c.name)} · ${esc(c.category)}</div>${(provides[c.name] || []).length ? `<div class="t-sub">Provides: ${esc(provides[c.name].join(', '))}</div>` : ''}</td>
      <td>${c.enabled ? `<span class="chip plain ${STAGE_K[c.stage] || ''}" title="${esc(STAGE_HELP[c.stage] || '')}">${esc(c.stage_label || c.stage || '')}</span>` : '<span class="muted small">Off</span>'}</td>
      <td>${status(stc[c.state] || 'info', cap(c.state))}${c.config_problems.map(p => `<div class="t-sub" style="color:var(--high)">${esc(p)}</div>`).join('')}${pfCell(c)}</td>
      <td class="small">${c.streams.map(s => `<div>${esc(s.stream)}: <span class="mono">${s.age_hours == null ? 'never' : hours(s.age_hours)}</span> <span class="muted">/ within ${s.expected_within_hours} h</span>${s.fresh ? '' : ' ' + chip('stale', 'medium plain')}${s.last_error ? `<div class="t-sub" style="color:var(--crit)">${esc(s.last_error)}</div>` : ''}</div>`).join('') || '<span class="muted">queried on demand during investigations</span>'}</td>
      <td><div class="inline" style="gap:6px;flex-wrap:wrap">${connButtons(c, cfg, manage)}</div></td></tr>`)),
      {flush: view !== 'tiles', sub: 'Preflight checks sign-in, every permission, parsing, data freshness and volume before a tool is trusted',
       right: `<div class="seg" role="group" aria-label="Show connectors as">${[['list', 'List'], ['tiles', 'Tiles']].map(([v, label]) =>
         `<button class="${v === view ? 'on' : ''}" aria-pressed="${v === view}" data-fn="setConnView" data-args="${arg(v)}">${label}</button>`).join('')}</div>`})}
    ${cfg ? `<div class="mt">${card('Configuration', configBody(cfg), {sub: 'file + approved console changes; secrets are never stored here'})}</div>` : ''}
    ${nt ? `<div class="mt">${card('Notifications', (nt.channels.length
        ? `<div class="small" style="margin-bottom:8px">Findings rated <b>${esc(nt.min_severity)}</b> or higher are sent to ${nt.channels.map(c => `<span class="tag">${esc(c)}</span>`).join(' ')} - once per channel, again if a finding escalates.</div>`
        : `<div class="small muted" style="margin-bottom:8px">No channels configured. Set <span class="mono">SOC_NOTIFY_WEBHOOKS</span> (Teams, Slack or JSON webhooks) to be told about important findings.</div>`) +
      (nt.recent.length ? table(['When', 'Channel', 'Severity', 'Outcome'], nt.recent.map(r => `<tr><td class="mono small muted">${dt(r.at)}</td><td class="small">${esc(r.channel)}</td><td>${chip(r.severity)}</td>
        <td>${status(r.status === 'sent' ? 'ok' : 'high', cap(r.status))}${r.error ? `<div class="t-sub" style="color:var(--high)">${esc(r.error.slice(0, 140))} · attempt ${r.attempts} of ${nt.max_attempts}</div>` : ''}</td></tr>`), {flush: true}) : '') +
      (nt.channels.length && manage ? `<div class="mt">${btn('Send test message', 'notifyTest', [])}</div>` : ''),
      {sub: 'sent by the notify job every minute'})}</div>` : ''}
    <div class="mt">${card('Scheduled jobs', table(['Job', 'Last run', 'Outcome', {h: 'Duration', num: 1}, 'Detail', ''], Object.keys(jr.jobs).map(j => { const r = last[j]; return `<tr>
      <td class="t-title">${esc(cap(j))}</td><td class="mono small muted">${r ? dt(r.started_at) : 'never'}</td>
      <td>${r ? status(jst[r.status], cap(r.status)) + `${r.attempts > 1 ? `<div class="t-sub">${r.attempts} attempts</div>` : ''}` : ''}</td>
      <td class="num small">${r && r.duration_s != null ? r.duration_s + ' s' : ''}</td><td class="small muted wrap"${r && !r.error ? ` title="${esc(JSON.stringify(r.summary))}"` : ''}>${r ? esc(r.error ? r.error.slice(0, 140) : jobDetail(r.summary)) : ''}</td>
      <td>${manage ? btn('Run now', 'runJob', [j], 'sm') : ''}</td></tr>`; })), {flush: true, sub: 'retried with backoff; dead-lettered after 3 failed runs'})}</div>`));
}
function connButtons(c, cfg, manage) {
  return `${manage ? btn('Preflight', 'preflight', [c.name], 'sm') : ''}${manage && cfg ? btn('Configure', 'configure', [c.name], 'sm') : ''}${manage && cfg && c.enabled ? btn('Pause', 'pauseConn', [c.name], 'sm danger') : ''}`;
}
// the same connectors as square tiles: tool, stage, state, freshness, what it provides, the same actions
function connTiles(cs, o) {
  if (!cs.length) return empty('No connectors installed.');
  return `<div class="tiles">${cs.map(c => {
    const fresh = c.streams.filter(s => s.fresh).length, stale = c.streams.filter(s => !s.fresh);
    const prov = o.provides[c.name] || [];
    return `<div class="tile${c.enabled ? '' : ' off'}" role="group" aria-label="${esc(c.tool)}">
      <div class="tile-h"><div class="t-title">${esc(c.tool)}</div><div class="t-sub">${esc(c.name)} · ${esc(c.category)}</div></div>
      <div class="inline" style="gap:6px">${c.enabled ? `<span class="chip plain ${STAGE_K[c.stage] || ''}" title="${esc(STAGE_HELP[c.stage] || '')}">${esc(c.stage_label || c.stage || '')}</span>` : '<span class="muted small">Off</span>'}
        ${status(o.stc[c.state] || 'info', cap(c.state))}</div>
      ${c.config_problems.map(p => `<div class="t-sub" style="color:var(--high)">${esc(p)}</div>`).join('')}
      <div class="small">${c.streams.length ? `${fresh} of ${c.streams.length} stream${c.streams.length > 1 ? 's' : ''} fresh${stale.length ? ' · stale: ' + stale.map(s => esc(s.stream)).join(', ') : ''}` : '<span class="muted">queried on demand</span>'}</div>
      ${prov.length ? `<div class="tile-tags">${prov.slice(0, 4).map(p => `<span class="tag">${esc(p)}</span>`).join('')}${prov.length > 4 ? `<span class="tag">+${prov.length - 4}</span>` : ''}</div>` : ''}
      ${o.pfCell(c)}
      <div class="tile-f inline" style="gap:6px">${connButtons(c, o.cfg, o.manage)}</div></div>`;
  }).join('')}</div>`;
}
// a job's summary in words (the raw figures stay in the tooltip)
function jobDetail(sum) {
  const SKIP = new Set(['cutoffs', 'llm_budget', 'dry_run', 'errors', 'failing']);
  const say = (k, v) => `${cap(k)} ${v}`;
  return Object.entries(sum || {}).filter(([k]) => !SKIP.has(k)).map(([k, v]) => {
    if (typeof v === 'boolean') return v ? cap(k) : '';
    if (typeof v === 'string') return /^[0-9a-f]{32}$/.test(v) ? `${cap(k)} written` : say(k, v);
    if (Array.isArray(v)) return say(k, v.length);
    if (v && typeof v === 'object') { const nums = Object.entries(v).filter(([, n]) => typeof n === 'number' && n);
      return nums.length ? `${cap(k)}: ${nums.slice(0, 3).map(([a, n]) => `${a.replace(/_/g, ' ')} ${n}`).join(', ')}${nums.length > 3 ? ` +${nums.length - 3} more` : ''}` : `${cap(k)}: none`; }
    return say(k, v);
  }).filter(Boolean).join(' · ') || 'Nothing to do';
}
function changeList(chs) {
  return chs.length ? table(['Tool', 'Setting', 'From', 'To'], chs.map(c => `<tr><td class="small">${esc(c.connector)}</td><td class="mono small">${esc(c.field)}</td>
    <td class="mono small muted wrap">${esc(fmtVal(c.from))}</td><td class="mono small wrap">${esc(fmtVal(c.to))}</td></tr>`), {flush: true}) : empty('No changes');
}
function pendingRow(v) {
  const mine = v.proposed_by === window.ME.id;
  const pf = Object.entries(v.preflight || {}).map(([n, p]) => `<span class="tag">${esc(n)}: ${esc(p.verdict)}${p.warnings ? ` (${p.warnings} warning${p.warnings > 1 ? 's' : ''})` : ''}</span>`).join(' ');
  return `<div class="list-row" style="display:block"><div class="inline" style="justify-content:space-between;flex-wrap:wrap;gap:8px">
      <div class="small"><b>#${esc(v.id)}</b> ${esc(cap(v.kind))} by ${esc(v.proposed_by)} <span class="muted">${dt(v.created_at)}</span>${v.note ? `<div class="t-sub">${esc(v.note)}</div>` : ''}${pf ? `<div class="t-sub">Preflight: ${pf}</div>` : ''}</div>
      <div class="inline" style="gap:6px">${can('approve_policy') && !mine ? btn('Approve', 'approveConfig', [v.id], 'sm primary') : ''}${can('approve_policy') && !mine ? btn('Reject', 'rejectConfig', [v.id], 'sm') : ''}${mine ? btn('Withdraw', 'rejectConfig', [v.id], 'sm') : ''}</div></div>
    <div class="mt">${changeList(v.changes)}</div></div>`;
}
function configBody(cfg) {
  const manage = can('manage_connectors');
  return `<div class="inline" style="flex-wrap:wrap;gap:8px;margin-bottom:10px">${btn('Export configuration', 'dl', ['/api/v1/config/export'], '', 'download')}
      ${manage ? btn('Import…', 'showImport', [], '') : ''}${btn('History', 'showHistory', [], '')}${btn('Suppliers & sanctioned services', 'showLists', [], '')}
      <span class="small muted">Stages: ${cfg.stages.map(s => `<span class="tag" title="${esc(STAGE_HELP[s.id])}">${esc(s.label)}</span>`).join(' ')}</span></div><div id="cfgextra"></div>`;
}
async function showHistory() {
  const h = await api('/api/v1/config/history?limit=30');
  $('#cfgextra').innerHTML = h.length ? table(['Version', 'Kind', 'Status', 'By', 'Approved by', 'Changes', ''], h.map(v => `<tr><td class="mono">#${esc(v.id)}</td><td class="small">${esc(cap(v.kind))}</td>
      <td>${status(v.status === 'active' ? 'ok' : v.status === 'proposed' ? 'medium' : 'info', cap(v.status))}</td><td class="small">${esc(v.proposed_by)}<div class="t-sub">${dt(v.created_at)}</div></td>
      <td class="small">${esc(v.approved_by || '–')}</td><td class="small">${moreList(v.changes.map(c => `<div><span class="mono">${esc(c.connector)}.${esc(c.field)}</span> → ${esc(fmtVal(c.to))}</div>`), 3, '')}</td>
      <td>${can('manage_connectors') && ['active', 'superseded'].includes(v.status) ? btn('Restore', 'restoreConfig', [v.id], 'sm') : ''}</td></tr>`), {flush: true}) : empty('No console changes yet - the file alone is in force.');
}
function showLists() {
  const L = window.__cfg.lists, manage = can('manage_connectors');
  const sup = L.suppliers.items.map(s => `${s.name} | ${s.domains.join(', ')} | ${s.criticality}`).join('\n');
  $('#cfgextra').innerHTML = `<div class="grid g-2e">
    <div class="stack" style="gap:6px"><label class="small" for="lsup"><b>Key suppliers</b> (vendor e-mail compromise) · from ${esc(L.suppliers.source)} · one per line: <span class="mono">Name | domain1, domain2 | low/medium/high</span></label>
      <textarea id="lsup" rows="10" class="mono" spellcheck="false"${manage ? '' : ' readonly'}>${esc(sup)}</textarea></div>
    <div class="stack" style="gap:6px"><label class="small" for="lsan"><b>Sanctioned services</b> (shadow IT) · from ${esc(L.sanctioned.source)} · one domain per line</label>
      <textarea id="lsan" rows="10" class="mono" spellcheck="false"${manage ? '' : ' readonly'}>${esc(L.sanctioned.items.join('\n'))}</textarea></div></div>
    ${manage ? `<div class="form-row mt"><input class="input" id="lnote" aria-label="Why" placeholder="Why (shown to the approver)">${btn('Propose lists', 'proposeLists', [], 'primary')}</div>` : ''}<div id="lout"></div>`;
}
async function proposeLists() {
  const suppliers = $('#lsup').value.split('\n').map(l => l.trim()).filter(Boolean).map(l => {
    const [name, doms, crit] = l.split('|').map(x => (x || '').trim());
    return {name, domains: (doms || '').split(',').map(d => d.trim()).filter(Boolean), criticality: (crit || 'medium').toLowerCase()};
  });
  const sanctioned = $('#lsan').value.split('\n').map(l => l.trim()).filter(Boolean);
  try {
    const v = await api('/api/v1/config/proposals', {method: 'POST', body: JSON.stringify({changes: {}, lists: {suppliers, sanctioned}, note: $('#lnote').value.trim()})});
    toast(`Proposed as version ${v.id} - another person approves it`); Integrations();
  } catch (e) { $('#lout').innerHTML = rejected(e); }
}
function showImport() {
  $('#cfgextra').innerHTML = `<div class="stack" style="gap:8px"><label class="small" for="cfgimp">Paste an exported configuration (YAML). It becomes one proposal; tools not in it are switched off.</label>
    <textarea id="cfgimp" rows="10" class="mono" spellcheck="false"></textarea><input class="input" id="cfgimpnote" aria-label="Why" placeholder="Why (shown to the approver)">
    <div>${btn('Propose import', 'importConfig', [], 'primary')}</div><div id="cfgimpout"></div></div>`;
}
async function importConfig() {
  try {
    const v = await api('/api/v1/config/import', {method: 'POST', body: JSON.stringify({yaml: $('#cfgimp').value, note: $('#cfgimpnote').value.trim()})});
    toast(`Proposed as version ${v.id} - another person approves it`); Integrations();
  } catch (e) { $('#cfgimpout').innerHTML = rejected(e); }
}
async function restoreConfig(id) {
  try { const v = await post(`/api/v1/config/versions/${id}/restore`, {reason: `restore version ${id}`}); toast(`Restore proposed as version ${v.id}`); Integrations(); }
  catch (e) { $('#cfgextra').innerHTML = rejected(e); }
}
function rejected(e) {
  let d; try { d = JSON.parse(e.message).detail; } catch (x) { d = null; }
  if (!d || typeof d !== 'object') return '';
  return `<div class="callout danger mt"><div><b>${esc(d.message)}</b>${(d.problems || []).map(p => `<div class="small">${esc(p.where)}: ${esc(p.message)}${p.fix ? ' - ' + esc(p.fix) : ''}</div>`).join('')}</div></div>${d.preflight && d.preflight.checks ? preflightHtml(d.preflight) : ''}`;
}
function preflightHtml(r) {
  return `<div class="mt">${card(`Preflight · ${esc(r.tool)} · ${esc(r.stage_label || r.stage)}`, `<div class="inline" style="margin-bottom:8px">${status(r.ok ? (r.warnings ? 'medium' : 'ok') : 'high', cap(r.verdict))}<span class="small muted">${esc(r.errors)} error(s), ${esc(r.warnings)} warning(s) · ${esc(r.duration_ms)} ms · ${dt(r.ran_at)}</span></div>` +
    r.checks.map(c => `<div class="list-row" style="display:block"><div class="inline">${status(PF_K[c.status] || 'info', c.check)}<span class="small">${esc(c.detail)}</span></div>
      ${c.fix ? `<div class="t-sub">Fix: ${esc(c.fix)}</div>` : ''}${(c.streams || []).map(s => `<div class="small" style="margin-left:18px">${status(PF_K[s.status] || 'info', s.stream)} ${s.records != null ? `<span class="muted">${esc(s.records)} record(s) · ${esc(s.latency_ms)} ms${s.volume ? ' · ' + esc(s.volume) : ''}</span>` : ''}
        ${(s.notes || []).map(n => `<div class="t-sub">${esc(n)}</div>`).join('')}${s.fix ? `<div class="t-sub">Fix: ${esc(s.fix)}</div>` : ''}</div>`).join('')}</div>`).join(''), {sub: 'nothing is written to the tool or the context store'})}</div>`;
}
async function preflight(name) {
  toast(`Preflight of ${name} running…`);
  try { const r = await post(`/api/v1/config/connectors/${encodeURIComponent(name)}/preflight`); $('#cfgpanel').innerHTML = preflightHtml(r); $('#cfgpanel').scrollIntoView({behavior: 'smooth'}); toast(`${name}: ${r.verdict}`, !r.ok); }
  catch (e) { $('#cfgpanel').innerHTML = rejected(e); }
}
async function pauseConn(name) {
  const reason = window.prompt(`Pause ${name} now? It stops syncing and offering actions at once (switching it back on needs an approved change).\nReason:`);
  if (!reason || reason.trim().length < 3) { toast('Not paused: a reason is required', true); return; }
  await post(`/api/v1/config/connectors/${encodeURIComponent(name)}/pause`, {reason: reason.trim()});
  toast(`${name} paused`); Integrations();
}
function fieldInput(c, f) {
  const id = `cf-${f.name}`, lab = `aria-label="${esc(f.name)}"`;
  if (f.kind === 'secret') return `<div class="small"><span class="mono">${esc(f.env_var)}</span> ${f.set === true ? status('ok', 'Set') : f.set === false ? status('high', 'Not set') : '<span class="muted">not needed in the Fixtures stage</span>'}${f.rotated_at ? ` <span class="muted">· file changed ${dt(f.rotated_at)}</span>` : ''}</div>`;
  const v = f.value == null ? '' : typeof f.value === 'object' ? JSON.stringify(f.value) : String(f.value);
  if (f.kind === 'choice' || f.kind === 'bool') {
    const opts = f.kind === 'bool' ? ['true', 'false'] : f.choices;
    return `<select id="${id}" ${lab} data-orig="${esc(v)}"><option value="">(default)</option>${opts.map(o => `<option value="${esc(o)}"${String(v).toLowerCase() === String(o) ? ' selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
  }
  const ph = f.env_var && f.value == null ? `from \${${f.env_var}}${f.resolved ? ' = ' + f.resolved : ''}` : (f.required ? 'required' : 'optional');
  return `<input class="input wide" id="${id}" ${lab} data-orig="${esc(v)}" value="${esc(v)}" placeholder="${esc(ph)}">`;
}
function configure(name) {
  const c = (window.__cfg.connectors || []).find(x => x.name === name); if (!c) return;
  const rows = f => `<tr><td><div class="t-title mono small">${esc(f.name)}${f.required ? ' *' : ''}</div><div class="t-sub">${esc(f.description)}</div><div class="t-sub muted">${esc(f.source)}</div></td><td>${fieldInput(c, f)}</td></tr>`;
  const secrets = c.config.filter(f => f.secret), plain = c.config.filter(f => !f.secret && !f.common), adv = c.config.filter(f => !f.secret && f.common);
  $('#cfgpanel').innerHTML = `<div class="mb">${card(`Configure ${esc(c.tool)}`, `
    ${c.problems.length ? `<div class="callout danger mb"><div>${c.problems.map(p => `<div class="small"><b>${esc(p.where)}</b>: ${esc(p.message)}${p.fix ? ' - ' + esc(p.fix) : ''}</div>`).join('')}</div></div>` : ''}
    <ol class="small" style="margin-top:0;padding-left:18px"><li><b>Secrets</b> go in the vault or environment under the names below - never typed here.</li><li><b>Settings</b> and <b>stage</b> are set here.</li>
      <li><b>Propose</b>: a live stage runs the preflight on your proposal first; another person approves it; it applies within seconds, no restart.</li></ol>
    ${secrets.length ? `<h3 class="section-h" style="margin-top:4px">1 · Secrets</h3>${table(['Secret', 'Where it comes from'], secrets.map(rows), {flush: true})}` : ''}
    <h3 class="section-h">2 · Settings</h3>${plain.length ? table(['Setting', 'Value'], plain.map(rows), {flush: true}) : empty('No settings')}
    <details class="mt"><summary class="small">Advanced</summary>${table(['Setting', 'Value'], adv.map(rows), {flush: true})}</details>
    <h3 class="section-h">3 · Stage</h3><div class="form-row"><select id="cf-stage" aria-label="Stage">${window.__cfg.stages.map(s => `<option value="${esc(s.id)}"${s.id === c.stage ? ' selected' : ''}>${esc(s.label)} - ${esc(STAGE_HELP[s.id])}</option>`).join('')}</select>
      <label class="inline small" style="flex:0 0 auto"><input type="checkbox" id="cf-enabled"${c.enabled ? ' checked' : ''}> Switched on</label></div>
    <h3 class="section-h">4 · Propose</h3><div class="form-row"><input class="input" id="cf-note" aria-label="Why" placeholder="Why (shown to the approver)">${btn('Propose change', 'proposeConfig', [name], 'primary')}${btn('Cancel', 'closePanel', [], '')}</div>
    <div id="cfout"></div>`, {sub: `${esc(c.vendor)} · ${esc(c.category)} · currently ${esc(c.stage_label)}${c.enabled ? '' : ' (off)'}`})}</div>`;
  $('#cfgpanel').scrollIntoView({behavior: 'smooth'});
}
function closePanel() { $('#cfgpanel').innerHTML = ''; }
async function proposeConfig(name) {
  const c = window.__cfg.connectors.find(x => x.name === name);
  const ch = {}, settings = {};
  c.config.filter(f => !f.secret).forEach(f => { const el = $(`#cf-${f.name}`); if (el && el.value !== el.dataset.orig) settings[f.name] = el.value === '' ? null : el.value; });
  if (Object.keys(settings).length) ch.settings = settings;
  const st = $('#cf-stage').value, on = $('#cf-enabled').checked;
  if (st !== c.stage) ch.stage = st;
  if (on !== c.enabled) ch.enabled = on;
  if (!Object.keys(ch).length) { toast('Nothing changed', true); return; }
  $('#cfout').innerHTML = `<div class="small muted mt">Checking${ch.stage && ch.stage !== 'fake' || on ? ' and running the preflight' : ''}…</div>`;
  try {
    const v = await api('/api/v1/config/proposals', {method: 'POST', body: JSON.stringify({changes: {[name]: ch}, note: $('#cf-note').value.trim()})});
    toast(`Proposed as version ${v.id} - another person approves it in this screen`); Integrations();
  } catch (e) { $('#cfout').innerHTML = rejected(e); }
}
async function approveConfig(id) {
  try { await post(`/api/v1/config/proposals/${id}/approve`); toast(`Configuration version ${id} is in force`); Integrations(); }
  catch (e) { const h = rejected(e); if (h) $('#cfgpanel').innerHTML = h; }
}
async function rejectConfig(id) { await post(`/api/v1/config/proposals/${id}/reject`, {reason: ''}); toast(`Version ${id} withdrawn or rejected`); Integrations(); }
async function notifyTest() {
  const r = await post('/api/v1/admin/notifications/test');
  const bad = r.results.filter(x => !x.ok);
  toast(bad.length ? `Failed: ${bad.map(x => `${x.channel} (${x.error})`).join('; ')}` : `Test message sent to ${r.results.map(x => x.channel).join(', ')}`, bad.length > 0);
}
async function testConn(name) { return preflight(name); }
async function runJob(name) { toast(`Running ${name}…`); const r = await post(`/api/v1/jobs/${name}/run`); toast(`${name}: ${r.status}${r.error ? ' - ' + r.error : ''}`, r.status !== 'ok'); Integrations(); }

// ================================================================= AI usage
const llmNotice = r => r && r.llm_notice ? `<div class="callout info mt"><div class="small">${esc(r.llm_notice)}</div></div>` : '';
const ADV_K = {'try small': 'ok', 'use large': 'high', keep: 'info', 'not enough data': 'info'};
const tok = n => n == null ? '–' : n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e3 ? Math.round(n / 1e3) + 'k' : String(n);
const usd = x => x == null ? '–' : '$' + (x < 1 ? x.toFixed(4) : x.toFixed(2));
// ---- AI integration: the provider, its write-only credentials, and the model versions in use
function aiCredFields(prov) {
  const I = window.__aiint, spec = (I.providers || {})[prov] || {secrets: []};
  const have = Object.fromEntries((I.provider === prov ? I.credentials : []).map(c => [c.name, c]));
  const ep = spec.endpoint === 'none' ? '' : `<label class="small" for="ai-ep">Endpoint${spec.endpoint === 'required' ? '' : ' (optional)'}</label>
    <input class="input" id="ai-ep" style="width:100%" value="${esc(I.provider === prov ? (I.endpoint || '') : (spec.default_endpoint || ''))}" placeholder="${esc(spec.default_endpoint || 'https://…')}">
    <div class="t-sub">${I.approved_endpoints.length ? 'Approved for this deployment: ' + I.approved_endpoints.map(esc).join(', ') : 'No approved list in this deployment (required in production: SOC_LLM_APPROVED_ENDPOINTS)'}</div>`;
  const gw = prov === 'enterprise_gateway' ? `<div class="small mt">${I.gateway_sdk.installed ? status('ok', 'Gateway SDK installed') : status('high', I.gateway_sdk.configured ? 'Gateway SDK not installed here' : 'Gateway SDK not configured')}
    <div class="t-sub">Installed and named by the deployment (SOC_LLM_GATEWAY_SDK), never from this screen.</div></div>` : '';
  const creds = spec.secrets.map(c => { const h = have[c.name];
    return `<label class="small" for="ai-s-${esc(c.name)}">${esc(c.label)} ${h ? chip('set', 'low plain') : chip('not set', 'medium plain')}</label>
      <input class="input" id="ai-s-${esc(c.name)}" type="password" autocomplete="off" style="width:100%" placeholder="${h ? 'leave empty to keep the one stored' : 'paste it here'}">`; }).join('');
  return `${ep}${gw}<div class="stack mt" style="gap:6px">${creds}</div>${spec.secrets.length ? `<label class="small mt" style="display:block" for="ai-exp">Expires on (optional - you are warned 3 days before)</label><input class="input" id="ai-exp" type="date">` : ''}`;
}
function aiProvider(el) { $('#ai-fields').innerHTML = aiCredFields(el.value); }
function aiIntegrationCard(I, edit) {
  const cr = I.credentials.map(c => c.managed_by_deployment ? `<tr><td class="small">${esc(c.label)}</td><td>${c.set ? status('ok', 'Set') : status('medium', 'Not set')}</td><td class="small muted" colspan="2">managed by the deployment (environment or vault)</td></tr>` : `<tr><td class="small">${esc(c.label)}</td><td>${c.set ? status(c.expired ? 'high' : c.expires_soon ? 'medium' : 'ok', c.expired ? 'Expired' : c.expires_soon ? 'Expires soon' : 'Set') : status('medium', 'Not set')}${c.set && c.encrypted === false ? '<div class="t-sub">stored without encryption (no data key)</div>' : ''}</td>
    <td class="small muted">${c.set ? esc(c.set_by) + ' · ' + dt(c.set_at) : '–'}</td><td class="mono small">${c.expires_at ? dt(c.expires_at) : '–'}</td></tr>`);
  const form = edit ? `<div class="mt" style="border-top:1px solid var(--border);padding-top:12px">
      <label class="small" for="ai-prov">Provider</label>
      <select id="ai-prov" data-input="aiProvider" style="width:100%">${Object.entries(I.providers).map(([k, v]) => `<option value="${esc(k)}"${k === I.provider ? ' selected' : ''}>${esc(v.label)}</option>`).join('')}</select>
      <div id="ai-fields">${aiCredFields(I.provider)}</div>
      <div class="form-row mt"><input class="input" id="ai-note" aria-label="Why" placeholder="Why (kept in the history and the audit log)">${btn('Save', 'saveIntegration', [], 'primary')}${btn('Test connection', 'testIntegration', [], 'sm')}</div>
      <div class="t-sub">Credentials are encrypted, never shown again and never written to the logs or the audit trail (which records who changed which one).</div>
      <div id="ai-test"></div></div>` : '';
  return card('AI integration', `<dl class="kv"><dt>Provider</dt><dd>${esc(I.label)}${I.source === 'settings' ? ' <span class="t-sub">(from the deployment settings)</span>' : ''}</dd>
      ${I.endpoint ? `<dt>Endpoint</dt><dd class="mono small">${esc(I.endpoint)}</dd>` : ''}${I.set_by ? `<dt>Set by</dt><dd class="small">${esc(I.set_by)} · ${dt(I.set_at)}</dd>` : ''}</dl>
    ${I.credentials.length ? table(['Credential', 'State', 'Set', 'Expires'], cr, {flush: true}) : ''}${form}`,
    {sub: 'everyone signs in with SSO; model calls use this account, and each person\'s own limits still apply'});
}
function aiVersionsCard(C, edit) {
  const ln = C.lines.map(l => `<tr><td class="mono small">${esc(l.line)}</td><td class="small" style="white-space:nowrap">${esc(l.chosen)}</td>
    <td><span class="tag" style="white-space:nowrap">${esc(l.in_use)}</span>${l.pinned ? ' ' + chip('pinned', 'medium plain') : ''}${l.last_change ? `<div class="t-sub">${esc(cap(l.last_change.reason))} ${dt(l.last_change.at)}${l.last_change.from ? ' · from ' + esc(l.last_change.from) : ''}</div>` : ''}</td>
    <td class="small">${l.newer_same_generation ? esc(l.newer_same_generation) + '<div class="t-sub">checked and adopted on the next refresh</div>' : '–'}</td>
    <td class="small">${l.next_generation ? esc(l.next_generation) + (edit ? `<div class="mt">${btn('Approve', 'approveLine', [l.line, l.next_generation], 'sm')}</div>` : '<div class="t-sub">awaiting an administrator</div>') : '–'}</td>
    <td>${edit && l.can_roll_back ? btn('Roll back', 'rollbackLine', [l.line], 'sm') : ''}</td></tr>`);
  const ms = C.models.map(m => `<tr><td class="small">${esc(m.name)}${m.in_use ? ' ' + chip('in use', 'low plain') : ''}</td><td class="mono small">${esc(m.line)}</td><td class="mono small">${esc(m.version || '–')}</td>
    <td class="small">${[m.deprecated ? 'being retired' : '', m.preview ? 'preview' : '', !m.available ? 'no longer offered' : '', m.blocked ? 'rolled back' : ''].filter(Boolean).map(x => chip(x, 'medium plain')).join(' ') || '–'}</td>
    <td class="small">${m.check ? status(m.check === 'passed' ? 'ok' : 'high', cap(m.check)) + `<div class="t-sub" style="white-space:normal">${esc(m.check_detail || '')}</div>` : '–'}</td>
    <td>${edit && m.blocked ? btn('Allow again', 'unblockModel', [m.name], 'sm') : ''}</td></tr>`);
  return card('Model versions', `<div class="small muted" style="margin-bottom:8px">A feature set to a model follows that model's line: when the provider offers a newer version in the same generation (6.1 → 6.2) the platform checks it - grounded, cited answers with no invented figure - then uses it. A new generation (6 → 7) waits for an administrator. The model never decides a figure, a verdict or an action, so a version change cannot change them.</div>
    ${table(['Line', 'Chosen', 'In use', 'Newer, same generation', 'New generation', ''], ln, {flush: true, empty: 'No model chosen yet - choose one per size of work below.'})}
    ${edit ? `<div class="form-row mt">${btn('Refresh from the provider', 'refreshCatalogue', [], 'sm')}<input class="input" id="ai-addm" aria-label="Model name" placeholder="Add a model name exactly as the provider writes it">${btn('Add', 'addModel', [], 'sm')}</div>` : ''}
    <details class="mt"><summary class="small">Every model the provider offers (${C.models.length})</summary>${table(['Model', 'Line', 'Version', 'State', 'Check', ''], ms, {flush: true, empty: 'Not read yet - refresh from the provider.'})}</details>
    <details class="mt"><summary class="small">Changes (${C.history.length})</summary>${table(['When', 'Line', 'From', 'To', 'Why', 'By'], C.history.map(h => `<tr><td class="mono small">${dt(h.at)}</td><td class="mono small">${esc(h.line)}</td><td class="small">${esc(h.from || '–')}</td><td class="small">${esc(h.to)}</td><td class="small">${esc(cap(h.reason))}<div class="t-sub">${esc(h.detail || '')}</div></td><td class="small">${esc(h.by)}</td></tr>`), {flush: true, empty: 'No version change yet.'})}</details>`,
    {sub: C.auto_upgrade ? 'newest version in each line, used automatically after the check' : 'automatic upgrades are off: every new version waits for approval'});
}
async function saveIntegration() {
  const I = window.__aiint, prov = $('#ai-prov').value, spec = I.providers[prov] || {secrets: []}, secrets = {};
  spec.secrets.forEach(c => { const v = ($('#ai-s-' + c.name) || {}).value || ''; if (v.trim()) secrets[c.name] = v.trim(); });
  const exp = ($('#ai-exp') || {}).value;
  const body = {provider: prov, endpoint: ($('#ai-ep') || {}).value || null, secrets, note: $('#ai-note').value.trim(),
                expires_at: exp ? exp + 'T00:00:00Z' : null};
  await api('/api/v1/admin/llm/integration', {method: 'PUT', body: JSON.stringify(body)});
  toast('AI provider saved - testing the connection'); await AiUsage(); return testIntegration();
}
async function testIntegration() {
  const r = await post('/api/v1/admin/llm/integration/test', {});
  const el = $('#ai-test'); if (el) el.innerHTML = `<div class="mt">${r.steps.map(x => `<div class="brow">${status(x.ok ? (x.warning ? 'medium' : 'ok') : 'high', x.ok ? (x.warning ? 'Note' : 'Passed') : 'Failed')} <b class="small">${esc(x.step)}</b> <span class="small muted">${esc(x.detail)}</span>${!x.ok && x.fix ? `<div class="t-sub" style="width:100%">Fix: ${esc(x.fix)}</div>` : ''}</div>`).join('')}</div>`;
  toast(r.ok ? 'Connection works' : 'Connection check failed - see the steps', !r.ok);
}
async function refreshCatalogue() { const r = await post('/api/v1/admin/llm/catalogue/refresh', {}); toast(`${r.result.listed == null ? 'No list from the provider' : r.result.listed + ' model(s) offered'}; ${r.result.adopted.length} upgraded`); AiUsage(); }
async function addModel() { const n = ($('#ai-addm').value || '').trim(); if (!n) return; await post('/api/v1/admin/llm/catalogue/models', {name: n}); toast('Model added'); AiUsage(); }
async function approveLine(line, model) { toast('Checking ' + model + '…'); await post('/api/v1/admin/llm/lines/approve', {line, model}); toast(model + ' passed the check and is in use'); AiUsage(); }
async function rollbackLine(line) { await post('/api/v1/admin/llm/lines/rollback', {line}); toast('Rolled back'); AiUsage(); }
async function unblockModel(name) { await post('/api/v1/admin/llm/models/unblock', {name}); toast(name + ' may be adopted again'); AiUsage(); }

// A model box you can type into: the provider's list filters as you type (a <select> of hundreds is unusable).
// Empty = the default shown as the placeholder; the list itself is the page's one <datalist id="ai-models">.
const modelPick = (id, value, placeholder, label, readonly) => `<input class="input" list="ai-models" id="${esc(id)}" aria-label="${esc(label)}" autocomplete="off" spellcheck="false" style="width:100%;min-width:14ch;max-width:220px" placeholder="${esc(placeholder)}" value="${esc(value || '')}"${readonly ? ' readonly' : ''}>`;
async function AiUsage() {
  const __g = GEN;
  const [u, pol, I, C] = await Promise.all([api('/api/v1/admin/llm/usage?days=30'), api('/api/v1/admin/llm/policy'),
    api('/api/v1/admin/llm/integration'), api('/api/v1/admin/llm/catalogue')]);
  window.__llmpol = pol; window.__aiint = I;
  const edit = can('manage_access'), P = pol.policy, b = u.budget;
  const bar = (used, cap) => cap ? `${meter(Math.min(100, 100 * used / cap))}<div class="small muted">${tok(used)} of ${tok(cap)} tokens (${Math.round(100 * used / cap)} %)</div>` : `<div class="small muted">${tok(used)} tokens · no cap</div>`;
  // prices are optional: they only feed the cost figures, so a model without one shows "no price set", never $0
  const priced = n => { const p = (P.prices || {})[n] || {}; return +p.input > 0 || +p.output > 0; };
  const wf = f => { const r = (P.workflows || {})[f.workflow] || {};
    return `<tr><td><div class="t-title mono small">${esc(f.workflow)}</div><div class="t-sub">${esc(f.description)} · ${esc(f.triggered_by === 'person' ? 'asked by a person' : 'scheduled')}</div></td>
      <td class="num small">${nf(f.calls)}${f.refused ? `<div class="t-sub">${nf(f.refused)} refused by limits</div>` : ''}${f.failed ? `<div class="t-sub" style="color:var(--high)">${nf(f.failed)} not answered (endpoint down / slow)</div>` : ''}</td><td class="num small">${tok(f.mean_in)} / ${tok(f.mean_out)}</td>
      <td class="num small">${priced(f.model) ? `${usd(f.cost)}${f.alternative ? `<div class="t-sub">${usd(f.cost_on_alternative)} on ${esc(f.alternative)}</div>` : ''}` : '–<div class="t-sub">no price set</div>'}</td>
      <td class="num small">${f.usable_rate == null ? '–' : pct(f.usable_rate)}${f.claims_dropped_rate == null ? '' : `<div class="t-sub">${pct(f.claims_dropped_rate)} statements dropped</div>`}</td>
      <td class="num small">${f.p95_ms == null ? '–' : (f.p95_ms / 1000).toFixed(1) + ' s'}</td>
      <td>${status(ADV_K[f.advice] || 'info', cap(f.advice))}<div class="t-sub">${esc(f.why)}</div></td>
      <td>${edit ? `${modelPick('wt-' + f.workflow, r.model, f.default_model + ' (default)', 'Model for ' + f.workflow)}
        <input class="input" style="width:90px;margin-top:4px" id="wm-${esc(f.workflow)}" aria-label="Output cap for ${esc(f.workflow)}" placeholder="cap ${esc(P.max_output_tokens[f.tier] || '')}" value="${esc(r.max_output_tokens || '')}">
        <label class="inline small" style="margin-top:4px"><input type="checkbox" id="we-${esc(f.workflow)}"${r.enabled === false ? '' : ' checked'}> on</label>
        <label class="inline small" style="margin-top:4px" title="Follow the newest version of this model's line"><input type="checkbox" id="wf-${esc(f.workflow)}"${r.follow === false ? '' : ' checked'}> newest</label>
        ${f.chosen && f.model !== f.chosen ? `<div class="t-sub">in use: ${esc(f.model)}</div>` : ''}`
        : `<span class="tag" style="white-space:nowrap">${esc(f.model)}</span>${f.enabled ? '' : ' ' + chip('off', 'medium plain')}${f.follow === false ? ' ' + chip('pinned', 'medium plain') : ''}`}</td></tr>`; };
  const lim = (id, v, ph, label) => `<input class="input" style="width:100%;min-width:11ch;max-width:130px" id="${id}" aria-label="${esc(label || id)}" value="${v == null ? '' : esc(v)}" placeholder="${esc(ph || '')}"${edit ? '' : ' readonly'}>`;
  const roleRows = pol.roles.map(r => { const v = (P.roles || {})[r] || {}; return `<tr><td class="small">${esc(roleName(r))}</td><td>${lim('rh-' + r, v.hourly_tokens, 'everyone', roleName(r) + ' per hour')}</td><td>${lim('rd-' + r, v.daily_tokens, 'everyone', roleName(r) + ' per day')}</td></tr>`; });
  const row2 = (label, a, b) => `<tr><td class="small">${label}</td><td>${a}</td><td>${b || ''}</td></tr>`;
  const defSel = size => modelPick('cd-' + size, (P.chosen_defaults || {})[size], (pol.default_models[size] || '') + ' (default)',
    'Default model, ' + (size === 'small' ? 'routine narrative' : 'summaries and reports'), !edit);
  // the models features actually use (the provider's list can hold hundreds): their prices and the answer check
  const names = new Set(pol.models.map(m => m.name));
  const inUse = [...new Set([...u.features.map(f => f.model), ...Object.values(pol.default_models), ...Object.values(P.chosen_defaults || {}),
    ...Object.values(P.workflows || {}).map(w => w.model)].filter(n => n && names.has(n)))].sort();
  window.__aiInUse = inUse;
  const userOver = Object.entries(P.users || {}).map(([k, v]) => `${k} | ${v.hourly_tokens ?? ''} | ${v.daily_tokens ?? ''}`).join('\n');
  setMainG(__g, page('AI usage & limits', 'Who and what uses the model, what it costs, and the limits that apply. Over any limit the platform answers from the same evidence without the model - nothing fails.', '',
    `<div class="grid g-3">
      ${card('This month', bar(b.month_used, b.monthly_tokens), {sub: 'platform cap'})}
      ${card('Today', bar(b.today_used, b.daily_tokens), {sub: 'resets at midnight UTC'})}
      ${kpi('Cost, last 30 days', inUse.some(priced) ? usd(u.cost_total) : '–', inUse.every(priced) ? 'at the prices set below'
        : inUse.some(priced) ? `models without a price are not counted (${inUse.filter(n => !priced(n)).length})` : 'not tracked - prices are optional (Models in use)')}
    </div>
    <datalist id="ai-models">${pol.models.map(m => `<option value="${esc(m.name)}"></option>`).join('')}</datalist>
    <div class="mt">${aiIntegrationCard(I, edit)}</div>
    <div class="mt">${aiVersionsCard(C, edit)}</div>
    <div class="mt">${card('By feature - which model each uses, and whether it should', table(['Feature', {h: 'Calls', num: 1}, {h: 'Tokens in / out', num: 1}, {h: 'Cost', num: 1}, {h: 'Usable', num: 1}, {h: 'p95', num: 1}, 'Advice', 'Model · cap · on'], u.features.map(wf)),
      {flush: true, sub: 'advice is computed from these figures: usable answers, statements the evidence check removed, answer length'})}</div>
    <div class="grid g-2e mt">
      ${card('Budgets', table(['', 'Value', ''], [
          row2('Monthly tokens', lim('lp-month', P.monthly_tokens, '', 'Monthly tokens')),
          row2('Daily tokens', lim('lp-day', P.daily_tokens, '', 'Daily tokens')),
          row2('Warn at (fraction of the month)', lim('lp-alert', P.alert_at, '', 'Warn at')),
          row2('Longest answer: smaller / larger models', lim('lp-cs', P.max_output_tokens.small, '', 'Longest answer, smaller models'), lim('lp-cl', P.max_output_tokens.large, '', 'Longest answer, larger models')),
          row2('Default model: routine / reports', defSel('small'), defSel('large')),
          row2('Newer versions automatically', `<label class="inline small"><input type="checkbox" id="lp-auto"${P.auto_upgrade === false ? '' : ' checked'}${edit ? '' : ' disabled'}> after a check</label>`)]), {flush: true, sub: 'tokens; 0 = no cap'})}
      ${card('Limits per person', `<div class="small muted" style="margin-bottom:6px">Questions, deep analysis and reports a person asks for. Scheduled work counts only against the budgets. 0 = no model text for them.</div>
        ${table(['Who', 'Per hour', 'Per day'], [row2('<b>Everyone</b>', lim('lu-h', P.user_default.hourly_tokens, '', 'Everyone per hour'), lim('lu-d', P.user_default.daily_tokens, '', 'Everyone per day')), ...roleRows], {flush: true})}
        <label class="small" style="display:block;margin-top:10px" for="lusers">Per person (overrides the role), one per line: <span class="mono">name@company.com | per hour | per day</span></label>
        <textarea id="lusers" rows="4" class="mono" style="width:100%"${edit ? '' : ' readonly'}>${esc(userOver)}</textarea>`, {sub: 'tokens; a role overrides everyone'})}
    </div>
    <div class="mt">
      ${card('Models in use', `${table(['Model', 'Price (USD per million tokens, in / out)', 'Answers?'], inUse.map((n, i) => { const pr = (P.prices || {})[n] || {};
          return `<tr><td class="mono small">${esc(n)}</td><td class="small">${priced(n) ? `$${esc(String(pr.input ?? 0))} / $${esc(String(pr.output ?? 0))}` : '<span class="muted">not set (optional)</span>'}</td>
            <td class="small" id="mchk-${i}">–</td></tr>`; }), {flush: true, empty: 'No model in use.'})}
        ${edit && inUse.length ? `<div class="mt">${btn('Check these models answer', 'checkModels', [], 'sm')}</div>` : ''}
        ${inUse.length ? `<details class="mt"${edit ? '' : ' hidden'}><summary class="small">Track costs - enter prices (optional)</summary>
          <div class="small muted" style="margin:6px 0">Only for the cost figures and budgets on this page; answers never depend on them. Enter your contract rate, or leave 0 for "not tracked". Saved with <b>Save limits and model choices</b>.</div>
          ${table(['Model', {h: '$ in / M', num: 1}, {h: '$ out / M', num: 1}], inUse.map((n, i) => { const pr = (P.prices || {})[n] || {input: 0, output: 0};
            return `<tr><td class="mono small">${esc(n)}</td><td class="num">${lim('mpi-' + i, pr.input, '', n + ' input price')}</td><td class="num">${lim('mpo-' + i, pr.output, '', n + ' output price')}</td></tr>`; }), {flush: true})}</details>` : ''}`,
        {sub: 'a feature set to a model your endpoint does not serve falls back to the platform\'s own text'})}
    </div>
    ${edit ? `<div class="form-row mt"><input class="input" id="lp-note" aria-label="Why" placeholder="Why (kept in the history and the audit log)">${btn('Save limits and model choices', 'saveLlmPolicy', [], 'primary')}</div><div id="lpout"></div>` : `<div class="small muted mt">Only an administrator changes these.</div>`}
    <div class="grid g-2e mt">
      ${card('Who used it (last 30 days)', table(['Person', {h: 'Last hour', num: 1}, {h: 'Today', num: 1}, {h: '30 days', num: 1}, {h: 'Calls', num: 1}], u.users.map(x => `<tr><td class="small">${esc(x.user)}</td><td class="num small">${tok(x.hour)}</td><td class="num small">${tok(x.today)}</td><td class="num small">${tok(x.period)}</td><td class="num small">${nf(x.calls)}</td></tr>`), {flush: true, empty: 'No one has asked the model for anything yet.'}))}
      ${card('Recent model calls', `<div class="form-row" style="margin-bottom:8px"><select id="lc-wf" aria-label="Feature"><option value="">Every feature</option>${Object.keys(pol.workflows).map(w => `<option>${esc(w)}</option>`).join('')}</select>
        <select id="lc-st" aria-label="Outcome"><option value="">Every outcome</option>${['ok', 'error', 'auth_error', 'unparseable', 'user_limit', 'daily_budget_exceeded', 'budget_exceeded', 'disabled_by_policy', 'circuit_open'].map(s => `<option>${s}</option>`).join('')}</select>${btn('Show', 'loadCalls', [], 'sm')}</div><div id="lcalls"></div>`, {sub: 'open one to see its prompt, answer and what the evidence check removed'})}
      ${card('History', table(['Version', 'By', 'When', 'Why'], pol.history.map(h => `<tr><td class="mono">#${esc(h.id)}</td><td class="small">${esc(h.set_by)}</td><td class="mono small muted">${dt(h.created_at)}</td><td class="small">${esc(h.note || '')}</td></tr>`), {flush: true, empty: 'Defaults in force - nothing changed yet.'}))}
    </div>`));
}
async function loadCalls() {
  const q = new URLSearchParams({limit: '50'}); if ($('#lc-wf').value) q.set('workflow', $('#lc-wf').value); if ($('#lc-st').value) q.set('status', $('#lc-st').value);
  const xs = await api('/api/v1/admin/llm/calls?' + q.toString());
  $('#lcalls').innerHTML = table(['When', 'Feature', 'Outcome', {h: 'Tokens', num: 1}, ''], xs.map(c => `<tr><td class="mono small">${dt(c.ts)}</td><td class="mono small">${esc(c.workflow)}<div class="t-sub">${esc(c.actor || 'scheduled')} · ${esc(c.requested_model || c.tier || '')}</div></td>
    <td>${status(c.status === 'ok' ? 'ok' : 'medium', c.status)}${c.claims_dropped ? `<div class="t-sub">${nf(c.claims_dropped)} removed</div>` : ''}</td><td class="num small">${nf((c.prompt_tokens || 0) + (c.completion_tokens || 0))}</td>
    <td>${c.trace_id ? `<a href="#/trace/${encodeURIComponent(c.trace_id)}">Trace</a>` : ''}</td></tr>`), {flush: true, empty: 'No model calls match'});
}
async function checkModels() {
  const r = await post('/api/v1/admin/llm/models/check', {models: window.__aiInUse});
  window.__aiInUse.forEach((n, i) => { const x = r.results.find(y => y.model === n), el = $('#mchk-' + i); if (!el || !x) return;
    el.innerHTML = x.ok ? `${status('ok', 'Yes')}<div class="t-sub">${nf(x.latency_ms)} ms${x.answered_by ? ' · ' + esc(x.answered_by) : ''}</div>` : `${status('high', 'No')}<div class="t-sub" style="white-space:normal">${esc(x.detail || '')}</div>`; });
  toast(`${r.results.filter(x => x.ok).length} of ${r.results.length} models answered`);
}
async function saveLlmPolicy() {
  const pol = window.__llmpol, P = JSON.parse(JSON.stringify(pol.policy));
  const num = (id, fl) => { const v = ($('#' + id).value || '').trim(); if (v === '') return null; const n = fl ? parseFloat(v) : parseInt(v, 10); return Number.isNaN(n) ? v : n; };
  P.monthly_tokens = num('lp-month') ?? 0; P.daily_tokens = num('lp-day') ?? 0; P.alert_at = num('lp-alert', true) ?? 0.8;
  P.max_output_tokens = {small: num('lp-cs'), large: num('lp-cl')};
  $('#lpout').innerHTML = '';
  const names = new Set(pol.models.map(m => m.name)), bad = [];   // a typed model name must be one the provider offers
  [...Object.keys(pol.workflows).map(w => 'wt-' + w), 'cd-small', 'cd-large'].forEach(id => { const el = $(`[id="${id}"]`); if (el && el.value.trim() && !names.has(el.value.trim())) bad.push(el.value.trim()); });
  if (bad.length) { $('#lpout').innerHTML = `<div class="callout danger mt"><div class="small">Not a model the provider offers: ${esc(bad.join(', '))}. Pick one from the list, or leave the box empty for the default.</div></div>`; return; }
  P.prices = Object.fromEntries(Object.entries(P.prices || {}).filter(([n]) => names.has(n)));
  window.__aiInUse.forEach((n, i) => { P.prices[n] = {input: num('mpi-' + i, true) ?? 0, output: num('mpo-' + i, true) ?? 0}; });
  delete P.models; delete P.default_models;
  P.user_default = {hourly_tokens: num('lu-h') ?? 0, daily_tokens: num('lu-d') ?? 0};
  P.roles = {}; pol.roles.forEach(r => { const h = num('rh-' + r), d = num('rd-' + r); if (h != null || d != null) P.roles[r] = {...(h != null ? {hourly_tokens: h} : {}), ...(d != null ? {daily_tokens: d} : {})}; });
  P.users = {}; ($('#lusers').value || '').split('\n').map(l => l.trim()).filter(Boolean).forEach(l => { const [who, h, d] = l.split('|').map(x => (x || '').trim()); const o = {}; if (h !== '') o.hourly_tokens = parseInt(h, 10); if (d !== '' && d !== undefined) o.daily_tokens = parseInt(d, 10); P.users[who] = o; });
  P.workflows = {}; Object.keys(pol.workflows).forEach(w => { const t = $(`[id="wt-${w}"]`), m = $(`[id="wm-${w}"]`), e = $(`[id="we-${w}"]`), fo = $(`[id="wf-${w}"]`); if (!t) return; const r = {};
    if (t.value.trim()) r.model = t.value.trim(); if ((m.value || '').trim()) r.max_output_tokens = parseInt(m.value, 10); if (!e.checked) r.enabled = false; if (fo && !fo.checked) r.follow = false; if (Object.keys(r).length) P.workflows[w] = r; });
  P.chosen_defaults = {}; ['small', 'large'].forEach(k => { const v = (($('#cd-' + k) || {}).value || '').trim(); if (v) P.chosen_defaults[k] = v; });
  P.auto_upgrade = !!($('#lp-auto') || {}).checked; delete P.adopted;
  try { await post('/api/v1/admin/llm/policy', {policy: P, note: $('#lp-note').value.trim()}); toast('AI usage policy saved - in force for the next model call'); AiUsage(); }
  catch (e) { let d; try { d = JSON.parse(e.message).detail; } catch (x) { d = null; } if (d) $('#lpout').innerHTML = `<div class="callout danger mt"><div class="small">${esc(d)}</div></div>`; }
}

// ================================================================= Policy
async function Policy() {
  const __g = GEN;
  const [p, cat, h] = await Promise.all([api('/api/v1/policy'), api('/api/v1/actions/catalog'), api('/health')]);
  setMainG(__g, page('Automation policy', `Versioned autonomy policy (active version ${esc(p.active_version || 'default')}). L0 observe · L1 enrich · L2 recommend · L3 approve · L4 autonomous. Destructive actions are never autonomous.`, '',
    `<div class="grid g-2">
      ${card('Actions', table(['Action', 'Executes via', 'Level', 'Properties'], cat.map(a => `<tr><td class="mono small">${esc(a.action_type)}</td><td class="small muted" style="white-space:normal;overflow-wrap:anywhere">${esc(String(a.tool || "").split(",").join(", "))}</td>
        <td><span class="chip plain ${a.level >= 4 ? 'high' : a.level === 3 ? 'medium' : ''}">L${a.level}</span></td><td class="small">${a.destructive ? chip('destructive', 'high plain') : ''} ${a.reversible ? chip('reversible', 'ok plain') : ''}</td></tr>`)), {flush: true})}
      <div class="stack">
        ${card('Kill switch', `<p class="small" style="margin-top:0">Halts every automated action on all replicas immediately. Stored durably; survives restarts.</p>
          <div class="inline">${h.kill_switch ? status('critical', 'Automation halted') : status('ok', 'Automation active')}</div>
          ${can('kill_switch') ? `<div class="inline mt">${h.kill_switch ? btn('Release', 'kill', [false]) : btn('Engage kill switch', 'kill', [true], 'danger')}</div>` : ''}`)}
        ${card('Pending policy changes', p.proposals.map(x => `<div class="list-row"><div class="grow small">#${esc(x.id)} by ${esc(x.proposed_by)}<div class="t-sub">${esc(x.note)}</div></div>${can('approve_policy') ? btn('Approve', 'approvePolicy', [x.id], 'sm primary') : ''}</div>`).join('') || empty('No proposals'), {sub: 'proposer cannot approve'})}
      </div>
    </div>`));
}
async function kill(on) { await post('/api/v1/kill-switch?on=' + on); toast(on ? 'Kill switch engaged - all automated actions halted' : 'Kill switch released'); refreshStatus(); Policy(); }
async function approvePolicy(id) { await post(`/api/v1/policy/proposals/${id}/approve`); toast('Policy version activated'); Policy(); }

// ================================================================= Reports
async function Reports() {
  const __g = GEN;
  const [tp, llmSt, cases, rs] = await Promise.all([api('/api/v1/reports/templates'), api('/api/v1/llm/status'), api('/api/v1/cases'), api('/api/v1/reports/style')]);
  window.__rcases = cases.filter(c => c.status !== 'closed' && ['critical', 'high'].includes(c.severity));
  const kinds = [['daily_exposure', 'Daily exposure report', 'Word · VM-F13', 'vulnerability'], ['weekly_vm', 'Weekly vulnerability report', 'Word · VM-F13', 'vulnerability'],
    ['weekly_mgmt', 'Management deck', 'PowerPoint · all domains', '*']];
  const writer = llmSt.configured ? `Narrative is written by the approved AI model from computed figures; every sentence must cite a figure or it is removed.`
    : 'No LLM is configured, so narrative uses deterministic templates. Configure an approved LLM endpoint for richer prose; the figures are identical either way.';
  const tcard = t => card(esc(t.title), `<p class="small muted" style="margin-top:0">${esc(t.description || '')}</p>
      <div class="small" style="margin-bottom:10px"><span class="tag">${t.format === 'pptx' ? 'PowerPoint' : 'Word'}</span><span class="tag">${esc(t.audience)}</span><span class="tag">last ${esc(t.days)} day(s)</span><span class="tag">${t.sections.length} section(s)</span></div>
      ${t.needs_case ? caseSelect('rc-' + t.id) : ''}${btn('Generate', 'buildTemplate', [t.id], 'primary', 'download')}`, {sub: t.standard ? 'standard' : 'saved · ' + esc(t.created_by || '')});
  setMainG(__g, page('Reports', 'Standard reports are preconfigured; any other report can be described in words. Figures are always computed in code from the platform records.', '',
    `<div class="callout info">${writer}</div>
    ${card('Describe a report', `<div class="stack" style="gap:10px"><textarea id="rq" rows="3" placeholder="e.g. A one-page board brief on phishing and supplier risk this quarter, as slides"></textarea>
      <div class="inline">${btn('Plan report', 'reportPlan', [], 'primary')}<span class="small muted">You review the plan before anything is generated. Sections come only from the data catalogue (${tp.sources.length} sources).</span></div></div><div id="rplan"></div>`)}
    <div id="rout"></div>
    <h2 class="section-h">Standard reports</h2><div class="grid g-3">${tp.templates.filter(t => t.standard).map(tcard).join('')}</div>
    ${tp.templates.some(t => !t.standard) ? `<h2 class="section-h">Saved reports</h2><div class="grid g-3">${tp.templates.filter(t => !t.standard).map(tcard).join('')}</div>` : ''}
    <h2 class="section-h">Exports</h2><div class="grid g-3">${kinds.filter(([, , , d]) => d === '*' ? window.ME.domains.includes('*') : inDomain(d)).map(([k, t, s]) => card(t, `<p class="small muted" style="margin-top:0">${esc(s)}</p>${btn('Generate', 'report', [k], '', 'download')}`)).join('')}
      ${can('export_evidence') ? card('Compliance evidence pack', `<p class="small muted" style="margin-top:0">Control tests, evidence JSON, chained audit export and summary (ZIP) · U17</p>${btn('Generate pack', 'compliancePack', [], '', 'download')}<div id="comp"></div>`) : ''}
      ${can('export_evidence') ? card('Audit export', `<p class="small muted" style="margin-top:0">Full hash-chained audit log as JSON Lines with verification, for archiving or SIEM. More formats and filters on the Audit log screen.</p>${btn('Export', 'dl', ['/api/v1/audit/export'], '', 'download')}`) : ''}
    </div>
    <h2 class="section-h">Report style</h2>${styleCard(rs)}`));
}
function styleCard(rs) {
  const S = rs.style, F = S.files || {}, manage = can('manage_report_style');
  const sw = c => `<span style="display:inline-block;width:14px;height:14px;border-radius:3px;vertical-align:-2px;background:#${esc(c)};border:1px solid var(--border)"></span>`;
  const part = (slot, label) => { const f = F[slot]; return `<div class="list-row"><div class="grow"><div class="t-title">${esc(label)}</div>
      <div class="t-sub">${f ? `${esc(f.name)} · ${esc(f.detail)} · ${esc(f.by)} ${dt(f.at)}` : 'house style'}</div></div>${manage && f ? btn('Remove', 'styleRemove', [slot], 'sm ghost') : ''}</div>`; };
  const field = (id, label, v, ph, extra = '') => `<label class="small" for="${id}">${label}</label><input class="input" id="${id}" value="${esc(v || '')}" placeholder="${esc(ph || '')}"${manage ? '' : ' readonly'}${extra}>`;
  return `<div class="stack">
    ${card('What every report looks like', `<p class="small muted" style="margin-top:0">Applied to every Word report and PowerPoint deck - standard, described and scheduled - and the audit trail report. Figures and citations never change; only the look and, for model-written text, the wording.</p>
      ${part('word', 'Word template')}${part('deck', 'PowerPoint template (16:9)')}${part('logo', 'Logo')}
      <div class="list-row"><div class="grow"><div class="t-title">Writing guide</div><div class="t-sub">${S.guide ? `${nf(S.guide.length)} characters - used when the model writes report narrative` : 'none - the model writes in plain report English'}</div></div>${manage && S.guide ? btn('Remove', 'styleRemove', ['guide'], 'sm ghost') : ''}</div>
      <div class="list-row"><div class="grow"><div class="t-title">Brand</div><div class="t-sub">${esc(S.organisation || 'CyberDome')} · ${sw(S.primary)} ${sw(S.accent)} · ${esc(S.font)} · ${esc(S.classification)}</div></div></div>
      <div class="inline mt" style="gap:8px;flex-wrap:wrap">${btn('Preview in Word', 'dl', ['/api/v1/reports/style/preview?format=docx'], '', 'download')}${btn('Preview as slides', 'dl', ['/api/v1/reports/style/preview?format=pptx'], '', 'download')}${manage && rs.custom ? btn('Back to the house style', 'styleReset', [], 'ghost') : ''}</div>`,
      {sub: rs.version ? `version ${esc(rs.version)}` : 'house style'})}
    ${manage ? card('Customise', `<div class="stack" style="gap:10px">
      <label class="small" for="st-file"><b>Upload</b> a Word template (.docx / .dotx), a PowerPoint template (.pptx / .potx), a logo (.png / .jpg), a writing guide or skill (.md / .txt), brand settings (brand.json / .yaml) - or a <b>.zip style pack</b> with any of them.</label>
      <input type="file" id="st-file" class="input" style="padding:5px" accept=".docx,.dotx,.pptx,.potx,.png,.jpg,.jpeg,.md,.markdown,.txt,.json,.yaml,.yml,.zip">
      <div class="inline" style="gap:8px">${btn('Upload', 'styleUpload', [], 'primary')}<span class="small muted">Checked before use: macros, document-type declarations and oversized files are refused; a deck template must be 16:9.</span></div>
      <div id="st-out"></div>
      <div class="grid g-2" style="gap:10px">
        <div class="stack" style="gap:4px">${field('st-org', 'Organisation name (header and footer)', S.organisation, 'CyberDome', ' maxlength="80"')}</div>
        <div class="stack" style="gap:4px">${field('st-cls', 'Classification line', S.classification, '', ' maxlength="80"')}</div>
        <div class="stack" style="gap:4px">${field('st-pri', 'Primary colour (hex)', S.primary, '1F2A44', ' maxlength="7"')}</div>
        <div class="stack" style="gap:4px">${field('st-acc', 'Accent colour (hex)', S.accent, '2563EB', ' maxlength="7"')}</div>
        <div class="stack" style="gap:4px">${field('st-font', 'Font', S.font, 'Calibri', ' maxlength="40"')}</div>
        <div class="stack" style="gap:4px">${field('st-foot', 'Footer text', S.footer, 'The house footer', ' maxlength="160"')}</div>
      </div>
      <label class="small" for="st-guide">Writing guide - tone, terms and wording for model-written narrative (it cannot change a fact, a figure or a citation)</label>
      <textarea id="st-guide" rows="5" maxlength="8000" placeholder="e.g. Write for executives. British English. Say 'incident', never 'breach', unless confirmed. Lead with the business impact.">${esc(S.guide || '')}</textarea>
      <div class="form-row"><input class="input" id="st-note" maxlength="500" aria-label="Why" placeholder="Why (kept in the history and the audit log)">${btn('Save', 'styleSave', [], 'primary')}</div></div>`, {sub: 'leads and administrators · every change is versioned and audited'}) : ''}
  </div>`;
}
async function styleUpload() {
  const f = $('#st-file').files[0]; if (!f) { toast('Choose a file first', true); return; }
  if (f.size > 15e6) { toast('The file is larger than 15 MB', true); return; }
  const bytes = new Uint8Array(await f.arrayBuffer()); let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  const r = await post('/api/v1/reports/style/upload', {content_b64: btoa(bin), filename: f.name, note: $('#st-note').value.trim()});
  toast('Report style updated');
  await Reports();
  const out = $('#st-out'); if (out) out.innerHTML = `<div class="callout info"><div class="small">Applied: ${r.applied.map(a => `<b>${esc(a.slot)}</b> from ${esc(a.file)} (${esc(a.detail)})`).join('; ')}. Use <i>Preview</i> to see it.</div></div>`;
}
async function styleSave() {
  const v = id => $('#' + id).value.trim();
  await post('/api/v1/reports/style', {organisation: v('st-org'), classification: v('st-cls'), primary: v('st-pri'), accent: v('st-acc'),
    font: v('st-font'), footer: v('st-foot'), guide: $('#st-guide').value, note: v('st-note')});
  toast('Report style saved'); Reports();
}
async function styleRemove(slot) { await post('/api/v1/reports/style/remove', {slot}); toast('Removed - the house style applies to that part'); Reports(); }
async function styleReset() {
  if (!confirm('Go back to the house style? Templates, logo, brand and writing guide stop applying (the history keeps them).')) return;
  await post('/api/v1/reports/style/reset', {}); toast('Back to the house style'); Reports();
}
function caseSelect(id) {
  const cs = window.__rcases || [];
  if (!cs.length) return '<p class="small muted">No open critical or high case to report on.</p>';
  return `<select id="${esc(id)}" style="width:100%;margin-bottom:10px" aria-label="Case">${cs.map(c => `<option value="${esc(c.id)}">${esc(cap(c.severity))} · ${esc(c.title)}</option>`).join('')}</select>`;
}
async function reportPlan() {
  const q = ($('#rq').value || '').trim();
  if (q.length < 3) { toast('Describe the report first', true); return; }
  $('#rplan').innerHTML = '<div class="skeleton" style="margin-top:12px"></div>';
  const sp = await post('/api/v1/reports/plan', {request: q});
  window.__plan = sp;
  $('#rplan').innerHTML = `<div class="plan-box"><div class="t-title">${esc(sp.title)}</div>
      <div class="t-sub">${esc(sp.audience)} · ${sp.format === 'pptx' ? 'PowerPoint' : 'Word'} · last ${esc(sp.days)} day(s) · planned by ${sp.planner === 'llm' ? 'the LLM (catalogue sources only)' : 'keyword rules (no LLM)'}</div>
    <ol class="plan-secs">${sp.sections.map(x => `<li><b>${esc(x.title)}</b> <span class="tag">${esc(x.source)}</span><div class="small muted">${esc(x.instruction)}</div></li>`).join('')}</ol>
    <div class="inline">${btn('Generate', 'buildPlanned', [], 'primary', 'download')}${btn('Save as template', 'savePlanned', [])}</div></div>${llmNotice(sp)}`;
}
async function buildPlanned() { if (window.__plan) await runBuild({spec: window.__plan}); }
async function savePlanned() {
  if (!window.__plan) return;
  await post('/api/v1/reports/templates', {spec: window.__plan});
  toast('Saved to your reports');
  render();
}
async function buildTemplate(id) {
  const sel = $('#rc-' + id);
  await runBuild({template_id: id, case_id: sel ? sel.value : null});
}
async function runBuild(body) {
  toast('Generating…');
  $('#rout').innerHTML = card('Generating report', '<div class="skeleton"></div><div class="skeleton"></div>');
  let r;
  try { r = await post('/api/v1/reports/build', body); } catch (e) { $('#rout').innerHTML = ''; throw e; }
  $('#rout').innerHTML = card(esc(r.title), `${llmNotice(r)}<div class="small muted" style="margin-bottom:10px">Narrative: ${esc(r.writer)}${r.skipped.length ? ` · skipped: ${r.skipped.map(x => esc(x.source + ' (' + x.reason + ')')).join(', ')}` : ''}</div>
    ${r.sections.map(x => `<div class="rep-sec"><h3>${esc(x.title)} <span class="tag">${esc(x.writer)}</span></h3><p>${esc(x.narrative)}</p>
      <details><summary class="small">Figures (${x.facts.length})</summary><dl class="kv">${x.facts.map(([k, v], i) => `<dt>F${i + 1} · ${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></details></div>`).join('')}`,
    {right: btn('Download ' + (r.format === 'pptx' ? 'PowerPoint' : 'Word'), 'dl', ['/api/v1/reports/' + r.id + '/download'], 'primary', 'download')});
  $('#rout').scrollIntoView({behavior: 'smooth', block: 'start'});
}
async function report(kind) { toast('Generating…'); const r = await post('/api/v1/reports/' + kind); await dl('/api/v1/reports/' + r.id + '/download'); }
async function compliancePack() {
  toast('Building evidence pack…');
  const r = await post('/api/v1/reports/compliance');
  $('#comp').innerHTML = `<div class="callout ${r.summary.failed ? '' : 'info'}">${r.summary.passed} of ${r.summary.tests} control tests passed${r.summary.failed ? ` · ${r.summary.failed} need attention` : ''}.</div>`;
  await dl('/api/v1/reports/' + r.id + '/download');
}

// ================================================================= Access
async function Access() {
  const __g = GEN;
  const me = window.ME;
  const mine = card('Your access', `<dl class="kv"><dt>Signed in as</dt><dd>${esc(me.name)}</dd><dt>Roles</dt><dd>${esc(me.roles.join(', ') || 'none')}</dd>
    <dt>Data scope</dt><dd>${esc(me.domains.includes('*') ? 'All domains' : me.domains.join(', '))}</dd><dt>MFA</dt><dd>${me.mfa ? 'Yes' : 'No - approvals are disabled'}</dd>
    <dt>Permissions</dt><dd>${me.permissions.map(p => `<span class="tag">${esc(p)}</span>`).join('')}</dd></dl>`);
  if (!can('manage_access')) { setMainG(__g, page('Access', 'Access management requires the administrator role with MFA.', '', mine)); return; }
  const [grants, keys, perms] = await Promise.all([api('/api/v1/admin/roles'), api('/api/v1/admin/api-keys'), api('/api/v1/admin/permissions')]);
  setMainG(__g, page('Access', 'Time-bound, domain-scoped role grants on top of Entra roles; service-account keys for integrations. Nobody can change their own access; lead, admin and automation admin grants need a second administrator and at most 90 days.', '',
    `<div class="grid g-2e">
      ${card('Role assignments', table(['Principal', 'Role', 'Scope', 'Expires', ''], grants.map(g => `<tr><td><div class="t-title">${esc(g.principal_id)}</div><div class="t-sub">${esc(g.reason)} · by ${esc(g.granted_by)}</div></td>
        <td>${esc(cap(g.role))}</td><td class="small">${esc(g.domains.includes('*') ? 'All domains' : g.domains.join(', '))}</td><td class="mono small">${day(g.expires_at) === '–' ? 'never' : day(g.expires_at)}</td><td>${g.status === 'proposed' ? `<span class="tag">Awaiting a second admin</span>${g.granted_by !== me.id ? btn('Approve', 'approveGrant', [g.id], 'sm primary') : ''}` : ''}${btn('Revoke', 'revokeGrant', [g.id], 'sm danger')}</td></tr>`), {empty: 'No platform grants - roles come from Entra.'}) +
        `<div class="card-b" style="border-top:1px solid var(--border)"><div class="form-row">
          <input class="input" id="gp" placeholder="user@company.com"><select id="gr">${['analyst', 'lead', 'ciso', 'auditor', 'automation_admin', 'admin'].map(r => `<option value="${r}">${roleName(r)}</option>`).join('')}</select>
          <select id="gd"><option value="*">All domains</option><option value="phishing">Phishing</option><option value="incident">Incident</option><option value="vulnerability">Vulnerability</option></select>
          <input class="input" id="gdays" placeholder="Days (blank = none)" style="flex:0 1 150px"></div><div class="form-row" style="margin-top:8px"><input class="input" style="flex:1" id="greason" placeholder="Justification (required)">${btn('Grant', 'grant', [], 'primary')}</div></div>`, {flush: true})}
      ${card('Service accounts', table(['Name', 'Roles', 'Expires', 'Last used', ''], keys.map(k => `<tr><td class="t-title">${esc(k.name)}</td><td class="small">${esc(k.roles.map(cap).join(', '))}<div class="t-sub">${esc(k.domains.includes('*') ? 'All domains' : k.domains.join(', '))}</div></td>
        <td class="mono small">${day(k.expires_at)}</td><td class="mono small muted">${dt(k.last_used_at)}</td><td>${k.active ? btn('Revoke', 'revokeKey', [k.id], 'sm danger') : '<span class="muted small">Inactive</span>'}</td></tr>`), {empty: 'No service accounts'}) +
        `<div class="card-b" style="border-top:1px solid var(--border)"><div class="inline"><input class="input" style="flex:1" id="kn" placeholder="Name, e.g. prometheus"><select id="kr"><option value="auditor">Auditor</option><option value="analyst">Analyst</option><option value="automation_admin">Automation admin</option></select>${btn('Create key', 'newKey', [], 'primary')}</div><div id="kout"></div></div>`, {flush: true, sub: 'can never approve actions'})}
    </div>
    <div class="grid g-2e mt">${mine}${card('Role permissions', table(['Role', 'Permissions'], Object.entries(perms).map(([r, ps]) => `<tr><td class="t-title">${r.startsWith('_') ? '<span style="color:var(--crit)">Never granted to service accounts</span>' : esc(roleName(r))}</td><td>${ps.map(p => `<span class="tag">${esc(p)}</span>`).join('')}</td></tr>`)), {flush: true})}</div>`));
}
async function grant() {
  await post('/api/v1/admin/roles', {principal_id: $('#gp').value.trim(), role: $('#gr').value, domains: [$('#gd').value], days: parseInt($('#gdays').value, 10) || null, reason: $('#greason').value.trim()});
  toast(['lead', 'admin', 'automation_admin'].includes($('#gr').value) ? 'Grant proposed - a second administrator must approve it' : 'Access granted'); Access();
}
async function approveGrant(id) { await post('/api/v1/admin/roles/' + id + '/approve', {note: ''}); toast('Grant approved'); Access(); }
async function revokeGrant(id) { await api('/api/v1/admin/roles/' + id, {method: 'DELETE'}); toast('Grant revoked'); Access(); }
async function revokeKey(id) { await api('/api/v1/admin/api-keys/' + id, {method: 'DELETE'}); toast('Key revoked'); Access(); }
async function newKey() {
  const r = await post('/api/v1/admin/api-keys', {name: $('#kn').value.trim() || 'service', roles: [$('#kr').value], days: 90});
  await Access();
  $('#kout').innerHTML = `<div class="callout">Copy this key now - it is shown only once.&nbsp;<code style="word-break:break-all">${esc(r.api_key)}</code></div>`;
}

// ================================================================= Audit
async function Audit() {
  const __g = GEN;
  const all = window.ME.domains.includes('*');
  const [v, xs, info] = await Promise.all([api('/api/v1/audit/verify'), api('/api/v1/audit?limit=300'), api('/api/v1/audit/info')]);
  const lv = info.last_full_verification;
  const every = s => s % 3600 ? `${Math.round(s / 60)} minutes` : s === 3600 ? 'hour' : `${s / 3600} hours`;
  const about = card('About this audit log', `<dl class="kv">
      <dt>Records</dt><dd>${nf(info.records)}${info.first_ts ? ` · ${dt(info.first_ts)} to ${dt(info.last_ts)} UTC` : ''}</dd>
      <dt>Recorded by</dt><dd>${Object.entries(info.by_actor_type).map(([k, n]) => `${esc(cap(k))} ${nf(n)}`).join(' · ') || '–'}</dd>
      <dt>Last full check</dt><dd>${lv ? (lv.ok ? `Verified up to #${esc(lv.seq)} at ${dt(lv.at)} UTC` : `<b>Broken</b> at #${esc(lv.first_bad_seq)}`) : 'not run yet'}${info.self_check_seconds ? ` · runs every ${every(info.self_check_seconds)} with the self-check; the health check verifies newer records` : ''}</dd>
      <dt>Retention</dt><dd>${esc(cap(info.retention.audit))}.</dd>
      <dt>Who can see it</dt><dd>Read: ${info.access.read.map(r => esc(roleName(r))).join(', ')} · export: ${info.access.export.map(r => esc(roleName(r))).join(', ')}<div class="t-sub">${esc(cap(info.access.scope))}.</div></dd>
    </dl>
    <h3 class="small strong" style="margin:14px 0 6px">What it records</h3>${info.by_category.map(c => `<span class="tag">${esc(c.category)} ${nf(c.records)}</span>`).join(' ') || empty('Nothing yet')}
    <h3 class="small strong" style="margin:14px 0 6px">How it is protected</h3><ul class="small" style="margin:0;padding-left:18px">${info.protection.map(x => `<li>${esc(x)}</li>`).join('')}</ul>
    <h3 class="small strong" style="margin:14px 0 6px">How long other data is kept</h3>
    ${table(['Data', {h: 'Kept (days)', num: 1}, 'Note'], info.retention.other.map(r => `<tr><td class="small" style="white-space:normal">${esc(r.data)}</td><td class="num">${r.days == null ? 'always' : nf(r.days)}</td><td class="small muted" style="white-space:normal">${esc(r.note)}</td></tr>`))}
    <div class="t-sub">The retention job runs every ${every(info.retention.job_seconds || 86400)}; every run is recorded in this log.</div>`, {sub: 'read from the log and the settings in force'});
  const exp = can('export_evidence') && all ? card('Export the audit trail', `<div class="stack" style="gap:10px">
      <label class="small" for="ax-f">Format</label><select id="ax-f">${info.formats.map(f => `<option value="${esc(f.format)}">${esc(f.label)}</option>`).join('')}</select>
      <div class="inline" style="gap:10px;flex-wrap:wrap"><label class="small">From (UTC) <input type="date" class="input" id="ax-from"></label><label class="small">To, inclusive <input type="date" class="input" id="ax-to"></label></div>
      <input class="input" id="ax-ev" maxlength="64" aria-label="Event type" placeholder="Event type (optional), e.g. action.approved or case.*">
      <input class="input" id="ax-actor" maxlength="256" aria-label="Actor" placeholder="Actor (optional), e.g. lena@acme-demo.com">
      <div>${btn('Download', 'auditExport', [], 'primary', 'download')}</div>
      <div class="t-sub">Leave the filters empty for the whole log. Every format but Word carries each record's hash, so an unfiltered export can be re-verified outside the platform; Word is a readable report with the first ${nf(info.docx_max_rows)} records. Each export is itself recorded here.</div></div>`)
    : card('Export the audit trail', empty(all ? 'Exports need the export_evidence permission (lead, administrator or auditor).' : 'Exports need all-domain access: the whole chain is needed to verify it.'));
  setMainG(__g, page('Audit log', 'Append-only and hash-chained: every retrieval, inference, recommendation, approval and action, attributed to an agent or a person.',
    v.ok ? `<span class="status-pill"><span class="dot"></span>Chain verified · ${nf(v.records)} records in the full log${all ? '' : ' (you see those about your domains)'}</span>` : `<span class="status-pill halt"><span class="dot"></span>Chain broken at #${esc(v.first_bad_seq)}</span>`,
    `<div class="grid g-2 mb">${about}${exp}</div>` + card('Latest records',table([{h: '#', num: 1}, 'Time', 'Actor', 'Event', 'Subject', 'Trace'], xs.map(x => `<tr><td class="num mono small muted">${x.seq}</td><td class="mono small">${dt(x.ts)}</td>
      <td class="small">${esc(x.actor_type)} · ${esc(x.actor_id)}</td><td class="mono small">${esc(x.event_type)}</td><td class="small muted">${esc(x.subject_type)} ${esc(x.subject_id)}</td>
      <td class="mono small">${x.trace_id && window.ME.domains.includes('*') ? `<a href="#/trace/${encodeURIComponent(x.trace_id)}" title="Everything this request or job did">${esc(x.trace_id.slice(0, 14))}…</a>` : ''}</td></tr>`)), {flush: true, sub: 'the newest 300 · a trace links every record one request or job run caused'})));
}
function auditExport() {
  const q = new URLSearchParams({format: $('#ax-f').value});
  [['start', '#ax-from'], ['end', '#ax-to'], ['event_type', '#ax-ev'], ['actor_id', '#ax-actor']].forEach(([k, s]) => { const x = $(s).value.trim(); if (x) q.set(k, x); });
  return dl('/api/v1/audit/export?' + q);
}

// ================================================================= Watch lists
const WL = {block: 'Block list', exception: 'Exception list'};
const wlBadges = ls => (ls || []).map(l => ` <span class="chip ${l === 'block' ? 'critical' : 'ok'}" style="margin-left:4px">${esc(WL[l] || l)}</span>`).join('');
function wlCallout(ms) {
  if (!(ms || []).length) return '';
  return ['block', 'exception'].map(k => [k, ms.filter(m => m.list === k)]).filter(([, xs]) => xs.length).map(([k, xs]) =>
    `<div class="callout ${k === 'block' ? 'danger' : 'info'}" style="margin-bottom:12px"><div><b>${k === 'block' ? 'On the block list' : 'On the exception list'}</b> - this case involves ${xs.length === 1 ? 'an entry' : `${xs.length} entries`} on the organisation's ${esc(WL[k].toLowerCase())}:
      <ul class="small" style="margin:6px 0 4px;padding-left:18px">${xs.map(m => `<li><b>${m.kind === 'asset' || m.kind === 'identity' ? entLink(m.entity_id, m.name) : esc(m.name)}</b> (${esc(m.role)}) · matched on ${esc(m.matched_on)} · entry <span class="mono">${esc(m.entry.written || m.entry.value)}</span> (${esc(m.entry.kind_label)})${m.entry.note ? ` - “${esc(m.entry.note)}”` : ''} · added by ${esc(m.entry.added_by)} on ${day(m.entry.added_at)}</li>`).join('')}</ul>
      <div class="t-sub">Context only: it does not change the severity, verdict or recommended actions.${k === 'exception' ? ' An exception does not clear the case - judge it on the evidence.' : ''}</div></div></div>`).join('');
}
async function Watchlists() {
  const __g = GEN;
  const r = await api('/api/v1/watchlists');
  const manage = can('manage_watchlists'), SHOW = 300;
  const what = {block: 'Users, hosts, addresses and indicators the SOC wants called out wherever they appear - a case involving one says so in red.',
    exception: 'Known exceptions - test accounts, scanners, approved tools. A case involving one says so, so the analyst knows; it is still investigated in full.'};
  const listCard = l => card(`${esc(l.label)} <span class="muted">(${nf(l.count)})</span>`,
    `<div class="small muted" style="padding:12px 16px 4px">${esc(what[l.name])}${Object.keys(l.by_kind).length ? ` · ${Object.entries(l.by_kind).map(([k, n]) => `${nf(n)} ${esc(r.kinds[k] || k)}`).join(', ')}` : ''}</div>` +
    table(['Value', 'Type', 'Note', 'From', 'Added', ''], l.entries.slice(0, SHOW).map(e => `<tr><td class="mono small" style="overflow-wrap:anywhere;max-width:280px">${esc(e.value)}</td><td class="small">${esc(e.kind_label)}</td>
      <td class="small" style="white-space:normal">${esc(e.note)}</td><td class="small muted" style="white-space:normal">${esc(e.source)}</td><td class="small muted">${esc(e.added_by)}<br>${day(e.added_at)}</td>
      <td>${manage ? btn('Remove', 'wlRemove', [e.id, e.value], 'sm ghost') : ''}</td></tr>`), {empty: 'Nothing on this list yet.'}) +
    (l.count > SHOW ? `<div class="t-sub" style="padding:8px 16px">The first ${nf(SHOW)} of ${nf(l.count)} are shown - export the list for all of them.</div>` : ''),
    {flush: true, right: btn('Export CSV', 'dl', [`/api/v1/watchlists/${l.name}/export`], 'sm', 'download')});
  const up = manage ? card('Upload a list', `<div class="stack" style="gap:10px">
      <div class="inline" style="gap:10px;flex-wrap:wrap"><select id="wl-list" aria-label="List">${Object.entries(WL).map(([k, v]) => `<option value="${k}">${v}</option>`).join('')}</select>
        <select id="wl-mode" aria-label="How"><option value="add">Add the file's entries to the list</option><option value="replace">Replace the list with the file</option></select></div>
      <input type="file" id="wl-file" class="input" style="padding:5px" aria-label="Excel or CSV file" accept=".xlsx,.csv,.txt,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,text/csv">
      <input class="input" id="wl-note" maxlength="500" aria-label="Why" placeholder="Why (kept in the audit log; the note for rows that have none)">
      <div class="inline" style="gap:8px">${btn('Preview', 'wlUpload', [true], '')}${btn('Upload', 'wlUpload', [false], 'primary')}</div>
      <div class="t-sub">Excel (.xlsx - every sheet is read) or CSV, up to ${nf(r.max_file_mb)} MB and ${nf(r.max_entries)} entries a list. A header row names the columns:
        <b>Username</b>, <b>Email</b>, <b>Hostname</b>, <b>IP address</b>, <b>Domain</b>, <b>URL</b>, <b>Hash</b> - or <b>Value</b> with a <b>Type</b> column - and optionally <b>Note</b> or <b>Reason</b>.
        Without a header the first column is read and its type recognised. Preview shows what would change and every value that cannot be read, changing nothing.</div>
      <div id="wl-out"></div></div>`, {sub: 'leads · every change is audited'}) : '';
  setMainG(__g, page('Watch lists', 'Block and exception lists of users, hosts, IP addresses, domains, URLs and file hashes. Cases are checked against them whenever they are shown, so a change applies to every case at once; a match is shown on the case and in the case list, and never changes a severity, verdict or action.', '',
    `${up ? `<div class="mb">${up}</div>` : ''}<div class="stack">${r.lists.map(listCard).join('')}</div>`));
}
async function wlUpload(dry) {
  const f = $('#wl-file').files[0]; if (!f) { toast('Choose an Excel or CSV file first', true); return; }
  if (f.size > 5e6) { toast('The file is larger than 5 MB - split it', true); return; }
  const list = $('#wl-list').value, mode = $('#wl-mode').value, note = $('#wl-note').value.trim();
  if (!dry && mode === 'replace' && !confirm(`Replace the whole ${WL[list].toLowerCase()} with ${f.name}? Entries not in the file are removed (kept in the history).`)) return;
  const bytes = new Uint8Array(await f.arrayBuffer()); let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  const r = await post(`/api/v1/watchlists/${list}/upload`, {content_b64: btoa(bin), filename: f.name, mode, note, dry_run: !!dry});
  const kinds = Object.entries(r.added_by_kind).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ');
  const html = `<div class="callout ${r.problems.length ? '' : 'info'}"><div><b>${dry ? 'Preview - nothing has changed yet' : 'Uploaded'}.</b> ${esc(r.label)}: ${nf(r.added.length)} to add${kinds ? ` (${kinds})` : ''}, ${nf(r.already_listed)} already listed, ${nf(r.removed.length)} to remove - it will hold ${nf(r.count_after)}.
      ${r.added.length ? `<details class="mt"><summary class="small">Entries to add</summary><div class="small mono" style="white-space:normal">${r.added.slice(0, 200).map(a => esc(`${a.value} (${a.kind})`)).join(', ')}${r.added.length > 200 ? ' …' : ''}</div></details>` : ''}
      ${r.removed.length ? `<details class="mt"><summary class="small">Entries to remove</summary><div class="small mono" style="white-space:normal">${r.removed.slice(0, 200).map(esc).join(', ')}</div></details>` : ''}
      ${r.problems.length ? `<div class="small strong mt">${nf(r.problems.length)} value(s) cannot be listed:</div><ul class="small" style="margin:4px 0;padding-left:18px">${r.problems.slice(0, 50).map(p => `<li>${p.where ? esc(p.where) + ': ' : ''}<span class="mono">${esc(p.value)}</span> - ${esc(p.problem)}</li>`).join('')}</ul>` : ''}</div></div>`;
  if (!dry) { toast(`${WL[list]} updated`); await Watchlists(); }
  const out = $('#wl-out'); if (out) out.innerHTML = html;
}
async function wlRemove(id, value) {
  const reason = prompt(`Remove ${value} from the list? Say why (kept in the audit log).`);
  if (reason === null) return;
  await api(`/api/v1/watchlists/entries/${encodeURIComponent(id)}?reason=${encodeURIComponent(reason)}`, {method: 'DELETE'});
  toast('Removed'); Watchlists();
}

// ================================================================= Tuning
let TUNE = null, TUNE_DRAFT = null;   // the screen's data; the draft being edited (kind, params, reason, request)
const TUNE_STATUS = {active: 'low', proposed: 'medium', paused: 'high'};
const tuneChip = s => `<span class="chip ${TUNE_STATUS[s] || ''}">${esc(cap(s))}</span>`;
const TUNE_SCOPED = ['suppress_detection', 'raise_severity', 'exercise'];
function tunePv(pv) {
  if (!pv || !pv.kind) return '';
  if (pv.kind === 'noise_threshold') return `${nf(pv.newly_noise.length)} detection(s) would become noise, ${nf(pv.no_longer_noise.length)} would stop being noise`;
  if (pv.kind === 'phishing_autoclose') return `${nf(pv.auto_closed_after)} of ${nf(pv.reports)} analysed reports would auto-close (now ${nf(pv.auto_closed_now)}) · ` +
    (pv.threats_closed_after ? `<b style="color:var(--c-critical)">${nf(pv.threats_closed_after)} of them were ruled a threat</b>` : 'none ruled a threat');
  if (pv.kind === 'raise_severity') return `${nf(pv.matching_alerts)} alerts, ${nf(pv.incidents)} incident(s) in ${nf(pv.days)} days · ${Object.entries(pv.severity_changes).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') || 'no severity would change'}`;
  if (pv.kind === 'exercise') return `${nf(pv.matching_alerts)} alerts, ${nf(pv.incidents)} incident(s) in scope in the last ${nf(pv.days)} days`;
  if (pv.kind === 'vuln_priority') return `${nf(pv.findings)} open findings: ${Object.entries(pv.moves || {}).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') || 'no priority would change'}` +
    (pv.newly_past_sla ? ` · <b style="color:var(--c-critical)">${nf(pv.newly_past_sla)} would be past SLA at once</b>` : '');
  if (pv.kind === 'action_demote') return Object.entries(pv.outcomes || {}).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') || `no such action in the last ${nf(pv.days)} days`;
  const kept = Object.values(pv.kept_by_guardrails || {}).reduce((a, b) => a + b, 0);
  return `${nf(pv.would_suppress)} of ${nf(pv.matching_alerts)} matching alerts in ${nf(pv.days)} days would be suppressed · ${nf(kept)} kept by guardrails · ` +
    (pv.threats_hidden ? `<b style="color:var(--c-critical)">${nf(pv.threats_hidden)} incident(s) with these alerts were ruled a threat</b>` : 'none were part of an incident ruled a threat');
}
function tuneUse(x) {
  if (x.kind === 'suppress_detection') return `${nf(x.applied)} suppressed · ${nf(x.qa_samples)} kept open for QA`;
  if (x.kind === 'raise_severity') return `${nf(x.applied)} incident(s) raised`;
  if (x.kind === 'exercise') return `${nf(x.applied)} incident(s) labelled`;
  if (x.kind === 'action_demote') return `${nf(x.applied)} recommendation(s) labelled`;
  if (x.kind === 'vuln_priority') return 'applies to every open finding';
  return x.kind === 'phishing_autoclose' ? 'applies to every new report' : 'applies to every new incident';
}
async function Tuning() {
  const __g = GEN;
  const r = await api('/api/v1/tuning'); TUNE = r;
  const kinds = r.may_propose, manage = kinds.length > 0, me = String(window.ME.id || '').toLowerCase();
  const ruleCell = x => `<div class="t-title" style="white-space:normal">${esc(x.summary)}</div><div class="t-sub" style="white-space:normal">${esc(x.kind_label)} · why: ${esc(x.reason)}${x.request_text ? ` · asked as “${esc(x.request_text)}”` : ''}${x.drafted_by === 'llm' ? ' · drafted with the model, checked by the platform' : ''}</div>`;
  const mine = x => kinds.includes(x.kind);
  const pending = r.rules.filter(x => x.status === 'proposed'), active = r.rules.filter(x => x.status === 'active'),
    past = r.rules.filter(x => !['proposed', 'active'].includes(x.status));
  const pendCard = card(`Waiting for a second lead <span class="muted">(${nf(pending.length)})</span>`, table(['Rule', 'Proposed', 'What it would have done', ''], pending.map(x => `<tr><td>${ruleCell(x)}</td>
      <td class="small muted">${esc(x.proposed_by)}<br>${day(x.created_at)}</td><td class="small" style="white-space:normal">${tunePv(x.preview)}</td>
      <td>${!mine(x) ? '' : String(x.proposed_by).toLowerCase() === me ? '<span class="t-sub">A second lead approves</span>' : `<div class="inline" style="gap:6px">${btn('Approve', 'tuneDecide', [x.id, 'approve'], 'sm primary')}${btn('Reject', 'tuneDecide', [x.id, 'reject'], 'sm ghost')}</div>`}</td></tr>`),
    {empty: 'No rule is waiting for approval.'}), {flush: true});
  const inForce = [`noise threshold: ${esc(r.threshold.benign_percent)}% benign of at least ${esc(r.threshold.min_decisions)} decisions in ${esc(r.threshold.days)} days`]
    .concat(r.autoclose ? [`phishing auto-close: ${esc(r.autoclose.min_confidence_percent)}% confidence, ${esc(r.autoclose.sample_percent)}% sampled`] : [])
    .concat(r.vuln ? [`vulnerability SLA: P1 ${esc(r.vuln.sla_p1)} / P2 ${esc(r.vuln.sla_p2)} / P3 ${esc(r.vuln.sla_p3)} / P4 ${esc(r.vuln.sla_p4)} days`] : []);
  const actCard = card(`Rules in force <span class="muted">(${nf(active.length)})</span>`, table(['Rule', 'Approved', 'Since approval', 'Expires', ''], active.map(x => `<tr><td>${ruleCell(x)}</td>
      <td class="small muted">${esc(x.decided_by)}<br>${day(x.decided_at)}</td><td class="small">${tuneUse(x)}</td>
      <td class="small">${day(x.expires_at)}</td><td>${mine(x) ? btn('Revoke', 'tuneDecide', [x.id, 'revoke'], 'sm ghost') : ''}</td></tr>`),
    {empty: 'No tuning rule is in force: the platform runs on its defaults.'}), {flush: true, sub: inForce.join(' · ')});
  const ac = r.autoclose_suggestion;
  const acRow = ac ? `<tr><td class="t-title" style="white-space:normal">Phishing auto-close at ${esc(ac.min_confidence_percent)}% confidence</td><td class="small" style="white-space:normal">${esc(ac.why)} (${nf(ac.decided)} analyst decisions; ${nf(ac.would_auto_close)} reports would auto-close)</td>
      <td>${kinds.includes('phishing_autoclose') ? btn('Draft a rule', 'tuneAutoclose', [], 'sm') : ''}</td></tr>` : '';
  const actRows = (r.action_suggestions || []).map((x, i) => `<tr><td class="t-title" style="white-space:normal">Treat <span class="mono">${esc(x.action_type)}</span> as usually rejected on ${esc(x.domain)} cases${x.detection ? ` for ${esc(x.detection)}` : ''}</td>
      <td class="small">analysts rejected ${nf(x.rejected)} of ${nf(x.decisions)}</td><td>${(r.action_domains || []).includes(x.domain) ? btn('Draft a rule', 'tuneActSuggest', [i], 'sm') : ''}</td></tr>`);
  const sugCard = card(`Suggested from analysts' decisions <span class="muted">(${nf(r.suggestions.length + actRows.length + (ac ? 1 : 0))})</span>`, table(['Suggestion', 'Why', ''], r.suggestions.map((x, i) => `<tr>
      <td class="t-title" style="white-space:normal">Suppress ${esc(x.detection)}</td><td class="small">${nf(x.dispositions)} decisions, ${pct(x.false_positive_share)} benign</td>
      <td>${kinds.includes('suppress_detection') ? btn('Draft a rule', 'tuneSuggest', [i], 'sm') : ''}</td></tr>`).concat(acRow ? [acRow] : []).concat(actRows),
    {empty: 'Nothing to suggest: no detection is consistently ruled benign and no action consistently rejected without a rule covering it, and the auto-close confidence matches analysts\' decisions (or there are too few decisions to say).'}), {flush: true});
  const pastCard = past.length ? card(`History <span class="muted">(${nf(past.length)})</span>`, table(['Rule', 'Status', 'Decided', 'Note'], past.map(x => `<tr><td>${ruleCell(x)}</td><td>${tuneChip(x.status)}</td>
      <td class="small muted">${esc(x.decided_by || '–')}<br>${day(x.decided_at || x.expires_at)}</td><td class="small" style="white-space:normal">${esc(x.decision_note || '')}</td></tr>`)), {flush: true}) : '';
  const ask = manage ? card('Ask for a change', `<div class="stack" style="gap:10px">
      <textarea id="tune-req" rows="2" maxlength="1500" aria-label="The change in words" placeholder="e.g. Red-team exercise on fin-* hosts for the next 5 days · Finance servers fin-* matter more until quarter close, for 30 days · Stop raising incidents for the scanner's port scans on scan-* hosts"></textarea>
      <div class="inline" style="gap:8px;flex-wrap:wrap">${btn('Draft the rule', 'tuneDraft', [], 'primary')}<span class="t-sub">or start from a form:</span>${kinds.map(k => btn(r.kind_labels[k], 'tuneBlank', [k], 'sm ghost')).join('')}</div>
      <div id="tune-form"></div></div>`, {sub: 'leads · a second lead approves · every step audited'}) : '';
  const how = `<div class="callout info"><div><b>How tuning works.</b> A request in words becomes a draft rule from a fixed menu: suppress a noisy detection, change when analysts' decisions make a detection noise, raise attention on chosen hosts or users, label an exercise, set phishing auto-close, set vulnerability priority weights and SLAs, or mark an action analysts keep rejecting. The model only fills in the menu's fields: a detection must be one the platform has seen, and a host, user or number must be written in your request. You check the draft and see what it would have done on past data. A second lead approves it before it applies.
    <div class="small mt">Guardrails no rule can switch off: high and critical alerts, deception alerts, exercises and alerts on hosts with a KEV-listed vulnerability are never suppressed. ${pct(r.qa_rate)} of what a rule would suppress stays open and is investigated in full, and a threat found there pauses the rule. A raised incident keeps the verdict of its unraised severity. A clicked or gateway-flagged report is never auto-closed. A KEV-listed finding on an internet-facing asset stays P1. A usually-rejected action is still recommended and never runs on its own; critical and deception cases keep their normal handling. Every rule expires (exercises within ${nf(r.exercise_max)} days, others within ${nf(r.expires_max)}) and can be revoked at any time.</div></div></div>`;
  setMainG(__g, page('Tuning', 'Adapt the platform to the situation: rules a lead proposes in plain words, tested on past data and approved by a second lead. A rule changes which incidents are closed as noise, how urgent incidents and findings are, which incidents are an exercise, which phishing reports close automatically and which recommendations are marked usually rejected - never a verdict, and never an action on its own.', '',
    `<div class="mb">${how}</div>${ask ? `<div class="mb">${ask}</div>` : ''}<div class="stack">${pendCard}${actCard}${sugCard}${pastCard}</div>`));
  if (TUNE_DRAFT && manage) tuneForm();
}
function tuneForm(notice = '') {
  const el = $('#tune-form'); if (!el || !TUNE_DRAFT) return;
  const d = TUNE_DRAFT, p = d.params || {}, r = TUNE;
  const opt = (v, label, sel) => `<option value="${esc(v)}"${sel ? ' selected' : ''}>${esc(label)}</option>`;
  const field = (label, html) => `<label class="small" style="display:block">${esc(label)}<br>${html}</label>`;
  const num = (id, v, lo, hi, w = 90) => `<input class="input" id="${id}" type="number" min="${esc(lo)}" max="${esc(hi)}" value="${esc(v)}" style="width:${w}px">`;
  const ex = d.kind === 'exercise', expMax = ex ? r.exercise_max : r.expires_max;
  const exp = field('Expires after (days)', num('tf-exp', p.expires_days || (ex ? r.exercise_default : r.expires_default), 1, expMax));
  const row = xs => `<div class="inline" style="gap:10px;flex-wrap:wrap;align-items:flex-end">${xs.join('')}</div>`;
  let fields;
  if (TUNE_SCOPED.includes(d.kind)) {
    const detLabel = d.kind === 'suppress_detection' ? 'Detection (alert title)' : 'Only this detection (optional)';
    fields = field(detLabel, `<select id="tf-detection" style="max-width:100%">${opt('', d.kind === 'suppress_detection' ? 'Choose a detection…' : 'any detection', !p.detection)}${r.detections.map(x => opt(x.title, `${x.title} (${x.alerts} alerts)`, x.title === p.detection)).join('')}</select>`) + row([
      field('Only from tool', `<select id="tf-tool">${opt('', 'any tool', !p.tool)}${r.tools.map(t => opt(t, t, t === p.tool)).join('')}</select>`),
      field(d.kind === 'suppress_detection' ? 'Only on hosts' : 'Hosts', `<input class="input" id="tf-host" maxlength="200" placeholder="e.g. fin-*" value="${esc(p.host || '')}">`),
      field(d.kind === 'suppress_detection' ? 'Only for users' : 'Users', `<input class="input" id="tf-user" maxlength="200" placeholder="e.g. cfo@example.com" value="${esc(p.user || '')}">`),
      d.kind === 'suppress_detection' ? field('Up to severity', `<select id="tf-sev">${r.severities.map(s => opt(s, s, s === (p.max_severity || 'low'))).join('')}</select>`) : '',
      d.kind === 'raise_severity' ? field('Raise by', `<select id="tf-levels">${opt(1, '1 level', (p.levels || 1) === 1)}${opt(2, '2 levels', p.levels === 2)}</select>`) : '',
      exp]) + (d.kind === 'suppress_detection' ? '' : '<div class="t-sub">Name hosts or users (or both): a name, or a pattern with * such as fin-*.</div>');
  } else if (d.kind === 'action_demote') {
    const doms = r.action_domains || [], dom = p.domain || doms[0] || 'incident';
    fields = row([field('Domain', `<select id="tf-domain">${doms.map(x => opt(x, x, x === dom)).join('')}</select>`),
      field('Action', `<select id="tf-action">${opt('', 'Choose an action…', !p.action_type)}${(r.action_types || []).map(x => opt(x, x, x === p.action_type)).join('')}</select>`)]) +
      field('Only for this detection (incident actions, optional)', `<select id="tf-detection" style="max-width:100%">${opt('', 'any detection', !p.detection)}${r.detections.map(x => opt(x.title, x.title, x.title === p.detection)).join('')}</select>`) +
      row([field('Only on hosts', `<input class="input" id="tf-host" maxlength="200" placeholder="e.g. srv-*" value="${esc(p.host || '')}">`),
        field('Only for users', `<input class="input" id="tf-user" maxlength="200" placeholder="e.g. svc-*" value="${esc(p.user || '')}">`), exp]) +
      '<div class="t-sub">The action is still recommended and shown, labelled \'usually rejected here\', and never runs on its own in this scope. Critical and deception cases are not affected.</div>';
  } else if (d.kind === 'vuln_priority') {
    const cur = r.vuln || r.vuln_defaults, b = r.vuln_bounds, W = {cvss: 'CVSS', epss: 'EPSS', kev: 'KEV-listed', exposure: 'Internet exposure', criticality: 'Asset criticality'};
    fields = '<div class="small strong">Priority weights (%) - they add up to 100</div>' +
      row(Object.keys(W).map(k => field(W[k], num(`tf-weight_${k}`, p[`weight_${k}`] ?? cur[`weight_${k}`], b[`weight_${k}`][0], b[`weight_${k}`][1])))) +
      '<div class="small strong">SLA (days to fix, from first seen)</div>' +
      row([1, 2, 3, 4].map(i => field(`P${i}`, num(`tf-sla_p${i}`, p[`sla_p${i}`] ?? cur[`sla_p${i}`], b[`sla_p${i}`][0], b[`sla_p${i}`][1]))).concat([exp])) +
      `<div class="t-sub">In force now: CVSS ${esc(cur.weight_cvss)}%, EPSS ${esc(cur.weight_epss)}%, KEV ${esc(cur.weight_kev)}%, exposure ${esc(cur.weight_exposure)}%, criticality ${esc(cur.weight_criticality)}%. A KEV-listed finding on an internet-facing asset stays P1, and every KEV-listed finding keeps the P1 SLA.</div>`;
  } else if (d.kind === 'noise_threshold') {
    fields = row(['benign_percent', 'min_decisions', 'days'].map(k => field({benign_percent: 'Benign share (%)', min_decisions: 'At least (decisions)', days: 'Over (days)'}[k],
      num(`tf-${k}`, p[k] ?? r.defaults[k], r.threshold_bounds[k][0], r.threshold_bounds[k][1], 110))).concat([exp])) +
      `<div class="t-sub">In force now: ${esc(r.threshold.benign_percent)}% of at least ${esc(r.threshold.min_decisions)} decisions in ${esc(r.threshold.days)} days.</div>`;
  } else {
    const b = r.autoclose_bounds, cur = r.autoclose || r.autoclose_defaults;
    fields = row([field('Auto-close at confidence (%)', num('tf-min_confidence_percent', p.min_confidence_percent ?? cur.min_confidence_percent, b.min_confidence_percent[0], b.min_confidence_percent[1], 110)),
      field('Sample for QA (%)', num('tf-sample_percent', p.sample_percent ?? cur.sample_percent, b.sample_percent[0], b.sample_percent[1], 110)), exp]) +
      `<div class="t-sub">In force now: ${esc(cur.min_confidence_percent)}% confidence, ${esc(cur.sample_percent)}% sampled. Only reports judged safe or spam close automatically; a clicked or gateway-flagged report never does.</div>`;
  }
  const by = d.drafted_by === 'llm' ? 'drafted with the model and checked by the platform - check every field' : d.drafted_by === 'rules' ? 'drafted by the platform from your words - check every field' : '';
  el.innerHTML = `<div class="card" style="padding:12px 14px"><div class="stack" style="gap:10px">
      <div><b>${esc(r.kind_labels[d.kind] || d.kind)}</b> <span class="t-sub">${esc(by)}</span></div>
      ${(d.notes || []).length ? `<div class="callout"><div class="small">${d.notes.map(esc).join('<br>')}</div></div>` : ''}${notice}
      ${fields}
      ${field('Why (kept with the rule and in the audit log)', `<input class="input" id="tf-reason" maxlength="1000" style="width:100%" value="${esc(d.reason || '')}">`)}
      <div class="inline" style="gap:8px">${btn('Preview on past data', 'tunePreview', [], '')}${btn('Propose', 'tunePropose', [], 'primary')}</div>
      <div id="tune-pv"></div></div></div>`;
}
function tuneRead() {
  const d = TUNE_DRAFT, v = id => { const e = $('#' + id); return e ? e.value.trim() : ''; };
  let params;
  if (TUNE_SCOPED.includes(d.kind)) {
    params = {detection: v('tf-detection') || null, tool: v('tf-tool') || null, host: v('tf-host') || null, user: v('tf-user') || null, expires_days: Number(v('tf-exp'))};
    if (d.kind === 'suppress_detection') params.max_severity = v('tf-sev');
    if (d.kind === 'raise_severity') params.levels = Number(v('tf-levels'));
  } else if (d.kind === 'action_demote') {
    params = {domain: v('tf-domain'), action_type: v('tf-action'), detection: v('tf-detection') || null, host: v('tf-host') || null,
      user: v('tf-user') || null, expires_days: Number(v('tf-exp'))};
  } else if (d.kind === 'vuln_priority') {
    params = {expires_days: Number(v('tf-exp'))};
    for (const k of ['cvss', 'epss', 'kev', 'exposure', 'criticality']) params[`weight_${k}`] = Number(v(`tf-weight_${k}`));
    for (const i of [1, 2, 3, 4]) params[`sla_p${i}`] = Number(v(`tf-sla_p${i}`));
  } else if (d.kind === 'noise_threshold') {
    params = {benign_percent: Number(v('tf-benign_percent')), min_decisions: Number(v('tf-min_decisions')), days: Number(v('tf-days')), expires_days: Number(v('tf-exp'))};
  } else {
    params = {min_confidence_percent: Number(v('tf-min_confidence_percent')), sample_percent: Number(v('tf-sample_percent')), expires_days: Number(v('tf-exp'))};
  }
  TUNE_DRAFT = {...d, params, reason: v('tf-reason')};
  return {kind: d.kind, params, reason: TUNE_DRAFT.reason, request_text: d.request || '', drafted_by: d.drafted_by || 'form'};
}
async function tuneDraft() {
  const req = ($('#tune-req').value || '').trim(); if (req.length < 3) { toast('Describe the change first', true); return; }
  const r = await post('/api/v1/tuning/draft', {request: req});
  if (!TUNE.may_propose.includes(r.kind)) { toast(`This reads as a ${TUNE.kind_labels[r.kind] || r.kind} rule, which your role cannot propose`, true); return; }
  TUNE_DRAFT = r; tuneForm(r.llm_notice ? `<div class="t-sub">${esc(r.llm_notice)}</div>` : '');
}
function tuneBlank(kind) { TUNE_DRAFT = {kind, params: {}, reason: '', drafted_by: 'form', notes: []}; tuneForm(); }
function tuneShow() { const f = $('#tune-form'); if (f) f.scrollIntoView({behavior: 'smooth'}); }
function tuneSuggest(i) { const s = TUNE.suggestions[i]; TUNE_DRAFT = {...s.draft, notes: [], request: ''}; tuneForm(); tuneShow(); }
function tuneActSuggest(i) { const s = TUNE.action_suggestions[i]; TUNE_DRAFT = {...s.draft, notes: [], request: ''}; tuneForm(); tuneShow(); }
function tuneAutoclose() {
  const s = TUNE.autoclose_suggestion, cur = TUNE.autoclose || TUNE.autoclose_defaults;
  TUNE_DRAFT = {kind: 'phishing_autoclose', drafted_by: 'rules', notes: [], request: '', reason: `Suggested from analysts' decisions: ${s.why}`,
    params: {min_confidence_percent: s.min_confidence_percent, sample_percent: cur.sample_percent, expires_days: TUNE.expires_default}};
  tuneForm(); tuneShow();
}
function tunePvHtml(pv) {
  const ul = items => `<ul class="small" style="margin:6px 0;padding-left:18px">${items.filter(Boolean).map(x => `<li>${x}</li>`).join('')}</ul>`;
  if (pv.kind === 'noise_threshold') {
    const list = xs => xs.length ? xs.map(x => `<li>${esc(x.detection)} - ${nf(x.dispositions)} decisions, ${pct(x.false_positive_share)} benign</li>`).join('') : '<li>none</li>';
    return `<div class="callout info"><div><b>${esc(pv.summary)}.</b><div class="small mt">Would become noise:<ul style="margin:4px 0;padding-left:18px">${list(pv.newly_noise)}</ul>Would stop being noise:<ul style="margin:4px 0;padding-left:18px">${list(pv.no_longer_noise)}</ul></div><div class="small">${esc(pv.note)}</div></div></div>`;
  }
  if (pv.kind === 'phishing_autoclose') {
    const s = pv.suggestion;
    return `<div class="callout ${pv.threats_closed_after ? 'danger' : 'info'}"><div><b>${esc(pv.summary)}.</b> Over the ${nf(pv.reports)} reports analysed so far (${nf(pv.decided)} with an analyst's ruling):${ul([
      `would auto-close ${nf(pv.auto_closed_after)} (now ${nf(pv.auto_closed_now)}), about ${nf(pv.sampled_after)} of them sampled for QA`,
      pv.threats_closed_after ? `<b>${nf(pv.threats_closed_after)} of them were ruled a threat by an analyst</b> (now ${nf(pv.threats_closed_now)}) - raise the confidence` : `none of them was ruled a threat (now ${nf(pv.threats_closed_now)})`,
      s ? `the platform suggests ${esc(s.min_confidence_percent)}%: ${esc(s.why)}` : ''])}<div class="small">${esc(pv.note)}</div></div></div>`;
  }
  if (pv.kind === 'vuln_priority') {
    const bands = o => ['P1', 'P2', 'P3', 'P4'].map(b => `${b} ${nf(o[b] || 0)}`).join(' · ');
    return `<div class="callout ${pv.newly_past_sla ? 'danger' : 'info'}"><div><b>${esc(pv.summary)}.</b> On the ${nf(pv.findings)} open findings:${ul([
      `now: ${bands(pv.bands_now || {})}`, `after: ${bands(pv.bands_after || {})}`,
      `priority changes: ${Object.entries(pv.moves || {}).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') || 'none'}`,
      pv.newly_past_sla ? `<b>${nf(pv.newly_past_sla)} finding(s) would be past SLA at once</b> - the owners get no notice` : 'no finding would fall past its SLA at once'])}
      ${(pv.examples || []).length ? `<details><summary class="small">Examples</summary><div class="small">${pv.examples.map(x => `${esc(x.asset)} · ${esc(x.cve)} · ${esc(x.from)} -> ${esc(x.to)}`).join('<br>')}</div></details>` : ''}
      <div class="small">${esc(pv.note)}</div></div></div>`;
  }
  if (pv.kind === 'action_demote') {
    return `<div class="callout ${pv.approved_by_analysts ? 'danger' : 'info'}"><div><b>${esc(pv.summary)}.</b> Over the last ${nf(pv.days)} days:${ul([
      Object.entries(pv.outcomes || {}).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') || 'no such recommendation yet',
      pv.approved_by_analysts ? `<b>analysts approved ${nf(pv.approved_by_analysts)} of these</b> - narrow the rule or do not propose it` : ''])}
      <div class="small">${esc(pv.note)}</div></div></div>`;
  }
  const win = `Over the last ${nf(pv.days)} days (${day(pv.window.from)} to ${day(pv.window.to)}):`;
  if (pv.kind === 'raise_severity' || pv.kind === 'exercise') {
    return `<div class="callout info"><div><b>${esc(pv.summary)}.</b> ${win}${ul([`${nf(pv.matching_alerts)} alert(s) in scope, on ${nf(pv.hosts)} host(s) and ${nf(pv.users)} user(s), in ${nf(pv.incidents)} incident(s)`,
      pv.kind === 'raise_severity' ? `severity changes: ${Object.entries(pv.severity_changes).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') || 'none (already critical, or nothing in scope yet)'}` : `${nf(pv.decisions_kept_out_of_noise_statistics)} analyst decision(s) would stay out of the noise statistics`])}
      <div class="small">${esc(pv.note)}</div></div></div>`;
  }
  const kept = Object.entries(pv.kept_by_guardrails);
  return `<div class="callout ${pv.threats_hidden ? 'danger' : 'info'}"><div><b>${esc(pv.summary)}.</b> ${win}${ul([
      `${nf(pv.matching_alerts)} alert(s) match; ${nf(pv.would_suppress)} would be suppressed${Object.keys(pv.by_severity).length ? ` (${Object.entries(pv.by_severity).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ')})` : ''} on ${nf(pv.hosts)} host(s)`,
      kept.length ? `kept by guardrails: ${kept.map(([k, n]) => `${nf(n)} - ${esc(k)}`).join('; ')}` : '',
      `incidents these alerts were part of: ${Object.keys(pv.incident_verdicts).length ? Object.entries(pv.incident_verdicts).map(([k, n]) => `${nf(n)} ${esc(k)}`).join(', ') : 'none yet'}`,
      pv.threats_hidden ? `<b>${nf(pv.threats_hidden)} of them were ruled a threat by an analyst</b> - narrow the rule or do not propose it` : ''])}
    ${pv.examples.length ? `<details><summary class="small">Examples</summary><div class="small">${pv.examples.map(x => `${dt(x.at)} · ${esc(x.severity)} · ${esc([...x.hosts, ...x.users].slice(0, 3).join(', ') || '–')}`).join('<br>')}</div></details>` : ''}
    <div class="small">${pct(pv.qa_rate)} of suppressions stay open for QA review.</div></div></div>`;
}
async function tunePreview() {
  const body = tuneRead();
  const pv = await post('/api/v1/tuning/preview', body);
  TUNE_DRAFT.preview = pv; $('#tune-pv').innerHTML = tunePvHtml(pv);
}
async function tunePropose() {
  const body = tuneRead();
  if (!body.reason) { toast('Say why the rule is needed', true); return; }
  const pv = await post('/api/v1/tuning/preview', body);
  $('#tune-pv').innerHTML = tunePvHtml(pv);
  const what = pv.kind === 'vuln_priority' ? `${pv.summary}: ${Object.values(pv.moves || {}).reduce((a, b) => a + b, 0)} of ${pv.findings} open findings change priority${pv.newly_past_sla ? `, ${pv.newly_past_sla} would be past SLA at once` : ''}`
    : pv.kind === 'suppress_detection' ? `${pv.summary}: ${pv.would_suppress} of ${pv.matching_alerts} matching alerts in the last ${pv.days} days would have been suppressed${pv.threats_hidden ? `, and ${pv.threats_hidden} incident(s) with them were ruled a threat` : ''}`
    : pv.kind === 'phishing_autoclose' ? `${pv.summary}: ${pv.auto_closed_after} of ${pv.reports} analysed reports would auto-close${pv.threats_closed_after ? `, ${pv.threats_closed_after} of them ruled a threat` : ''}` : pv.summary;
  if (!confirm(`Propose this rule?\n\n${what}.\n\nIt applies only after a second lead approves it.`)) return;
  await post('/api/v1/tuning', body);
  TUNE_DRAFT = null; toast('Rule proposed - a second lead approves it'); Tuning();
}
async function tuneDecide(id, verb) {
  const x = TUNE.rules.find(r => r.id === id);
  const pv = x.preview && x.preview.kind ? `What it would have done: ${tunePv(x.preview).replace(/<[^<>]*>/g, '')}.\n\n` : '';
  const ask = {approve: `Approve this rule? It applies at once.\n\n${x.summary}\n\n${pv}Note (optional):`,
    reject: `Reject this rule? Say why.\n\n${x.summary}`, revoke: `Revoke this rule? It stops at once. Say why.\n\n${x.summary}`}[verb];
  const note = prompt(ask, ''); if (note === null) return;
  if (verb !== 'approve' && !note.trim()) { toast('Say why', true); return; }
  await post(`/api/v1/tuning/${id}/${verb}`, {note});
  toast({approve: 'Rule approved - it applies at once', reject: 'Rule rejected', revoke: 'Rule revoked'}[verb]); Tuning();
}

// ================================================================= Trace (diagnostics)
async function Trace(id) {
  const __g = GEN;
  const t = await api('/api/v1/admin/trace/' + encodeURIComponent(id));
  const call = c => `<div class="list-row" style="display:block"><div class="inline" style="flex-wrap:wrap;gap:8px">${status(c.status === 'ok' ? 'ok' : ['user_limit', 'budget_exceeded', 'daily_budget_exceeded', 'disabled_by_policy'].includes(c.status) ? 'medium' : 'high', c.status)}
      <span class="mono small">${esc(c.workflow)}</span><span class="tag">${esc(c.tier || '')}</span><span class="small muted">${nf(c.prompt_tokens)} in · ${nf(c.completion_tokens)} out · ${c.latency_ms == null ? '–' : c.latency_ms + ' ms'} · ${esc(c.model)}</span>
      ${c.claims_kept != null ? `<span class="small">${nf(c.claims_kept)} statement(s) kept, ${nf(c.claims_dropped)} removed by the evidence check</span>` : ''}</div>
    ${(c.guardrail && c.guardrail.dropped || []).map(d => `<div class="t-sub" style="color:var(--high)">Removed: “${esc(d.text)}” - ${esc(d.reason)}</div>`).join('')}
    <details class="mt"><summary class="small">Prompt as sent (identities pseudonymised) and answer</summary><pre class="mono small wrap" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(c.prompt)}</pre><pre class="mono small wrap" style="white-space:pre-wrap;max-height:320px;overflow:auto">${esc(c.response)}</pre></details></div>`;
  setMainG(__g, page('Trace', `Everything request or job <span class="mono">${esc(t.trace_id)}</span> did - in order.`, '',
    `${t.job_run ? `<div class="mb">${card('Job run', `<dl class="kv"><dt>Job</dt><dd>${esc(t.job_run.job)}</dd><dt>Outcome</dt><dd>${status(t.job_run.status === 'ok' ? 'ok' : 'high', cap(t.job_run.status))} after ${esc(t.job_run.attempts)} attempt(s)</dd><dt>Started</dt><dd class="mono">${dt(t.job_run.started_at)}</dd><dt>Trigger</dt><dd>${esc(t.job_run.trigger)}</dd>${t.job_run.error ? `<dt>Error</dt><dd class="mono small wrap">${esc(t.job_run.error.slice(0, 600))}</dd>` : ''}</dl>`)}</div>` : ''}
    ${t.requests.length ? `<div class="mb">${card('Request', table(['Time', 'Who', 'Request', 'Status', {h: 'ms', num: 1}], t.requests.map(r => `<tr><td class="mono small">${dt(r.ts)}</td><td class="small">${esc(r.principal || 'anonymous')}</td><td class="mono small" style="white-space:normal;overflow-wrap:anywhere">${esc(r.method)} ${esc(r.path)}</td><td>${status(r.status < 400 ? 'ok' : 'high', String(r.status))}</td><td class="num small">${nf(r.latency_ms)}</td></tr>`)), {flush: true})}</div>` : ''}
    <div class="mb">${card(`Audit events <span class="muted">(${t.audit.length})</span>`, table([{h: '#', num: 1}, 'Time', 'Actor', 'Event', 'Subject', 'Detail'], t.audit.map(x => `<tr><td class="num mono small muted">${x.seq}</td><td class="mono small">${dt(x.ts)}</td><td class="small">${esc(x.actor_type)} · ${esc(x.actor_id)}</td>
      <td class="mono small">${esc(x.event_type)}</td><td class="small muted">${esc(x.subject_type)} ${esc(x.subject_id)}</td><td class="mono small muted" style="white-space:normal;overflow-wrap:anywhere;min-width:180px">${esc(JSON.stringify(x.payload).slice(0, 220))}</td></tr>`), {empty: 'No audit events'}), {flush: true, sub: 'hash-chained'})}</div>
    ${card(`Model calls <span class="muted">(${t.llm_calls.length})</span>`, t.llm_calls.map(call).join('') || empty('No model calls'), {sub: 'what each agent asked the model, what it answered, what the evidence check removed'})}`));
}


// ================================================================= Attack story
const HCLS = {rejected: 'ok', unlikely: 'medium', plausible: 'high', cannot_assess: 'info'};
const HLBL = {rejected: 'Rejected', unlikely: 'Unlikely', plausible: 'Still plausible', cannot_assess: 'Cannot assess'};
const NODE = {identity: 'var(--c-critical)', asset: 'var(--c-high)', secret: 'var(--c-vulnerability)', indicator: 'var(--c-other)',
  recipient: 'var(--c-phishing)', case: 'var(--text-3)', campaign: 'var(--c-phishing)'};

function blastGraph(b) {
  // grouped reach, not a force graph: at real-tenant size a graph of every indicator is unreadable
  const by = k => b.nodes.filter(n => n.kind === k);
  const short = (s, n = 46) => { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
  const dot = k => `<i class="bdot" style="background:${NODE[k] || 'var(--c-other)'}"></i>`;
  const sec = (title, n, body) => n ? `<div class="bsec"><div class="small strong">${title} <span class="muted">(${nf(n)})</span></div>${body}</div>` : '';
  const principals = b.nodes.filter(n => n.principal);
  const people = principals.map(n => `<div class="brow">${dot(n.kind)}<span class="strong">${['asset', 'identity'].includes(n.kind) ? entLink(n.id, n.label) : esc(n.label)}</span><span class="tag">${n.kind === 'asset' ? 'host' : 'user'}</span></div>`).join('');
  const secrets = by('secret').map(n => `<div class="brow">${dot('secret')}<span>${esc(n.label)}</span><span class="t-sub">accessed after compromise</span></div>`).join('');
  const rec = by('recipient');
  const recips = `<div class="bchips">${rec.map(n => `<span class="chip plain raw${n.interacted ? ' high' : ''}" title="${esc(n.label)}${n.interacted ? ' - interacted' : ''}">${esc(short(n.label, 28))}</span>`).join('')}</div>
    <div class="t-sub">${nf(rec.filter(n => n.interacted).length)} of ${nf(rec.length)} other recipients interacted (highlighted)</div>`;
  const cases = by('case').map(n => `<div class="brow">${chip(n.severity || 'info')}<span title="${esc(n.label)}">${caseLink(n.id.replace(/^case:/, ''), short(n.label, 60))}</span><span class="t-sub">${esc(cap(n.domain || ''))}</span></div>`).join('');
  const groups = {};
  by('indicator').forEach(n => { const [t, ...v] = String(n.label).split(':'); (groups[v.length ? t : 'other'] = groups[v.length ? t : 'other'] || []).push(v.length ? v.join(':') : n.label); });
  const IND = {domain: 'Domains', url: 'URLs', ip: 'IP addresses', email: 'Sender addresses', sha256: 'File hashes', other: 'Other'};
  const inds = Object.entries(groups).sort((a, z) => z[1].length - a[1].length).map(([t, vs]) => `<div class="bind"><div class="t-sub strong">${esc(IND[t] || cap(t))} · ${nf(vs.length)}</div>${
    moreList(vs.map(v => `<div class="mono small" title="${esc(v)}">${esc(short(v, 52))}</div>`), 5, '', k => `and ${nf(k)} more`)}</div>`).join('');
  return `<div class="blast">${sec('At the centre', principals.length, people)}${sec('Privileged secrets', by('secret').length, secrets)}
    ${sec('Also received the phishing e-mail', rec.length, recips)}${sec('Related cases', by('case').length, cases)}
    ${sec('Indicators involved', by('indicator').length, `<div class="binds">${inds}</div>`)}</div>`;
}

async function Story(id) {
  const __g = GEN;
  const [st, llmSt] = await Promise.all([api('/api/v1/cases/' + encodeURIComponent(id) + '/story'), api('/api/v1/llm/status')]);
  const a = st.assessment, b = st.blast_radius.stats;
  const evById = Object.fromEntries(st.events.map(e => [e.ref, e]));
  const refs = rs => rs.map(r => { const e = evById[r]; const tip = e ? `${e.tool} · ${e.ts ? dt(e.ts) : 'time not reported'} · ${e.title}` : r;
    return `<abbr class="cite" tabindex="0" data-tip="${esc(tip)}" aria-label="${esc(r + ': ' + tip)}">${esc(r)}</abbr>`; }).join(' ');
  const kc = st.kill_chain.map(k => `<div class="stg ${esc(k.state)}" title="${esc(k.name)}: ${esc(cap(k.state))}"><b>${esc(k.name)}</b>${
    {observed: 'Observed', blocked: 'Blocked', no_evidence: 'Checked - none', blind_spot: 'Blind spot', before_scope: '-'}[k.state] || esc(k.state)}</div>`).join('');
  const steps = st.steps.map(s => `<div class="stp ${s.outcome === 'blocked' ? 'blocked' : ''}">
      <div class="when">${s.start ? esc(dt(s.start)) : 'time not reported by the tool'} · step ${s.n}</div>
      <div class="ttl">${esc(s.stage_name)}: ${esc(s.title)}</div>
      ${s.narrative !== s.title ? `<div class="small" style="color:var(--text-2)">${esc(s.narrative)}</div>` : ''}
      <div class="meta">${s.outcome === 'blocked' ? chip('blocked', 'ok plain') : chip('succeeded', 'critical plain')}
        ${s.techniques.map(t => `<span class="tag" title="${esc(t.name)}">${esc(t.id)}</span>`).join('')}
        ${s.tools.map(t => `<span class="tag">${esc(t)}</span>`).join('')}
        <span class="small muted">confidence ${esc(s.confidence)} (${esc(s.confidence_reason)})</span> ${refs(s.evidence)}</div></div>`).join('');
  const hyps = st.hypotheses.map(h => `<div class="hyp"><div class="inline" style="justify-content:space-between"><span class="strong small">${esc(h.hypothesis)}</span>
      ${status(HCLS[h.status] || 'info', HLBL[h.status] || h.status)}</div><div class="small" style="color:var(--text-2);margin-top:3px">${esc(h.reasoning)} ${refs(h.evidence)}</div></div>`).join('');
  const gaps = st.gaps.map(g => `<div class="list-row small">${status(g.status === 'blind_spot' ? 'critical' : 'info', g.status === 'blind_spot' ? 'Blind spot' : 'No evidence')}<span class="grow">${esc(g.text)}</span></div>`).join('');
  const plan = st.response_plan.map(ph => `<div class="small strong" style="margin:12px 0 2px">${esc(ph.label)}</div>` + ph.actions.map(x => `
      <div class="plan-item">${x.approvable && can('approve_action') ? `<input type="checkbox" class="plan-cb" value="${esc(x.id)}" ${ph.phase === 'contain' || ph.phase === 'preserve' ? 'checked' : ''} aria-label="select">` : `<span style="width:13px"></span>`}
        <div class="grow"><div class="mono small strong">${esc(x.action_type)}</div><div class="small" style="color:var(--text-2)">${esc(x.rationale)}</div>
        <div class="t-sub">${esc(x.targets.join(', '))}${(x.duplicate_ids || []).length ? ` · ×${x.duplicate_ids.length + 1} (one per related case, approved together)` : ''}${x.four_eyes ? ' · four-eyes: two different people approve' : ''}</div></div>
        ${status(x.status === 'executed' ? 'ok' : x.approvable ? 'medium' : 'info', cap(x.status))}</div>`).join('')).join('');
  const da = st.deep_analysis;
  const deepPanel = !llmSt.configured
    ? `<div class="callout info"><span>No LLM is configured, so the deep analysis is unavailable. The story above is complete and deterministic: every step, gap and explanation is computed from stored records. To enable a deep analysis, set an approved endpoint (<code>SOC_LLM_PROVIDER</code>); internal identities are pseudonymised before any call.</span></div>`
    : `<div id="deep">${da ? deepHtml(da, evById) : `<p class="small muted" style="margin-top:0">A principal-responder review of this story by the approved AI model. Only the evidence above is sent (internal identities pseudonymised); every statement must cite it or it is removed.</p>`}</div>
       ${can('investigate') ? `<div class="inline mt">${btn(da ? 'Re-run deep analysis' : 'Run deep analysis', 'runDeep', [id, !!da], 'primary', 'intel')}</div>` : ''}`;
  setMainG(__g, `<div class="page-head"><div>
      <div class="inline" style="margin-bottom:8px"><a href="#/cases/${encodeURIComponent(id)}" class="small" aria-label="Back to the case" title="Back to the case">${icon('back')}</a><span class="verdict ${esc(a.verdict)}">${esc(a.label)}</span>
        <span class="small muted">${esc(a.confidence)} confidence · ${esc(a.reason)}</span></div>
      <h1>Attack story</h1><p>${esc(st.title)} · reconstructed from ${st.generated_from.length} case(s), ${st.tools.length} tools${st.span_minutes != null ? ` · ${st.span_minutes} min from first to last step` : ''}</p></div></div>
    ${card(null, `<div class="prose" style="font-size:14px">${esc(st.summary)}</div>`)}
    <div class="grid g-kpi mt">${kpi('Kill-chain stages', st.stages_observed.length, (() => { const r = new Set(st.steps.filter(s => s.outcome !== 'blocked').map(s => s.stage)); const b = new Set(st.steps.filter(s => s.outcome === 'blocked' && !r.has(s.stage)).map(s => s.stage)); return `${r.size} reached · ${b.size} blocked`; })())}${kpi('Steps', st.steps.length, `${st.steps.filter(s => s.outcome === 'blocked').length} blocked`)}
      ${kpi('Users reached', b.users_received ? `${b.users_interacted} / ${b.users_received}` : '0', 'interacted / received')}${kpi('Hosts', b.hosts)}
      ${kpi('Privileged secrets', b.privileged_secrets, esc(st.blast_radius.secrets.join(', ')), b.privileged_secrets > 0)}${kpi('Gaps checked', st.gaps.length, `${st.gaps.filter(g => g.status === 'blind_spot').length} blind spot(s)`)}</div>
    <div class="mt">${card('Kill chain', `<div class="chain">${kc}</div>`, {sub: 'MITRE ATT&CK tactics - observed, blocked, checked without evidence, or blind'})}</div>
    <div class="grid g-2 mt">
      <div class="stack">
        ${card('What happened', st.steps.length ? `<div class="steps">${steps}</div>` : empty('No attack step found in any connected tool.'), {sub: 'every step cites the events it rests on - hover a reference'})}
        ${card('Response plan', plan ? plan + (can('approve_action') ? `<div class="inline mt">${btn('Approve selected', 'approveBundle', [id], 'primary')}<span class="small muted">Each action still passes policy and four-eyes checks.</span></div>` : '') : empty('No actions for this story'), {sub: 'phased: contain, preserve, eradicate, recover, communicate'})}
      </div>
      <div class="stack">
        ${card('Blast radius', blastGraph(st.blast_radius))}
        ${card('Benign explanations tested', hyps || empty('None applicable'), {sub: 'what else could explain this'})}
        ${card('Gaps', gaps || empty('Every stage after the first step has evidence'), {sub: 'what we looked for and did not find'})}
        ${st.exposure.length ? card('Exposure on affected assets', st.exposure.slice(0, 6).map(x => `<div class="list-row small">${chip(x.severity || 'info')}<span class="grow">${esc(x.title)}</span><span class="tag">${esc(x.tool)}</span></div>`).join('')) : ''}
      </div>
    </div>
    <div class="mt">${card('Deep analysis', deepPanel, {sub: 'optional LLM review, bound to the evidence above'})}</div>`);
}

function deepHtml(d, evById) {
  if (!d.ok) return `<div class="callout">${esc(d.reason || 'Deep analysis unavailable')}</div>`;
  const cite = ids => (ids || []).map(r => { const tip = evById[r] ? `${evById[r].tool} · ${evById[r].title}` : r;
    return `<abbr class="cite" tabindex="0" data-tip="${esc(tip)}" aria-label="${esc(r + ': ' + tip)}">${esc(r)}</abbr>`; }).join(' ');
  return `${d.disagreement ? `<div class="callout danger">${esc(d.disagreement)}</div>` : ''}
    <div class="inline" style="margin-bottom:8px">${chip(d.confidence === 'high' ? 'critical' : d.confidence === 'medium' ? 'medium' : 'info', 'plain')}<span class="small">model confidence <b>${esc(d.confidence)}</b>${d.model ? ' · ' + esc(d.model) : ''} ·${esc(dt(d.generated_at))}${d.cached ? ' · cached' : ''}</span>
      ${d.dropped_statements ? `<span class="small" style="color:var(--high)">${d.dropped_statements} unsupported statement(s) removed</span>` : '<span class="small muted">every statement cited</span>'}</div>
    <div class="prose">${esc(d.assessment)}</div>
    ${d.attacker_objective ? `<p class="small"><b>Likely objective:</b> ${esc(d.attacker_objective.text)} ${cite(d.attacker_objective.evidence_ids)}</p>` : ''}
    <div class="grid g-2e mt">
      <div><div class="small strong">Key findings</div>${d.key_findings.map(f => `<div class="${f.kind === 'fact' ? 'fact' : 'inf'} small">${esc(f.text)} ${cite(f.evidence_ids)}</div>`).join('') || empty('None')}</div>
      <div><div class="small strong">Alternative explanations</div>${d.alternative_explanations.map(h => `<div class="hyp small"><b>${esc(h.hypothesis)}</b> ${status(HCLS[h.status] || 'info', HLBL[h.status] || h.status)}<div style="color:var(--text-2)">${esc(h.reasoning)} ${cite(h.evidence_ids)}</div></div>`).join('') || empty('None')}</div>
    </div>
    <div class="grid g-2e mt">
      <div><div class="small strong">Priorities</div>${d.priorities.map((p, i) => `<div class="list-row small"><span class="score">${i + 1}</span><div class="grow">${esc(p.text)} <span class="tag">${esc(p.action_ref)}</span><div class="t-sub">${esc(p.why)} ${cite(p.evidence_ids)}</div></div></div>`).join('') || empty('None')}</div>
      <div><div class="small strong">Open questions</div>${d.open_questions.map(q => `<div class="list-row small"><div class="grow">${esc(q.question)}<div class="t-sub">${esc(q.why)} ${cite(q.evidence_ids)}</div></div></div>`).join('') || empty('None')}</div>
    </div>`;
}
async function runDeep(id, force) {
  const el = $('#deep'); if (el) el.innerHTML = '<div class="inline muted"><span class="spin"></span> Analysing the evidence…</div>';
  const r = await post(`/api/v1/cases/${id}/deep-analysis`, {force});
  if (r.available === false) { toast(r.llm_notice || r.reason, true); return; }
  toast(r.llm_notice || (r.ok ? 'Deep analysis complete' : r.reason), !r.ok || !!r.llm_notice);
  Story(id);
}
async function approveBundle(id) {
  const ids = [...document.querySelectorAll('.plan-cb:checked')].map(x => x.value);
  if (!ids.length) { toast('Select at least one action', true); return; }
  const r = await post(`/api/v1/cases/${id}/story/approve`, {action_ids: ids});
  const failed = r.results.filter(x => !x.ok);
  const second = r.results.filter(x => x.ok && x.awaiting_second_approval).length;
  toast(`${r.approved - second} approved${second ? ` · ${second} need a second lead (first approval recorded)` : ''}${failed.length ? ` · ${failed.length} not approved: ${failed[0].error}` : ''}`, failed.length > 0);
  refreshStatus(); Story(id);
}

// ================================================================= Dome Score
// CyberDome's posture figure (intelligence/dome_score.py). The server computes every pillar and the weighted score;
// moving a weight asks the server for a preview, and nothing changes for anyone until a lead saves the weights.
const DOME_BAND = {strong: 'Strong', fair: 'Fair', weak: 'Weak', 'no data': 'No data yet'};
// The reference under a Dome Score tile: where the score sits on the weak / fair / strong scale (0-100), in one line
function domeScale(score, bands) {
  const fair = (bands || {}).fair ?? 60, strong = (bands || {}).strong ?? 80;
  const at = score == null ? null : Math.max(0, Math.min(100, score));
  const band = at == null ? '' : at >= strong ? 'strong' : at >= fair ? 'fair' : 'weak';
  const lab = (k, text) => `<span class="${k === band ? 'on' : ''}">${text}</span>`;
  return `<div class="dome-scale" role="img" aria-label="${at == null ? 'No score yet' : `${at} of 100, ${DOME_BAND[band]}`}: weak below ${fair}, fair ${fair} to ${strong - 1}, strong ${strong} and above">
      <span class="w" style="width:${fair}%"></span><span class="f" style="width:${strong - fair}%"></span><span class="s" style="width:${100 - strong}%"></span>${at == null ? '' : `<i style="left:${at}%"></i>`}</div>
    <div class="dome-scale-l">${lab('weak', 'Weak')}${lab('fair', `Fair ${fair}+`)}${lab('strong', `Strong ${strong}+`)}</div>`;
}
// coloured by the score's own bands (strong / fair / below), as the server publishes them
const postureColor = v => { const B = (DOME && DOME.bands) || {strong: 80, fair: 60}; return v == null ? 'var(--c-other)' : v >= B.strong ? 'var(--c-low)' : v >= B.fair ? 'var(--c-high)' : 'var(--c-critical)'; };
const pbar = v => `<div class="pbar" aria-hidden="true"><span style="width:${v == null ? 0 : Math.max(2, v)}%;background:${postureColor(v)}"></span></div>`;
function domeRing(score) {
  const r = 52, c = 66, C = 2 * Math.PI * r, v = score == null ? 0 : score;
  return `<svg class="dome-ring" width="132" height="132" viewBox="0 0 132 132" role="img" aria-label="Dome Score ${score == null ? 'not available' : score + ' of 100'}">
    <circle cx="${c}" cy="${c}" r="${r}" fill="none" stroke-width="12" style="stroke:var(--surface-3)"/>
    <circle cx="${c}" cy="${c}" r="${r}" fill="none" stroke-width="12" stroke-linecap="round" stroke-dasharray="${v / 100 * C} ${C}" transform="rotate(-90 ${c} ${c})" style="stroke:${postureColor(score)}"/>
    <text x="${c}" y="${c + 8}" text-anchor="middle" class="num">${score == null ? '–' : score}</text><text x="${c}" y="${c + 26}" text-anchor="middle" class="of">of 100</text></svg>`;
}
let DOME = null, DOME_SEQ = 0, DOME_T = null;
// The baseline panel's state: how the weights are being set, the confirmed answers, the suggestion, the last analysis
let DOMEB = {b: null, h: null, mode: 'manual', w: null, sug: null, review: null, reviewOf: null, answer: null, rebase: false, draft: null};
const DOME_ANS = {by: {ai: 'AI', rule: 'Rule'}};
async function DomeScore() {
  const __g = GEN;
  const [d, h, b] = await Promise.all([api('/api/v1/dome-score'), api('/api/v1/dome-score/history'), api('/api/v1/dome-score/baseline')]);
  DOME = d;
  DOMEB = {...DOMEB, b, h, w: domeClamp(d.weights, b.limits), sug: null, review: null, reviewOf: null, answer: null, draft: null, rebase: false,
    mode: DOMEB.mode || 'manual'};
  domeRender(__g);
  if (document.getElementById('dome-preview')) domePreview();
}
const domeClamp = (w, L) => Object.fromEntries(Object.entries(w).map(([k, v]) => [k, Math.max(L.min, Math.min(L.max, Math.round(Number(v) || 0)))]));
const domeNames = () => Object.fromEntries((DOME ? DOME.pillars : []).map(p => [p.key, p.name]));
function domeRender(g) {
  const d = DOME, h = DOMEB.h, b = DOMEB.b;
  const names = domeNames();
  const v = d.weights_version, base = b.baseline;
  const counted = d.pillars.filter(p => p.counted).length;
  const hero = `<div class="dome-hero">${domeRing(d.score)}<div class="stack" style="gap:6px">
      <div class="dome-band ${esc(d.band.replace(' ', '-'))}">${esc(DOME_BAND[d.band] || d.band)}</div>
      <div class="small muted">${counted} of ${d.pillars.length} pillars counted · strong from ${d.bands.strong}, fair from ${d.bands.fair}</div>
      <div class="small muted">${base ? `Weights fixed: baseline ${esc(base.version)} (${esc(base.mode)}), approved by ${esc(base.approved_by)} on ${esc(dt(base.created_at))} UTC`
        : v ? `Weights set by ${esc(v.set_by)} on ${esc(dt(v.created_at))} UTC - not fixed as a baseline yet` : 'Default weights - not fixed as a baseline yet'}</div>
      <div class="small muted">Computed ${esc(dt(d.generated_at))} UTC. No figure on this page is written by AI.</div></div></div>`;
  const rows = d.pillars.map(p => `<tr><td><div class="t-title"><a href="${esc(p.link)}">${esc(p.name)}</a></div><div class="t-sub">${esc(p.module)}</div></td>
    <td><div class="inline" style="gap:10px">${pbar(p.score)}<span class="score">${p.score == null ? '–' : p.score}</span></div></td>
    <td><div>${esc(p.detail)}</div><div class="t-sub">${esc(p.formula)}</div></td>
    <td class="num">${nf(p.weight)}</td><td class="num">${p.counted ? nf(p.share_pct) + ' %' : '<span class="muted">not counted</span>'}</td>
    <td class="num strong">${p.counted ? p.contribution.toFixed(1) : '–'}</td></tr>`);
  const pillars = table(['Pillar', 'Score', 'What it counts', {h: 'Weight', num: true}, {h: 'Counts for', num: true}, {h: 'Points', num: true}], rows)
    + `<div class="small muted" style="padding:10px 16px">Points are each pillar's share of the score (shown to one decimal); they add up to the weighted mean${d.weighted_mean == null ? '' : ' (' + d.weighted_mean + ')'}, from which the penalties are taken${(d.penalties || []).filter(x => x.effect).length ? ': ' + d.penalties.filter(x => x.effect).map(x => `${esc(x.label)} ${x.effect}`).join(', ') : ' (none now)'}. A domain with no data is left out and the others share its weight.</div>`;
  const how = `<p style="margin-top:0">${esc(d.formula)}</p>
    <dl class="kv"><dt>Strong</dt><dd>${d.bands.strong} and above</dd><dt>Fair</dt><dd>${d.bands.fair} to ${d.bands.strong - 1}</dd><dt>Weak</dt><dd>below ${d.bands.fair}</dd></dl>
    <p class="small muted">The weights are fixed once, as the baseline, so the score stays comparable over time. Rules calculate, the AI analyses and challenges, people decide: the AI never writes a weight. Only a re-baseline - proposed by one lead with a reason and approved by another - changes them. Weights never change a pillar's own figure.</p>`;
  const weightsCard = base && !DOMEB.rebase ? domeLockedCard(base, b) : domeEditorCard(!!base);
  setMainG(g, page('Dome Score weights', "One posture figure for the whole estate: five domains, each computed from your tools' records, combined by weights fixed once as the baseline, less the whole-score penalties. Every domain links to its records.",
    btn('Refresh', 'refreshPage', [], 'ghost', 'refresh'),
    `${card('', hero)}
    <div class="mt">${card('Pillars', pillars, {sub: 'each from 0 to 100, computed by the platform', flush: true})}</div>
    ${b.proposal ? `<div class="mt">${domeProposalCard(b.proposal, base)}</div>` : ''}
    <div class="grid g-2 mt">${weightsCard}${card('How the score is made', how)}</div>
    <div class="mt">${domeHistoryCard(h, names)}</div>`));
}
// ---------------------------------------------------------------- fixed: the baseline record
function domeLockedCard(base, b) {
  const names = domeNames(), lead = can('approve_policy');
  const inp = base.inputs || {}, prof = inp.profile || {}, changes = inp.human_changes || {};
  const rows = Object.keys(base.weights).map(k => `<tr><td>${esc(names[k] || k)}</td><td class="num strong">${nf(base.weights[k])}</td>${base.suggested ? `<td class="num muted">${nf(base.suggested[k])}</td>` : ''}</tr>`);
  const answers = Object.entries(prof).map(([k, x]) => `<dt>${esc((b.questions[k] || {}).question || k)}</dt><dd>${esc([].concat(x).map(cap).join(', '))}</dd>`).join('');
  const record = `<details class="mt"><summary class="small">Baseline record: inputs, changes and the analysis the lead read</summary>
      <dl class="kv mt">${answers || '<dt>Setup answers</dt><dd>none (manual)</dd>'}<dt>Formula</dt><dd>version ${esc(inp.formula_version)}</dd>
      <dt>Changed by the lead</dt><dd>${Object.keys(changes).length ? Object.entries(changes).map(([k, c]) => `${esc(names[k] || k)} ${nf(c.suggested)} → ${nf(c.chosen)}`).join(' · ') : base.mode === 'autonomous' ? 'none - as suggested' : 'set by hand'}</dd></dl>
      ${base.analysis ? `<div class="mt">${domeAnalysisHtml(base.analysis)}${base.analysis.of_these_weights === false ? '<div class="small muted">That analysis was of slightly different weights.</div>' : ''}</div>` : '<div class="small muted mt">No analysis was attached.</div>'}</details>`;
  const body = `<div class="small">Baseline ${esc(base.version)} · ${esc(cap(base.mode))} · ${base.kind === 'rebaseline' ? `proposed by ${esc(base.proposed_by)}, ` : ''}approved by ${esc(base.approved_by)} on ${esc(dt(base.created_at))} UTC${base.note ? ` - ${esc(base.note)}` : ''}</div>
    ${table(['Pillar', {h: 'Weight', num: 1}, ...(base.suggested ? [{h: 'Suggested', num: 1}] : [])], rows, {flush: true})}
    ${record}
    ${lead && !b.proposal ? `<div class="mt">${btn('Propose a re-baseline', 'domeRebase', [true], 'sm')}</div><div class="small muted">Rare: for a large change such as a merger or a move to the cloud. A second lead approves; past scores stay archived as reported.</div>` : ''}`;
  return card('Weights - fixed', body, {sub: 'locked so the score stays comparable'});
}
function domeProposalCard(p, base) {
  const names = domeNames(), lead = can('approve_policy'), mine = window.ME && String(window.ME.id || '').toLowerCase() === String(p.proposed_by).toLowerCase();
  const from = (p.inputs || {}).from_weights || (base || {}).weights || {};
  const rows = Object.keys(p.weights).map(k => `<tr><td>${esc(names[k] || k)}</td><td class="num">${nf(from[k])}</td><td class="num strong">${nf(p.weights[k])}</td></tr>`);
  return card('Re-baseline waiting for a second lead', `<div class="small">Proposed by ${esc(p.proposed_by)} on ${esc(dt(p.created_at))} UTC (${esc(p.mode)}): ${esc(p.note)}</div>
    ${table(['Pillar', {h: 'Now', num: 1}, {h: 'Proposed', num: 1}], rows, {flush: true})}
    ${p.analysis ? `<div class="mt"><div class="t-title small">What it changes</div>${domeAnalysisHtml(p.analysis)}</div>` : ''}
    ${lead ? `<div class="form-row mt"><input class="input" id="dd-note" maxlength="2000" placeholder="Note (kept in the audit log)" aria-label="Decision note">
      ${mine ? '' : btn('Approve', 'domeDecide', ['approve', p.id], 'primary sm')}${btn(mine ? 'Withdraw' : 'Reject', 'domeDecide', ['reject', p.id], 'sm')}</div>
      ${mine ? '<div class="small muted">You proposed it: a different lead approves.</div>' : ''}` : ''}`, {sub: 'four-eyes'});
}
// ---------------------------------------------------------------- not fixed yet (or a re-baseline): the editor
function domeEditorCard(rebase) {
  const b = DOMEB.b, L = b.limits, lead = can('approve_policy'), names = domeNames();
  const total = Object.values(DOMEB.w).reduce((a, x) => a + x, 0);
  const seg = `<div class="seg" role="group" aria-label="How the weights are set">${[['manual', 'Manual'], ['autonomous', 'Autonomous']].map(([m, l]) =>
    `<button class="${DOMEB.mode === m ? 'on' : ''}" data-fn="domeMode" data-args="${arg(m)}" aria-pressed="${DOMEB.mode === m}">${l}</button>`).join('')}</div>`;
  const explain = DOMEB.mode === 'manual'
    ? 'Set the weights with the sliders. The AI can review them against the evidence before you fix them.'
    : 'The platform suggests the weights from a published formula over your tools, estate, blind spots, cases and the answers you confirm; the AI analyses them; you adjust and decide.';
  const profile = DOMEB.mode === 'autonomous' && lead ? domeProfileHtml(b) : '';
  const wrows = DOME.pillars.map(p => `<div><div class="t-title">${esc(p.name)}</div><div class="t-sub">${esc(p.module)}</div></div>
    <div class="slider"><input type="range" min="${L.min}" max="${L.max}" step="1" value="${DOMEB.w[p.key]}" id="dw-${esc(p.key)}" data-input="domeWeight" data-key="${esc(p.key)}" aria-label="${esc(p.name)} weight"></div>
    <input class="input" type="number" min="${L.min}" max="${L.max}" step="1" value="${DOMEB.w[p.key]}" id="dn-${esc(p.key)}" data-input="domeWeight" data-key="${esc(p.key)}" aria-label="${esc(p.name)} weight value">
    <div class="share small muted num" id="ds-${esc(p.key)}">–</div>`).join('');
  const reasons = DOMEB.sug ? domeReasonsHtml(DOMEB.sug, names) : '';
  const body = `${lead ? `<div class="inline" style="gap:10px;flex-wrap:wrap">${seg}<span class="small muted">${esc(explain)}</span></div>` : ''}
    ${profile}${reasons}
    <div class="wgrid mt"><div class="hd">Pillar</div><div class="hd slider">Weight</div><div class="hd">${L.min}-${L.max}</div><div class="hd share">Share</div>${wrows}</div>
    <div class="small mt" id="dome-total" aria-live="polite">${domeTotalText(total, L)}</div>
    <div class="dome-preview mt" id="dome-preview" aria-live="polite">Score with these weights: <b>${DOME.score == null ? '–' : DOME.score}</b> <span class="muted">(the weights in force)</span></div>
    <div class="inline mt" style="gap:8px;flex-wrap:wrap">${btn('Undo changes', 'resetDomeWeights', ['current'], 'ghost sm')}${btn('Default weights', 'resetDomeWeights', ['default'], 'ghost sm')}</div>
    ${lead ? `<div class="mt">${btn(DOMEB.mode === 'manual' ? 'Ask the AI to review these weights' : 'Review again', 'domeReview', [], 'sm')}</div>
      <div id="drev">${DOMEB.review ? domeReviewHtml() : ''}</div>
      <div class="form-row mt"><input class="input" id="dq" maxlength="1000" placeholder="Ask about the weights, e.g. why is Web low?" aria-label="Question about the weights" data-enter="domeAsk">${btn('Ask', 'domeAsk', [], 'sm')}</div>
      <div id="dans">${DOMEB.answer ? domeAnalysisHtml(DOMEB.answer) : ''}</div>
      <div class="form-row mt"><input class="input" id="dome-note" maxlength="2000" placeholder="${rebase ? 'Why re-baseline (required; kept in the audit log)' : 'Why these weights (kept in the audit log)'}" aria-label="Reason">
        ${btn(rebase ? 'Propose re-baseline' : 'Fix these weights', 'domeFix', [], 'primary')}${rebase ? btn('Cancel', 'domeRebase', [false], 'ghost') : ''}</div>
      <div class="small muted">${rebase ? 'A different lead approves the re-baseline; until then the current weights stay in force.' : 'Fixing locks the weights: from then on only a re-baseline approved by a second lead changes them.'}</div>`
    : '<div class="small muted mt">A lead fixes the weights once; you can try weights here and nothing is saved.</div>'}`;
  return card(rebase ? 'Propose a re-baseline' : 'Weights - fix them once', body, {sub: rebase ? 'one lead proposes, another approves' : 'not fixed yet'});
}
const domeTotalText = (t, L) => t === L.total ? `Total <b>${t}</b> of ${L.total}` : `Total <b style="color:var(--crit)">${t}</b> of ${L.total} - the weights must add up to exactly ${L.total} to be fixed`;
function domeProfileHtml(b) {
  const P = DOMEB.profile || {};
  const qs = Object.entries(b.questions).map(([k, q]) => q.multi
    ? `<div><div class="small">${esc(q.question)}</div><div class="inline" style="gap:10px;flex-wrap:wrap">${q.choices.map(c => `<label class="inline small"><input type="checkbox" id="dpq-${esc(k)}-${esc(c)}"${[].concat(P[k] || []).includes(c) ? ' checked' : ''}> ${esc(cap(c))}</label>`).join('')}</div></div>`
    : `<label class="small" style="display:block">${esc(q.question)}<select id="dpq-${esc(k)}" style="display:block;width:100%;max-width:260px"><option value="">–</option>${q.choices.map(c => `<option value="${esc(c)}"${P[k] === c ? ' selected' : ''}>${esc(cap(c))}</option>`).join('')}</select></label>`).join('');
  const dr = DOMEB.draft;
  return `<div class="mt"><div class="t-title small">1. About the organisation</div>
    <div class="form-row mt"><textarea id="dp-desc" rows="2" maxlength="2000" style="flex:1;min-width:220px" placeholder="Optional: describe the organisation in a few lines - the AI drafts the answers below for you to check" aria-label="Describe the organisation">${esc((dr || {}).desc || '')}</textarea>${btn('Draft answers', 'domeDraft', [], 'sm')}</div>
    ${dr ? `<div class="small muted">${esc(dr.source === 'llm' ? 'Drafted by the AI from your words' : 'Drafted by the platform from the estate')} - ${esc(dr.note)}${Object.keys(dr.reasons || {}).length ? ' ' + Object.entries(dr.reasons).map(([k, x]) => `${esc(cap(k))}: ${esc(x)}`).join('; ') : ''}${dr.llm_notice ? ` <span class="muted">(${esc(dr.llm_notice)})</span>` : ''}</div>` : ''}
    <div class="grid g-2 mt" style="gap:10px">${qs}</div>
    <div class="mt">${btn('2. Confirm answers and suggest weights', 'domeSuggest', [], 'sm')}</div></div>`;
}
function domeReasonsHtml(sug, names) {
  const rows = Object.keys(sug.weights).map(k => `<tr><td>${esc(names[k] || k)}</td><td class="num strong">${nf(sug.weights[k])}</td>
    <td class="small">${sug.reasons[k].map(r => `${esc(r.text)} <span class="muted">(${r.points > 0 ? '+' : ''}${nf(r.points)})</span>`).join('<br>')}</td></tr>`);
  return `<div class="mt"><div class="t-title small">3. Suggested weights - from the formula (version ${esc(sug.formula_version)}), never from the AI</div>
    ${table(['Pillar', {h: 'Suggested', num: 1}, 'Why (points before scaling to 100)'], rows, {flush: true})}
    ${(sug.notes || []).map(n => `<div class="small muted">${esc(n)}</div>`).join('')}
    <div class="small muted">The sliders below now hold these weights: adjust them if you disagree, then fix them.</div></div>`;
}
function domeAnalysisHtml(r) {
  const names = domeNames();
  const claims = (r.claims || []).map(c => `<li>${esc(c.text)} <span class="mono small muted">${esc((c.evidence_ids || []).join(', '))}</span></li>`).join('');
  const tens = (r.tensions || []).map(t => `<li><span class="tag">${esc(DOME_ANS.by[t.by] || t.by)}</span> <b>${esc(names[t.pillar] || t.pillar)}</b>: ${esc(t.text)} <span class="mono small muted">${esc((t.evidence_ids || []).join(', '))}</span></li>`).join('');
  return `<div class="callout info dome-analysis mt"><div class="small">${esc(r.summary || '')}</div>
    ${claims ? `<ul class="small" style="margin:6px 0 0 18px">${claims}</ul>` : ''}
    ${tens ? `<div class="small mt"><b>Tensions to consider</b></div><ul class="small" style="margin:4px 0 0 18px">${tens}</ul>` : ''}
    <div class="t-sub mt">${r.source === 'llm' ? 'Written by the AI from the evidence; every statement cites it, and the AI never sets a weight.' : 'Written by the platform from the figures.'}${r.llm_notice ? ' ' + esc(r.llm_notice) : ''}</div></div>`;
}
function domeReviewHtml() {
  const stale = DOMEB.reviewOf !== JSON.stringify(DOMEB.w);
  return `<div class="t-title small mt">${DOMEB.mode === 'autonomous' ? '4. ' : ''}Analysis of these weights</div>${domeAnalysisHtml(DOMEB.review)}${stale ? '<div class="small muted">You changed the weights since this analysis - review again to analyse the new ones.</div>' : ''}`;
}
function domeHistoryCard(h, names) {
  const marks = h.rebaselines.length ? h.rebaselines.map(x => `${x.kind === 'initial' ? 'fixed' : 're-baselined'} ${esc(x.day)} (baseline ${esc(x.version)})`).join(' · ') : 'no baseline fixed yet';
  const wsum = w => w ? Object.entries(w).map(([k, x]) => `${esc(names[k] || k)} ${x}`).join(' · ') : '–';
  const arch = h.archive.slice().reverse().map(a => `<tr><td class="mono small">${esc(a.day)}</td><td class="num">${a.score == null ? '–' : a.score}</td><td class="small">${a.baseline == null ? '–' : 'baseline ' + esc(a.baseline)}</td><td class="small muted">${wsum(a.weights)}</td></tr>`);
  const vers = h.versions.length ? h.versions.map(x => `<div class="list-row"><div class="grow"><div class="t-title">${esc(dt(x.created_at))} UTC · ${esc(x.set_by)}</div>
      <div class="t-sub">${wsum(x.weights)}${x.note ? ` - ${esc(x.note)}` : ''}</div></div></div>`).join('') : empty('No weights saved yet.');
  return card('Score history', `${sparkLine(h.trend.map(x => ({label: x.day.slice(5), value: x.score})), {label: 'Dome Score under the current weights', empty: 'Not enough history yet'})}
    <div class="small muted">Recalculated under the current weights, so the trend is comparable from start to finish · ${marks}</div>
    ${h.note ? `<div class="small muted">${esc(h.note)}</div>` : ''}
    <details class="mt"><summary class="small">Archive - scores as reported at the time (${h.archive.length} day${h.archive.length === 1 ? '' : 's'})</summary>
      ${table(['Day', {h: 'Score', num: 1}, 'Baseline in force', 'Weights then'], arch, {flush: true, empty: 'No daily snapshot yet.'})}</details>
    <details class="mt"><summary class="small">Every change of weights (${h.versions.length})</summary>${vers}</details>`, {sub: 'trend and archive'});
}
// ---------------------------------------------------------------- the editor's controls
function domeInputs() {
  const L = DOMEB.b ? DOMEB.b.limits : {min: 0, max: 100};
  return Object.fromEntries((DOME ? DOME.pillars : []).map(p => {
    const el = document.getElementById('dn-' + p.key);
    return [p.key, Math.max(L.min, Math.min(L.max, Math.round(Number(el && el.value) || 0)))];
  }));
}
function domeSetSliders(w) {
  Object.entries(w).forEach(([k, v]) => ['dw-', 'dn-'].forEach(pre => { const x = document.getElementById(pre + k); if (x) x.value = v; }));
  DOMEB.w = domeInputs();
  domeTotals();
}
function domeTotals() {
  const t = document.getElementById('dome-total'); if (t) t.innerHTML = domeTotalText(Object.values(DOMEB.w).reduce((a, x) => a + x, 0), DOMEB.b.limits);
  clearTimeout(DOME_T);
  DOME_T = setTimeout(domePreview, 250);
}
function domeWeight(el) {
  const k = el.dataset.key, L = DOMEB.b.limits;
  const v = Math.max(L.min, Math.min(L.max, Math.round(Number(el.value) || 0)));
  ['dw-', 'dn-'].forEach(pre => { const x = document.getElementById(pre + k); if (x && x !== el) x.value = v; });
  DOMEB.w = {...DOMEB.w, [k]: v};
  domeTotals();
}
async function domePreview() {
  const box = document.getElementById('dome-preview'); if (!box || !DOME) return;
  const w = domeInputs();
  const seq = ++DOME_SEQ;
  const r = await post('/api/v1/dome-score/preview', {weights: w});
  if (seq !== DOME_SEQ || !document.getElementById('dome-preview')) return;     // a newer preview is on its way
  const diff = r.score == null || DOME.score == null ? '' : r.score - DOME.score;
  box.innerHTML = `Score with these weights: <b>${r.score == null ? '–' : r.score}</b> <span class="muted">(${diff === '' ? 'no data' : diff === 0 ? 'same as now' : (diff > 0 ? '+' : '') + diff + ' against ' + DOME.score + ' now'}; not saved)</span>`;
  r.pillars.forEach(p => { const s = document.getElementById('ds-' + p.key); if (s) s.textContent = p.counted ? nf(p.share_pct) + ' %' : '–'; });
}
function resetDomeWeights(which) {
  if (!DOME) return;
  domeSetSliders(which === 'default' ? DOME.default_weights : (DOMEB.sug ? DOMEB.sug.weights : DOME.weights));
}
function domeReadProfile() {
  const out = {};
  Object.entries((DOMEB.b || {}).questions || {}).forEach(([k, q]) => {
    if (q.multi) { const v = q.choices.filter(c => { const el = document.getElementById(`dpq-${k}-${c}`); return el && el.checked; }); if (v.length) out[k] = v; }
    else { const el = document.getElementById('dpq-' + k); if (el && el.value) out[k] = el.value; }
  });
  return out;
}
function domeKeep() {   // carry what is on screen across a re-render
  if (document.getElementById('dn-identity')) DOMEB.w = domeInputs();
  if (document.getElementById('dpq-industry')) DOMEB.profile = domeReadProfile();
  const desc = document.getElementById('dp-desc'); if (desc && DOMEB.draft) DOMEB.draft.desc = desc.value;
}
function domeMode(m) { domeKeep(); DOMEB.mode = m; domeRender(GEN); domePreview(); }
function domeRebase(on) {
  DOMEB.rebase = !!on; DOMEB.sug = null; DOMEB.review = null; DOMEB.answer = null;
  if (on && DOMEB.b.baseline) DOMEB.w = {...DOMEB.b.baseline.weights};
  domeRender(GEN); if (on) domePreview();
}
async function domeDraft() {
  domeKeep();
  const desc = (($('#dp-desc') || {}).value || '').trim();
  const r = await post('/api/v1/dome-score/profile/draft', {description: desc});
  DOMEB.draft = {...r, desc};
  DOMEB.profile = r.answers || {};
  domeRender(GEN); domePreview();
  toast('Answers drafted - check each one before you confirm');
}
async function domeSuggest() {
  domeKeep();
  const s = await post('/api/v1/dome-score/suggest', {profile: DOMEB.profile || {}});
  DOMEB.sug = s; DOMEB.w = {...s.weights}; DOMEB.review = null; DOMEB.answer = null;
  domeRender(GEN); domePreview();
  await domeReview();
}
const domeTotalOk = () => Object.values(DOMEB.w).reduce((a, x) => a + x, 0) === DOMEB.b.limits.total;
async function domeReview() {
  domeKeep();
  if (!domeTotalOk()) { toast(`The weights must add up to exactly ${DOMEB.b.limits.total} before they are reviewed`, true); return; }
  const box = $('#drev'); if (box) box.innerHTML = '<div class="small muted mt">Analysing…</div>';
  const w = {...DOMEB.w};
  const r = await post('/api/v1/dome-score/review', {mode: DOMEB.mode, weights: w, profile: DOMEB.mode === 'autonomous' ? (DOMEB.profile || {}) : {}});
  DOMEB.review = r; DOMEB.reviewOf = JSON.stringify(w);
  const b2 = $('#drev'); if (b2) b2.innerHTML = domeReviewHtml();
}
async function domeAsk() {
  domeKeep();
  const q = (($('#dq') || {}).value || '').trim(); if (!q) return;
  if (!domeTotalOk()) { toast(`The weights must add up to exactly ${DOMEB.b.limits.total} first`, true); return; }
  const r = await post('/api/v1/dome-score/ask', {mode: DOMEB.mode, weights: DOMEB.w, question: q, profile: DOMEB.mode === 'autonomous' ? (DOMEB.profile || {}) : {}});
  DOMEB.answer = r;
  const box = $('#dans'); if (box) box.innerHTML = `<div class="small mt"><b>${esc(q)}</b></div>${domeAnalysisHtml(r)}`;
}
async function domeFix() {
  domeKeep();
  if (!domeTotalOk()) { toast(`The weights must add up to exactly ${DOMEB.b.limits.total}`, true); return; }
  const note = (($('#dome-note') || {}).value || '').trim();
  const body = {mode: DOMEB.mode, weights: DOMEB.w, profile: DOMEB.mode === 'autonomous' ? (DOMEB.profile || {}) : {}, note,
    review_id: DOMEB.review && DOMEB.reviewOf === JSON.stringify(DOMEB.w) ? DOMEB.review.id : null};
  if (DOMEB.rebase) {
    if (!note) { toast('A re-baseline needs a reason', true); return; }
    await post('/api/v1/dome-score/rebaseline', body);
    toast('Re-baseline proposed - a different lead approves it');
  } else {
    const r = await post('/api/v1/dome-score/baseline', body);
    toast(`Weights fixed as baseline ${r.baseline.version}. Dome Score ${r.score.score == null ? 'has no data yet' : 'is ' + r.score.score}.`);
  }
  DomeScore();
}
async function domeDecide(what, id) {
  const note = (($('#dd-note') || {}).value || '').trim();
  const r = await post(`/api/v1/dome-score/rebaseline/${encodeURIComponent(id)}/${what}`, {note});
  toast(what === 'approve' ? `Re-baseline approved: baseline ${r.baseline.version} is in force` : 'Re-baseline rejected - nothing changed');
  DomeScore();
}

// ================================================================= Executive view (CISO)
const EXEC = {days: 30, bucket: 'today'};
const BUCKET_LABEL = {overdue: 'Overdue', today: 'Today', tomorrow: 'Tomorrow', this_week: 'This week', later: 'Later'};
const KIND_LABEL = {incident: 'Incident', approval: 'Approval', vulnerability: 'Vulnerability', risk_acceptance: 'Risk acceptance',
  tuning: 'Tuning', tool: 'Tool', ai_credential: 'AI', finding: 'Finding'};
function sparkLine(points, o = {}) {
  const pts = points.filter(x => x.value != null);
  if (pts.length < 2) return `<div class="small muted">${esc(o.empty || 'Not enough history yet')}</div>`;
  const w = 360, h = 90, pad = 6, lo = Math.min(...pts.map(x => x.value)), hi = Math.max(...pts.map(x => x.value)), span = Math.max(1, hi - lo);
  const xy = pts.map((x, i) => [pad + i * (w - 2 * pad) / (pts.length - 1), h - 18 - (x.value - lo) / span * (h - 30)]);
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" width="100%" role="img" aria-label="${esc(o.label || 'trend')}">
    <polyline fill="none" stroke-width="2" style="stroke:var(--accent)" points="${xy.map(([x, y]) => x.toFixed(1) + ',' + y.toFixed(1)).join(' ')}"/>
    ${xy.map(([x, y], i) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.5" style="fill:var(--accent)"><title>${esc(pts[i].label)}: ${pts[i].value}</title></circle>`).join('')}
    <text x="0" y="${h - 4}">${esc(pts[0].label)}</text><text x="${w}" y="${h - 4}" text-anchor="end">${esc(pts[pts.length - 1].label)}</text></svg>`;
}
function execTile(h, P) {
  const v = h.value == null ? '–' : `${nf(h.value)}${h.unit || ''}`;
  const arrow = h.delta == null ? '' : h.delta > 0 ? '▲' : h.delta < 0 ? '▼' : '■';
  const tone = {better: 'var(--low)', worse: 'var(--crit)', flat: 'var(--text-3)'}[h.trend] || 'var(--text-3)';
  const foot = h.delta == null ? (h.previous == null ? 'no figure for the period before yet' : `previous ${nf(h.previous)}${h.unit || ''}`)
    : `<span style="color:${tone}">${arrow} ${nf(Math.abs(h.delta))}${h.unit === '%' ? ' pts' : h.unit || ''}</span> vs previous ${nf(h.previous)}${h.unit || ''}`;
  const ref = h.key === 'dome_score' ? domeScale(h.value, (P || {}).bands) : '';   // the score's scale, at a glance
  return `<a class="card kpi exec-kpi" href="${esc(h.link)}"><div class="label">${esc(h.label)}</div><div class="value">${v}</div>${ref}<div class="foot">${foot}</div></a>`;
}
function execAgenda(a) {
  const tabs = `<div class="seg" role="group" aria-label="When">${Object.keys(BUCKET_LABEL).map(b => `<button class="${b === EXEC.bucket ? 'on' : ''}" data-fn="execBucket" data-args="${arg(b)}">${esc(BUCKET_LABEL[b])} <span class="muted">${nf(a.counts[b])}</span></button>`).join('')}</div>`;
  const items = a.items.filter(x => x.bucket === EXEC.bucket);
  const rows = items.map(x => `<div class="list-row"><div>${status(x.severity === 'critical' ? 'critical' : x.severity === 'high' ? 'high' : x.severity === 'medium' ? 'medium' : 'info', cap(x.severity))}</div>
    <div class="grow"><div class="t-title"><a href="${esc(x.link)}">${esc(x.title)}</a></div><div class="t-sub">${esc(KIND_LABEL[x.kind] || cap(x.kind))} · ${esc(x.why)} · owner ${esc(x.owner)}</div></div>
    <div class="small mono" title="due (UTC)">${esc(dt(x.due))}</div></div>`);
  // the five most pressing per tab (already ordered by severity, then due date); the rest one click away
  return card('What needs a decision', `${tabs}<div class="mt" id="exec-items">${moreList(rows, 5, '', k => `+${k} more ${EXEC.bucket === 'overdue' ? 'overdue' : 'due ' + BUCKET_LABEL[EXEC.bucket].toLowerCase()}`) ||`<div class="empty">Nothing ${EXEC.bucket === 'overdue' ? 'overdue' : 'due ' + BUCKET_LABEL[EXEC.bucket].toLowerCase()}.</div>`}</div>`,
    {sub: 'due dates from response targets, SLAs, CISA KEV dates and expiries; "today" is your local day'});
}
function weekly(trend) {
  const weeks = {};
  trend.forEach(d => { const k = d.date.slice(0, 10); const w = new Date(k + 'T00:00:00Z'); w.setUTCDate(w.getUTCDate() - ((w.getUTCDay() + 6) % 7));
    const key = w.toISOString().slice(5, 10); weeks[key] = weeks[key] || {opened: 0, fixed: 0}; weeks[key].opened += d.opened; weeks[key].fixed += d.fixed; });
  return Object.entries(weeks).map(([label, values]) => ({label: 'week of ' + label, values}));
}
async function Executive() {
  const __g = GEN;
  const tz = -new Date().getTimezoneOffset();
  const [v, urg] = await Promise.all([api(`/api/v1/executive?days=${EXEC.days}&tz_offset_minutes=${tz}`), api('/api/v1/dashboard/urgent?limit=3')]);
  window.__exec = v;
  if (!v.agenda.counts[EXEC.bucket] && EXEC.bucket === 'today') EXEC.bucket = Object.keys(BUCKET_LABEL).find(b => v.agenda.counts[b]) || 'today';
  const I = v.incidents, V = v.vulnerabilities, P = v.phishing, C = v.coverage, O = v.operations, G = v.governance;
  const period = `<div class="seg" role="group" aria-label="Period">${v.periods.map(d => `<button class="${d === v.period_days ? 'on' : ''}" data-fn="execPeriod" data-args="${arg(d)}">${d} days</button>`).join('')}</div>`;
  const posture = card('Posture', `<div class="dome-hero">${domeRing(v.posture.score)}<div class="stack" style="gap:6px">
      <div class="dome-band ${esc(String(v.posture.band || '').replace(' ', '-'))}">${esc(DOME_BAND[v.posture.band] || v.posture.band || '')}</div>
      ${v.posture.pillars.filter(x => x.counted).map(x => `<div class="inline small" style="gap:8px"><a href="${esc(x.link)}" style="min-width:110px">${esc(x.name)}</a>${pbar(x.score)}<span class="score">${x.score == null ? '–' : x.score}</span></div>`).join('')}</div></div>
    <div class="mt"><div class="small muted">Dome Score over the period</div>${sparkLine(v.history.snapshots.map(x => ({label: x.day.slice(5), value: x.dome_score})), {label: 'Dome Score history', empty: v.history.note || 'Not enough history yet'})}</div>`,
    {sub: 'Dome Score and pillars now; history from the daily snapshots'});
  const inc = card('Threats and incidents', `<dl class="kv"><dt>Open</dt><dd>${nf(I.open)} ${Object.entries(I.open_by_severity).map(([k, n]) => chip(`${n} ${k}`, k + ' plain')).join(' ')}</dd>
      <dt>Unassigned</dt><dd>${nf(I.open_unassigned)}</dd><dt>Opened / resolved</dt><dd>${nf(I.period.opened)} / ${nf(I.period.closed)} <span class="t-sub">previous ${nf(I.previous.opened)} / ${nf(I.previous.closed)}</span></dd>
      <dt>Median time to resolve</dt><dd>${I.period.mttr_hours == null ? '–' : nf(I.period.mttr_hours) + ' h'}</dd></dl>
    <div class="small muted mt">Most at risk</div>${table(['Who / what', {h: 'Risk', num: 1}], I.most_at_risk.map(x => `<tr><td><a href="${esc(x.link)}">${esc(x.name)}</a></td><td class="num">${chip(x.band, x.band + ' plain')} ${nf(x.score)}</td></tr>`), {flush: true, empty: 'Nobody at risk'})}
    ${I.techniques.length ? `<div class="small muted mt">Techniques seen</div><div>${I.techniques.map(t => `<span class="tag mono">${esc(t.technique)} · ${nf(t.cases)}</span>`).join(' ')}</div>` : ''}`, {sub: `last ${v.period_days} days`});
  // a section is null when its module is not in this build (NAM: no vulnerability or phishing module)
  const vul = V && card('Vulnerabilities and exposure', `<dl class="kv"><dt>Open</dt><dd>${nf(V.open)} ${Object.entries(V.by_priority).sort().map(([k, n]) => chip(`${n} ${k}`, (k === 'P1' ? 'critical' : k === 'P2' ? 'high' : 'medium') + ' plain')).join(' ')}</dd>
      <dt>Known exploited</dt><dd>${nf(V.kev_open)}</dd><dt>Internet-exposed</dt><dd>${nf(V.internet_exposed_open)}</dd><dt>Within SLA</dt><dd>${V.sla_compliance_pct == null ? '–' : nf(V.sla_compliance_pct) + ' %'} <span class="t-sub">${nf(V.sla_breached)} past SLA</span></dd>
      <dt>Fixed in period</dt><dd>${nf(V.period.fixed)} <span class="t-sub">${nf(V.period.fixed_within_sla)} within SLA${V.period.mean_days_to_fix == null ? '' : ' · mean ' + nf(V.period.mean_days_to_fix) + ' days'}</span></dd></dl>
    <div class="small muted mt">Opened and fixed by week</div>${hbars(weekly(V.trend), ['opened', 'fixed'], {label: 'findings opened and fixed by week', empty: 'No findings opened or fixed in this period'})}
    <div class="small muted mt">By owning team</div>${hbars(Object.entries(V.per_team).map(([t, x]) => ({label: t, values: {'past SLA': x.sla_breached, 'within SLA': x.open - x.sla_breached}})), ['past SLA', 'within SLA'], {label: 'open findings by team'})}`);
  const ph = P && card('People and phishing', `<dl class="kv"><dt>Reported</dt><dd>${nf(P.period.reported)} <span class="t-sub">previous ${nf(P.previous.reported)}</span></dd>
      <dt>Harmful</dt><dd>${P.period.harmful_share_pct == null ? '–' : nf(P.period.harmful_share_pct) + ' %'}</dd><dt>Clicked</dt><dd>${nf(P.period.people_who_clicked)} ${P.period.people_who_clicked === 1 ? 'person' : 'people'}${P.period.repeat_clickers.length ? ` · ${nf(P.period.repeat_clickers.length)} more than once` : ''}</dd>
      <dt>Closed automatically</dt><dd>${nf(P.period.auto_closed)}</dd><dt>People reporting</dt><dd>${nf(P.period.reporters)}</dd></dl>
    <div class="mt">${donut(P.period.verdicts, CHART_COLOR)}</div>`);
  const cov = card('Coverage and resilience', `<dl class="kv"><dt>Machines with EDR</dt><dd>${C.edr_coverage_pct == null ? '–' : nf(C.edr_coverage_pct) + ' %'} <span class="t-sub">${C.missing_edr.length ? 'missing: ' + C.missing_edr.map(esc).join(', ') : 'none missing'}</span></dd>
      ${C.devices_fully_covered_pct == null ? '' : `<dt>Devices with every control</dt><dd>${nf(C.devices_fully_covered_pct)} % <span class="t-sub">${(C.controls || []).map(x => `${esc(x.label)} ${x.covered_percent == null ? '–' : nf(x.covered_percent) + ' %'}`).join(' · ')}</span></dd>`}
      ${C.priority_blind_spots == null ? '' : `<dt>ATT&amp;CK coverage</dt><dd>${C.attack_coverage_pct == null ? '–' : nf(C.attack_coverage_pct) + ' %'} <span class="t-sub">${nf(C.priority_blind_spots)} priority blind spots · ${nf(C.single_source_priority)} seen by one tool only</span></dd>`}
      ${C.assets == null ? '' : `<dt>Assets not in the CMDB</dt><dd>${nf(C.not_in_cmdb)}</dd>`}<dt>Tools</dt><dd>${nf(C.tools.enabled)} connected${C.tools.unhealthy.length ? ' · ' + status('high', C.tools.unhealthy.length + ' not delivering') : ' · all delivering'}</dd></dl>`);
  const ops = card('Operations', `<dl class="kv"><dt>Actions run under policy</dt><dd>${nf(O.automation_rate_pct)} %</dd><dt>Approvals waiting</dt><dd>${nf(O.pending_approvals)}</dd>
      <dt>Open cases</dt><dd>${nf(O.open_cases)} <span class="t-sub">${nf(O.unassigned_cases)} unassigned</span></dd></dl>
    ${O.workload.length ? table(['Analyst', {h: 'Open cases', num: 1}], O.workload.map(x => `<tr><td class="small">${esc(x.analyst)}</td><td class="num">${nf(x.open_cases)}</td></tr>`), {flush: true}) : ''}`);
  const gov = card('Governance', `<dl class="kv"><dt>Policy changes</dt><dd>${nf(G.policy_changes)}</dd><dt>Access changes</dt><dd>${nf(G.access_changes)}</dd>
      <dt>Break-glass sign-ins</dt><dd>${nf(G.break_glass_uses)}</dd><dt>Actions approved / rejected</dt><dd>${nf(G.actions_approved)} / ${nf(G.actions_rejected)}</dd><dt>Audit events</dt><dd>${nf(G.audit_events)}</dd></dl>`,
    {sub: `last ${v.period_days} days · from the audit log`});
  const sup = v.suppliers && card('Third parties', table(['Supplier', 'Criticality', {h: 'Findings', num: 1}], v.suppliers.map(x => `<tr><td>${esc(x.supplier)}</td><td>${chip(x.criticality || '–', 'plain')}</td><td class="num">${nf(x.findings)} ${chip(x.worst, x.worst + ' plain')}</td></tr>`), {flush: true, empty: 'No supplier finding in this period'}));
  const D = v.data_protection;
  const dp = D && card('Data protection', `<dl class="kv"><dt>DLP alerts this week</dt><dd>${nf(D.alerts)} <span class="t-sub">week before ${nf(D.previous)}</span></dd>
      <dt>Need a person</dt><dd>${nf(D.needs_a_person)}${D.needs_a_person_percent == null ? '' : ` <span class="t-sub">${nf(D.needs_a_person_percent)} %</span>`}</dd>
      <dt>Personal data</dt><dd>${nf(D.personal_data)}</dd></dl>`, {sub: `the ${nf(D.days)} days up to the newest alert`});
  const ai = v.ai ? card('AI use', `${meter(v.ai.fraction == null ? 0 : 100 * v.ai.fraction)}<div class="small muted">${nf(v.ai.used_tokens)} of ${v.ai.monthly_budget ? nf(v.ai.monthly_budget) : 'no cap'} tokens this month</div>`) : '';
  const brief = `<div id="exec-brief">${btn('Write a brief from these figures', 'execBrief', [], 'sm')}</div>`;
  setMainG(__g, page('Executive view', `Everything security across the organisation, computed from the records - no figure here is written by AI. Last ${v.period_days} days against the ${v.period_days} before; computed ${esc(dt(v.generated_at))} UTC.`,
    `${period}${btn('Board pack', 'goTo', ['#/reports'], 'sm')}`,
    `${helloBlock()}${urgentStrip(urg, {take: false})}<div class="grid g-4 exec-kpis">${v.headline.map(h => execTile(h, v.posture)).join('')}</div>
    <div class="grid g-2e mt">${execAgenda(v.agenda)}${posture}</div>
    <div class="mt">${card('Brief', brief, {sub: 'the model only narrates the figures above and cites each one; without it the platform writes the brief'})}</div>
    <details class="exec-more mt"><summary>More detail - ${[['incidents', inc], ['vulnerabilities', vul], ['data protection', dp], ['phishing', ph], ['coverage', cov], ['operations', ops], ['governance', gov], ['third parties', sup], ['AI use', ai]].filter(([, c]) => c).map(([n]) => n).join(', ')}</summary>
    <div class="grid g-2 mt">${[inc, vul || dp].filter(Boolean).join('')}</div>
    <div class="grid g-3 mt">${[vul ? dp : '', ph, cov, ops].filter(Boolean).join('')}</div>
    <div class="grid g-3 mt">${[gov, sup, ai].filter(Boolean).join('')}</div></details>`));
}
function execPeriod(d) { EXEC.days = d; Executive(); }
function execBucket(b) { EXEC.bucket = b; const v = window.__exec; if (v) { const el = $('#exec-items'); const tmp = document.createElement('div'); tmp.innerHTML = execAgenda(v.agenda); const card = el.closest('.card'); card.outerHTML = tmp.innerHTML; } }
async function execBrief() {
  const tz = -new Date().getTimezoneOffset();
  const r = await post(`/api/v1/executive/brief?days=${EXEC.days}&tz_offset_minutes=${tz}`);
  const cites = c => (c.evidence_ids || []).map(i => `<abbr class="cite" tabindex="0" data-tip="${esc((r.evidence.find(e => e.id === i) || {}).claim || '')}">${esc(i)}</abbr>`).join(' ');
  $('#exec-brief').innerHTML = `<p style="margin-top:0">${esc(r.summary || '')}</p>${(r.claims || []).length ? `<ul>${r.claims.map(c => `<li>${esc(c.text)} ${cites(c)}</li>`).join('')}</ul>` : ''}
    <div class="t-sub">${r.source === 'llm' ? 'Written by the model from the figures above; each statement cites the figure it rests on.' : 'Written by the platform from the figures above.'}</div>${llmNotice(r)}`;
}

// ================================================================= registry
window.VIEWS = {executive: Executive, trace: Trace, search: Search, story: Story, overview: Overview, 'dome-score': DomeScore, intelligence: Intelligence, cases: Cases, entity: Entity, approvals: Approvals, phishing: Phishing,
  suppliers: Suppliers, vulnerabilities: Vulnerabilities, cloud: Cloud, coverage: Coverage, 'shadow-it': ShadowIt, integrations: Integrations, 'ai-usage': AiUsage,
  policy: Policy, reports: Reports, access: Access, audit: Audit, watchlists: Watchlists, tuning: Tuning};
Object.assign(ALLOWED, {saveValueInput, casePage, approvalPage, actDetail, showMore, notifyTest, assignCase, addNote, ownerFilter, reportPlan, buildPlanned, savePlanned, buildTemplate, runDeep, approveBundle, approvalFilter, intelAll, askIntel, refreshIntel, insightAct, intelFilter, caseFilter, runInc, runPh, act, decide, upload, vmRefresh, ticketSync,
  campaign, vmAsk, misRoute, misVerb, ownUpload, ownClear, testConn, runJob, preflight, configure, pauseConn, setConnView, proposeConfig, approveConfig,
  rejectConfig, closePanel, showHistory, showImport, importConfig, restoreConfig, showLists, proposeLists, saveLlmPolicy, checkModels, loadCalls, kill, approvePolicy, report, compliancePack, grant, approveGrant, revokeGrant, revokeKey, newKey, auditExport, wlUpload, wlRemove, tuneDraft, tuneBlank, tuneSuggest, tunePreview, tunePropose, tuneDecide, tuneAutoclose, tuneActSuggest, styleUpload, styleSave, styleRemove, styleReset});

// ================================================================= CISO view, coverage and tool health, data protection
// Every figure below is computed by the server. The AI's part is its own close / escalate decision on a DLP alert,
// shown beside the computed one and the analyst's; it never sets a score, a severity or a count.
const HEALTH_K = {critical: 'critical', warning: 'medium', healthy: 'ok', not_reported: 'info'};
const HEALTH_LABEL = {critical: 'Critical', warning: 'Warning', healthy: 'Healthy', not_reported: 'Not reported'};
const OUTCOME_LABEL = {close_benign: 'Close as benign', escalate: 'Escalate', review: 'Needs a person'};
const OUTCOME_K = {close_benign: 'ok', escalate: 'critical', review: 'medium'};
const STATE_LABEL = {missing: 'Missing', silent: 'Silent', off: 'Off', unknown: 'Unknown', ok: 'In place'};
const TOOL_NAMES = {forcepoint_dlp: 'Forcepoint DLP', silverfort: 'Silverfort', trend_micro: 'Trend Micro', trellix_epo: 'Trellix ePO',
  directory_export: 'Directory export', controls: 'Control coverage', platform: 'Platform'};
const toolName = t => TOOL_NAMES[t] || cap(t);
const scoreBar = v => `<div class="bar"><span style="width:${Math.max(2, Math.min(100, v))}%;background:${v >= 85 ? 'var(--c-low)' : v >= 70 ? 'var(--c-medium)' : 'var(--c-high)'}"></span></div>`;
const signed = v => (v > 0 ? '+' : '') + v;
const healthRows = tools => tools.map(t => `<div class="list-row"><div class="grow"><div class="t-title">${esc(toolName(t.tool))}</div><div class="t-sub">${esc(t.headline)}</div></div>${status(HEALTH_K[t.status] || 'info', HEALTH_LABEL[t.status] || cap(t.status))}</div>`).join('') || empty('No tool has reported its health yet.');

// The CISO view (Dome Score). Every figure is the server's; the plain-words brief is written by rule, and by the model
// only when asked (and then every sentence cites a computed figure).
const BAND_COLOR = {strong: 'var(--c-low)', fair: 'var(--c-medium)', weak: 'var(--c-high)', poor: 'var(--c-critical)'};
const STAGES = ['shadow', 'recommend', 'decide'];
function domeGauge(score, band) {
  const w = 260, h = 150, cx = 130, cy = 132, r = 108;
  const pt = v => { const a = Math.PI * (1 - v / 100); return [cx + r * Math.cos(a), cy - r * Math.sin(a)]; };
  const arc = (a, b, col, sw) => { const [x1, y1] = pt(a), [x2, y2] = pt(b); return `<path d="M${x1.toFixed(1)} ${y1.toFixed(1)} A${r} ${r} 0 0 1 ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke-width="${sw}" stroke-linecap="round" style="stroke:${col}"/>`; };
  const ticks = [50, 70, 85].map(v => { const [x, y] = pt(v); return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.5" style="fill:var(--surface)"/>`; }).join('');
  const val = score == null ? '' : arc(0.5, Math.max(1, Math.min(99.5, score)), BAND_COLOR[band] || 'var(--dome)', 16);
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" style="max-width:300px" role="img" aria-label="Dome Score ${esc(score ?? 'not measured')} of 100">
    ${arc(0.5, 99.5, 'var(--surface-3)', 16)}${val}${ticks}
    <text x="${cx}" y="${cy - 22}" text-anchor="middle" style="fill:var(--text);font-size:44px;font-weight:700">${score == null ? '–' : esc(score)}</text>
    <text x="${cx}" y="${cy + 2}" text-anchor="middle" style="fill:var(--text-2);font-size:13px">${score == null ? 'not measured yet' : 'of 100 · ' + esc(cap(band))}</text>
    <text x="14" y="${h - 2}" style="fill:var(--text-3);font-size:11px">0</text><text x="${w - 30}" y="${h - 2}" style="fill:var(--text-3);font-size:11px">100</text></svg>`;
}
function sparkline(points) {
  const pts = points.filter(p => p.score != null);
  if (pts.length < 2) return `<div class="small muted">${pts.length ? 'One day recorded so far: the trend line starts with the second day.' : 'No day recorded yet.'}</div>`;
  const w = 320, h = 64, lo = Math.min(...pts.map(p => p.score)) - 2, hi = Math.max(...pts.map(p => p.score)) + 2;
  const xy = pts.map((p, i) => [8 + i * (w - 16) / (pts.length - 1), h - 8 - (p.score - lo) / Math.max(1, hi - lo) * (h - 16)]);
  const [lx, ly] = xy[xy.length - 1];
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" role="img" aria-label="Dome Score over ${pts.length} days, from ${esc(pts[0].score)} to ${esc(pts[pts.length - 1].score)}">
    <polyline fill="none" stroke-width="2.5" style="stroke:var(--dome)" points="${xy.map(([x, y]) => x.toFixed(1) + ',' + y.toFixed(1)).join(' ')}"/>
    <circle cx="${lx.toFixed(1)}" cy="${ly.toFixed(1)}" r="4" style="fill:var(--dome)"/></svg>
    <div class="small muted inline" style="justify-content:space-between"><span>${esc(day(pts[0].day))} · ${esc(pts[0].score)}</span><span>${esc(day(pts[pts.length - 1].day))} · ${esc(pts[pts.length - 1].score)}</span></div>`;
}
const ladder = stage => `<span class="ladder" aria-label="stage ${esc(stage)}">${STAGES.map(st => `<span class="rung${st === stage ? ' on' : STAGES.indexOf(st) < STAGES.indexOf(stage) ? ' done' : ''}">${esc(cap(st))}</span>`).join('')}</span>`;
const briefHtml = b => `${b.llm_notice ? `<div class="small muted" style="margin-bottom:6px">${esc(b.llm_notice)}</div>` : ''}<p style="margin:0 0 10px;line-height:1.55">${esc(b.summary)}</p>
  <div class="stack" style="gap:6px">${(b.claims || []).map(c => `<div class="small">${esc(c.text)} ${(c.evidence_ids || []).map(i => `<span class="tag" title="${esc((b.evidence.find(e => e.id === i) || {}).claim || '')}">${esc(i)}</span>`).join('')}</div>`).join('')}</div>
  <div class="t-sub" style="margin-top:8px">${b.source === 'deterministic' ? 'Written by rule from the computed figures.' : 'Written by the AI from the computed figures; every statement cites one (hover a tag). Uncited statements and figures are removed.'}</div>`;

async function Ciso() {
  const __g = GEN;
  // the home of this build when the inherited Overview is not offered: it opens, like the Overview, with the greeting and
  // what needs immediate attention (api/urgent.py)
  const [d, urg] = await Promise.all([api('/api/v1/dashboard/ciso'), api('/api/v1/dashboard/urgent?limit=3').catch(() => null)]);
  const p = d.posture, cov = d.coverage, h = d.tool_health, x = d.dlp, w = x.week, gv = d.governance, mv = p.movement;
  const change = p.trend.change;
  const tiles = p.domains.map(m => {
    const mvd = mv && mv.domains.find(r => r.id === m.id);
    const worst = m.factors.filter(f => (f.effect || 0) < 0).sort((a, b) => a.effect - b.effect)[0];
    return `<div class="card dom-tile${m.measured ? '' : ' off'}"><div class="card-b">
      <div class="inline" style="justify-content:space-between"><span class="small strong">${esc(m.label)}</span><span class="t-sub">weight ${esc(m.weight)}</span></div>
      ${m.measured ? `<div class="dom-score">${esc(Math.round(m.score))}${mvd && mvd.change ? `<span class="delta ${mvd.change < 0 ? 'down' : 'up'}">${esc(signed(mvd.change))}</span>` : ''}</div>${scoreBar(m.score)}
        <div class="t-sub" style="margin-top:6px;white-space:normal">${worst ? esc(worst.label) + ': ' + esc(worst.value) : 'Nothing lowers this domain.'}</div>`
      : `<div class="dom-score muted">–</div><div class="t-sub" style="white-space:normal">${esc(m.reason || 'Not measured')}</div>`}</div></div>`;
  }).join('');
  const levers = p.levers.slice(0, 6).map((l, i) => `<div class="list-row"><span class="score">${i + 1}</span><div class="grow"><div class="t-title" style="white-space:normal">${esc(l.action)}</div><div class="t-sub">${esc(l.domain)} · ${esc(l.label)}: ${esc(l.value)}</div></div>
    <span class="gain">+${esc(l.gain)}</span>${go(l.link, 'Open', 'small')}</div>`).join('');
  const moved = mv ? `<div class="small" style="margin-bottom:8px">Since ${esc(mv.since)}: <b>${esc(mv.from)} → ${esc(mv.to)}</b> (${esc(signed(mv.change))})</div>`
    + mv.domains.map(r => `<div class="list-row small"><span class="grow">${esc(r.label)}${r.note ? ` <span class="muted">(${esc(r.note)})</span>` : ''}</span><span class="muted">${r.before == null ? '–' : esc(r.before)} → ${r.after == null ? '–' : esc(r.after)}</span><span class="score">${r.contribution == null ? '' : esc(signed(r.contribution))}</span></div>`).join('')
    + (mv.other ? `<div class="list-row small"><span class="grow muted">Whole-score penalties and domains measured</span><span class="score">${esc(signed(mv.other))}</span></div>` : '')
    : empty('This is the first day recorded: the change and its causes appear from the second day.');
  const people = x.people.map(u => `<div class="list-row small"><div class="grow">${entLink(u.entity_id, u.name)}<div class="t-sub">${nf(u.escalated)} escalated · ${nf(u.personal_data)} with personal data</div></div>
    ${u.risky_sign_in ? '<span class="tag hot">risky sign-in</span>' : ''}${u.privileged ? '<span class="tag hot">privileged</span>' : ''}</div>`).join('');
  const types = table(['Decision type', 'Stage', {h: 'AI decisions', num: 1}, {h: 'Agreement', num: 1}, 'Target', 'Next step'], d.autonomy.decision_types.map(t => `<tr>
    <td class="t-title" style="white-space:normal">${esc(t.label)}</td><td>${ladder(t.stage)}</td><td class="num">${nf(t.ai_decisions)}</td>
    <td class="num">${t.agreement_percent == null ? '–' : esc(t.agreement_percent) + '%'}</td><td class="small">${t.target ? `${esc(t.target.agreement_percent)}% over ${nf(t.target.min_sample)}` : '<span class="muted">not set</span>'}</td>
    <td class="small" style="white-space:normal">${t.pending ? `Promotion to ${esc(t.pending.stage)} awaits a second lead` : t.eligible ? `Ready for ${esc(t.next_stage)}` : `<span class="muted">${esc(t.blocked_by || '')}</span>`}</td></tr>`));
  const a = gv.audit;
  const gov = [
    ['Audit trail', a.verified == null ? `${nf(a.events)} events · not verified yet (the hourly self-check verifies it)` : a.verified ? `${nf(a.events)} events · hash chain intact up to event ${nf(a.verified_up_to)}, checked ${dt(a.verified_at)}` : 'Hash chain BROKEN - see the audit log', a.verified === false],
    ['Approvals waiting', `${nf(gv.approvals_waiting)} action(s) await a person · <a href="#/approvals">approvals</a>`, false],
    ['Automated actions', gv.kill_switch ? 'Halted by the kill switch' : 'Allowed only as the autonomy policy says', gv.kill_switch],
    ['Autonomy policy', gv.autonomy_policy_version ? 'version ' + esc(gv.autonomy_policy_version) : 'the default (nothing changed)', false],
    ['AI model', gv.model === 'on' ? `On · ${nf(gv.model_calls_30d)} calls in 30 days · ${nf(gv.model_statements_removed_30d)} uncited statement(s) removed` : 'Off: every figure and disposition is computed', false],
    ['Personal-data incidents', `${nf(d.regulatory.personal_data_escalations)} escalated; a person decides reportability (DPDP / CERT-In)`, d.regulatory.personal_data_escalations > 0],
  ].map(([k, v, warn]) => `<div class="list-row small"><span class="strong" style="min-width:150px">${esc(k)}</span><span class="grow${warn ? ' hot-text' : ''}" style="white-space:normal">${v}</span></div>`).join('');
  const changes = d.changes.recent.map(c => `<div class="list-row small"><div class="grow">${esc(toolName(c.tool))}<div class="t-sub">${dt(c.at)} · ${nf(c.diff.count)} item(s) changed${c.reference ? ' · ' + esc(c.reference) : ''}</div></div>${c.planned ? status('ok', 'Recorded') : status('high', 'Unplanned')}</div>`).join('');
  setMainG(__g, page('Dome Score', `The CISO view across ${nf(h.tools.length)} connected tools. Every figure is computed from stored records and opens onto its evidence; the score uses formula ${esc(p.formula_version)}; weights: ${esc(p.weights_status)}.`,
    btn('Weekly brief', 'cisoReport', ['cyberdome_ciso_weekly'], 'ghost', 'download') + btn('Board report', 'cisoReport', ['cyberdome_board_monthly'], 'ghost', 'download') + btn('Refresh', 'refreshPage', [], 'ghost', 'refresh'),
    `${helloBlock()}${urgentStrip(urg, {take: can('investigate')})}<div class="grid ciso-hero">
      <div class="card"><div class="card-b" style="text-align:center">${domeGauge(p.score, p.band)}
        <div class="small" style="margin-top:4px">${change == null ? '<span class="muted">No earlier day recorded yet</span>' : `<span class="delta ${change < 0 ? 'down' : 'up'}">${esc(signed(change))}</span> over ${esc(p.trend.days)} days`}</div>
        <div style="margin-top:10px">${sparkline(p.trend.points)}</div>
        <div class="t-sub" style="margin-top:8px">${nf(p.measured_domains.length)} of ${nf(p.domains.length)} domains measured · bands: strong 85+, fair 70+, weak 50+ (draft)</div></div></div>
      ${card('In plain words', `<div id="ciso-brief">${briefHtml(d.brief)}</div>`, {right: d.governance.model === 'on' ? btn('Explain with AI', 'cisoExplain', [], 'sm') : ''})}
    </div>
    <div class="grid g-5 mt">${tiles}</div>
    <div class="grid g-kpi mt">
      ${kpi('DLP alerts this week', w.available ? nf(w.alerts) : '–', w.available ? `${nf(w.previous)} the week before · <a href="#/dlp">queue</a>` : 'no DLP alert yet')}
      ${kpi('Needing a person', w.available && w.needs_a_person_percent != null ? w.needs_a_person_percent + '%' : '–', w.available ? `${nf(w.needs_a_person)} of ${nf(w.alerts)} this week; the rest the computed check would close` : '', false)}
      ${kpi('Personal data', nf(w.available ? w.personal_data : 0), 'DLP alerts this week with PAN / Aadhaar-class data', w.personal_data > 0)}
      ${kpi('Critical cases', nf(d.cases.critical), `${nf(d.cases.high)} high · <a href="#/cases">all cases</a>`, d.cases.critical > 0)}
      ${kpi('Full control coverage', cov.available ? cov.coverage_percent + '%' : '–', cov.available ? `${nf(cov.devices_short_count)} of ${nf(cov.baseline.devices)} devices short · <a href="#/controls">details</a>` : esc(cov.reason || ''), cov.available && cov.devices_short_count > 0)}
      ${kpi('Tool health', h.counts.critical ? nf(h.counts.critical) + ' critical' : h.counts.warning ? nf(h.counts.warning) + ' warning' : 'Healthy', `${nf(h.tools.length)} tools watched`, h.counts.critical > 0)}
    </div>
    <div class="grid g-2e mt">
      ${card('What would raise the score most', levers || empty('Nothing is lowering the score.'), {sub: 'points regained (at most)'})}
      ${card('Why the score moved', moved, {sub: 'contribution to the whole score'})}
    </div>
    <div class="grid g-2e mt">
      ${card('Data protection this week', w.available ? hbars(Object.entries(w.by_channel).map(([k, v]) => ({label: k.replace('dlp.', '').replace('_', ' '), values: {alerts: v}})), ['alerts'], {label: 'DLP alerts by channel'})
        + `<div class="mt">${donut(x.by_computed, {close_benign: 'var(--c-low)', escalate: 'var(--c-critical)', review: 'var(--c-medium)'})}</div>
        ${x.noisy_rules.length ? `<div class="t-sub mt">Rules analysts keep closing: ${x.noisy_rules.map(r => esc(r.rule)).join(' · ')} · <a href="#/dlp">propose a change</a></div>` : ''}` : empty('No DLP alert yet.'), {sub: 'as of ' + esc(dt(w.as_of))})}
      ${card('People to look at first', people || empty('No escalated DLP alert in the last 30 days.'), {sub: 'escalated DLP alerts, 30 days'})}
    </div>
    <div class="grid g-2e mt"><div id="ciso-cross"></div><div id="ciso-weights"></div></div>
    <div class="mt">${card('AI decisions: earned autonomy', types, {flush: true, sub: esc(d.autonomy.rule)})}</div>
    <div class="grid g-2e mt">
      ${card('Governance and assurance', gov, {right: go('#/audit', 'Audit log', 'small')})}
      ${card('Changes to the tools', `${d.changes.in_progress.length ? `<div class="small" style="margin-bottom:6px">In progress: ${d.changes.in_progress.map(c => esc(toolName(c.tool)) + ' (' + esc(c.reference) + ')').join(', ')}</div>` : ''}${changes || empty('No configuration change since the first snapshot.')}
        <div class="t-sub" style="margin-top:6px">${nf(d.changes.unplanned_7d)} unplanned in 7 days · exported by ${esc(d.changes.exporting_tools.map(toolName).join(', ') || 'no tool')}</div>`, {right: go('#/config', 'Changes', 'small')})}
    </div>
    <div class="grid g-2e mt">
      ${card('Tool health', healthRows(h.tools), {right: go('#/controls', 'Findings', 'small')})}
      ${card('Devices to fix first', cov.available ? (cov.devices_short.map(r => `<div class="list-row small"><span class="score">${esc(r.rank)}</span><div class="grow">${entLink(r.entity_id, r.name)}<div class="t-sub">${esc(r.missing.map(m => m.label + ': ' + (STATE_LABEL[m.state] || m.state).toLowerCase()).join(' · '))}</div></div></div>`).join('') || empty('Every listed device has every expected control.')) : empty(cov.reason), {right: go('#/controls', 'All devices', 'small')})}
    </div>
    <div class="mt">${card('Open critical and high cases', d.cases.items.map(c => `<div class="list-row click" data-fn="goTo" data-args="${arg('#/cases/' + c.id)}">${chip(c.severity)}<div class="grow"><div class="t-title">${esc(c.title)}</div><div class="t-sub">${esc(domLabel(c.domain))} · ${esc(cap(c.status))} · ${c.owner ? 'owner ' + esc(c.owner) : 'no owner yet'} · opened ${dt(c.created_at)}</div></div></div>`).join('') || empty('No open critical or high case.'))}</div>`));
  if (__g === GEN && typeof weightsCard === 'function') { weightsCard(); crossCard(); }
}
async function cisoExplain() {
  const el = $('#ciso-brief'); if (!el) return;
  el.innerHTML = '<div class="skeleton"></div><div class="skeleton"></div>';
  try { el.innerHTML = briefHtml(await post('/api/v1/dashboard/ciso/explain')); } catch (e) { el.innerHTML = empty('The explanation could not be written. ' + (e.message || '').slice(0, 120)); }
}
async function cisoReport(id) {
  toast('Generating…');
  const r = await post('/api/v1/reports/build', {template_id: id});
  await dl('/api/v1/reports/' + r.id + '/download');
}
Object.assign(ALLOWED, {cisoExplain, cisoReport});

async function Controls() {
  const __g = GEN;
  const [cov, h] = await Promise.all([api('/api/v1/dashboard/control-coverage'), api('/api/v1/dashboard/tool-health')]);
  const findings = table(['Severity', 'Tool', 'Finding', 'Next step'], h.findings.map(f => `<tr><td>${status(HEALTH_K[f.severity], HEALTH_LABEL[f.severity])}</td><td class="nowrap">${esc(toolName(f.tool))}</td>
    <td><div class="t-title" style="white-space:normal">${esc(f.title)}</div><div class="t-sub" style="white-space:normal">${esc(f.detail)}</div></td><td class="small">${esc(f.next_step)}</td></tr>`), {empty: 'No finding: every reported certificate, job and agent is healthy.'});
  const healthCard = `<div class="grid g-2e mt">${card('Dome Connect · tool health', healthRows(h.tools), {sub: 'wherever a tool reports it'})}${card('Findings', findings, {flush: true})}</div>`;
  if (!cov.available) { setMainG(__g, page('Dome Graph · coverage and tool health', esc(cov.reason), '', healthCard)); return; }
  const ctl = table(['Control', 'Tool', {h: 'Expected on', num: 1}, {h: 'In place', num: 1}, {h: 'Missing', num: 1}, {h: 'Silent', num: 1}, {h: 'Off', num: 1}, {h: 'Coverage', num: 1}],
    cov.controls.map(c => `<tr><td class="t-title">${esc(c.label)}</td><td>${esc(toolName(c.tool))}</td><td class="num">${nf(c.applicable)}</td><td class="num">${nf(c.covered)}</td><td class="num">${nf(c.missing)}</td><td class="num">${nf(c.silent)}</td><td class="num">${nf(c.off)}</td><td class="num">${c.covered_percent == null ? '–' : esc(c.covered_percent) + '%'}</td></tr>`)
      .concat(cov.not_measured.map(c => `<tr><td class="t-title">${esc(c.label)}</td><td>${esc(toolName(c.tool))}</td><td colspan="6" class="muted small">Not measured: this tool is not connected</td></tr>`)));
  const short = table([{h: 'Rank', num: 1}, 'Device', 'Type', 'Main user', 'Short of', {h: 'Personal-data alerts', num: 1}], cov.devices_short.map(r => `<tr><td class="num">${esc(r.rank)}</td><td class="t-title">${entLink(r.entity_id, r.name)}</td><td>${esc(cap(r.device_type))}</td><td class="small">${esc(r.primary_user || '–')}</td>
    <td>${r.missing.map(m => `<span class="tag" title="${esc(m.detail)}">${esc(m.label)}: ${esc((STATE_LABEL[m.state] || m.state).toLowerCase())}</span>`).join(' ')}</td><td class="num">${r.personal_data_alerts == null ? '–' : nf(r.personal_data_alerts)}</td></tr>`), {empty: 'Every listed device has every expected control.'});
  setMainG(__g, page('Dome Graph · coverage and tool health', `Dome Graph checks each device in the directory export is checked against the tool that owns each control. A device counts as covered only when every expected control is in place and reporting; an agent is silent after ${esc(cov.silent_after_hours)} hours without a check-in.`,
    btn('Refresh', 'refreshPage', [], 'ghost', 'refresh'),
    `<div class="grid g-kpi">${kpi('Devices in the baseline', nf(cov.baseline.devices), 'from the directory export')}${kpi('Fully covered', cov.coverage_percent + '%', `${nf(cov.fully_covered)} devices`)}
      ${kpi('Short of a control', nf(cov.devices_short_count), 'ranked below', cov.devices_short_count > 0)}${kpi('Not in the baseline', nf(cov.unlisted.length), 'seen by a tool, not listed', cov.unlisted.length > 0)}</div>
    <div class="mt">${card('Controls', ctl, {flush: true})}</div>
    <div class="mt">${card('Devices short of a control', short, {flush: true, sub: 'most personal-data alerts first'})}</div>
    ${cov.unlisted.length ? `<div class="mt">${card('Seen by a tool, not in the baseline', cov.unlisted.map(u => `<div class="list-row small"><span class="grow">${entLink(u.entity_id, u.name)}</span><span class="muted">${esc(u.seen_by.map(toolName).join(', '))}</span></div>`).join(''))}</div>` : ''}
    ${healthCard}`));
}

let DLP_FILTER = 'open', DLP_OFFSET = 0;
const outcomeChip = o => o ? status(OUTCOME_K[o] || 'info', OUTCOME_LABEL[o] || cap(o)) : '<span class="muted">–</span>';
async function Dlp(id) {
  const __g = GEN;
  const qs = new URLSearchParams({limit: 50, offset: DLP_OFFSET});
  if (DLP_FILTER !== 'all') qs.set('status', DLP_FILTER);
  const [sm, list] = await Promise.all([api('/api/v1/dlp/summary'), api('/api/v1/dlp/alerts?' + qs)]);
  window.__dlp = Object.fromEntries(list.items.map(a => [a.id, a]));
  const rows = list.items.map(a => `<tr class="click" data-fn="dlpOpen" data-args="${arg(a.id)}"><td>${chip(a.severity)}</td>
    <td><div class="t-title" style="white-space:normal">${esc(a.rule)}</div><div class="t-sub">${esc(cap(a.channel))} · ${esc(cap(a.action || 'unknown'))} · ${dt(a.event_time)}</div></td>
    <td class="small">${esc((a.user || {}).name || '–')}<div class="t-sub">${esc((a.device || {}).name || '')}</div></td>
    <td class="small">${esc(cap(a.destination_class))}<div class="t-sub">${esc(a.destination_domain || '')}</div></td>
    <td class="small">${a.data_classes.length ? esc(a.data_classes.map(cap).join(', ')) + (a.bulk ? ' (bulk)' : '') : '<span class="muted">none</span>'}</td>
    <td>${outcomeChip(a.computed.outcome)}</td><td>${a.ai && a.ai.outcome ? outcomeChip(a.ai.outcome) : `<span class="muted small">${a.ai ? esc(cap(a.ai.source)) : 'not decided'}</span>`}</td>
    <td>${a.analyst ? outcomeChip(a.analyst.outcome) : '<span class="muted small">waiting</span>'}</td></tr>`);
  const types = table(['Decision type', 'Stage', {h: 'AI decisions', num: 1}, {h: 'Decided by analysts', num: 1}, {h: 'AI agreement', num: 1}, {h: 'Computed agreement', num: 1}, 'Target', ''],
    sm.decision_types.map(t => `<tr><td class="t-title" style="white-space:normal">${esc(t.label)}</td><td>${status(t.stage === 'shadow' ? 'info' : 'ok', cap(t.stage))}</td><td class="num">${nf(t.ai_decisions)}</td><td class="num">${nf(t.sample)}</td>
      <td class="num">${t.agreement_percent == null ? '–' : esc(t.agreement_percent) + '%'}</td><td class="num">${t.computed_agreement_percent == null ? '–' : esc(t.computed_agreement_percent) + '%'}</td>
      <td class="small">${t.target ? `${esc(t.target.agreement_percent)}% over ${nf(t.target.min_sample)}` : '<span class="muted">not set</span>'}${can('approve_policy') ? `<div class="inline" style="gap:4px;margin-top:4px"><input class="input sm" style="width:64px" type="number" min="50" max="100" aria-label="Agreement target in percent for ${esc(t.decision_type)}" id="tg-a-${esc(t.decision_type)}" placeholder="%"><input class="input sm" style="width:72px" type="number" min="20" aria-label="Minimum decided items for ${esc(t.decision_type)}" id="tg-n-${esc(t.decision_type)}" placeholder="items">${btn('Set', 'decTarget', [t.decision_type], 'sm')}</div>` : ''}</td>
      <td class="small">${t.pending ? `Promotion to ${esc(t.pending.stage)} proposed by ${esc(t.pending.proposed_by)}${can('approve_policy') ? ' ' + btn('Approve', 'decProposal', [t.pending.id, 'approve'], 'sm primary') + btn('Reject', 'decProposal', [t.pending.id, 'reject'], 'sm') : ''}`
        : t.eligible && can('approve_policy') ? btn('Propose ' + t.next_stage, 'decStage', [t.decision_type, t.next_stage], 'sm')
        : `<span class="muted">${esc(t.blocked_by || '')}</span>`}${t.stage !== 'shadow' && can('approve_policy') ? ' ' + btn('Back to shadow', 'decStage', [t.decision_type, 'shadow'], 'sm') : ''}</td></tr>`));
  setMainG(__g, page('Data protection', `Dome Agents judge each DLP alert with what the other tools know: the sender's sign-in risk, the device's controls, the destination and the rule's history. The computed disposition is a published rule; the AI's decision is stored beside it and never closes an alert by itself. Model: ${esc(sm.model)}.`,
    can('investigate') ? btn('Pull DLP alerts', 'dlpRun', [], '', 'play') : '',
    `<div class="grid g-kpi">${kpi('Alerts', nf(sm.alerts), Object.entries(sm.by_computed).map(([k, v]) => `${esc(OUTCOME_LABEL[k] || k)} ${v}`).join(' · ') || 'none yet')}
      ${kpi('Awaiting a person', nf(sm.awaiting_a_person), 'no ruling yet', sm.awaiting_a_person > 0)}${kpi('Open cases', nf(sm.open_cases), '<a href="#/cases">escalations</a>', sm.open_cases > 0)}
      ${kpi('With personal data', nf(sm.personal_data_alerts), 'a person decides reportability')}${kpi('Decided by the AI', nf(sm.ai_decided), sm.model === 'on' ? `${nf(sm.ai_and_computed_would_close)} it and the computed check would both close` : 'the model is off: computed dispositions only')}</div>
    <div class="mt">${card(null, `<div style="padding:12px 14px;border-bottom:1px solid var(--border)"><div class="seg">${['open', 'escalated', 'closed', 'all'].map(f => `<button class="${f === DLP_FILTER ? 'on' : ''}" data-fn="dlpFilter" data-args="${arg(f)}">${cap(f)} <span class="muted">${f === 'all' ? sm.alerts : (sm.by_status[f] || 0)}</span></button>`).join('')}</div></div>`
      + table(['Severity', 'Rule', 'Sender', 'Destination', 'Personal data', 'Computed', 'AI', 'Analyst'], rows, {empty: 'No alert here. Pull DLP alerts to read the tool.'})
      + pager(DLP_OFFSET, list.items.length, list.total, 'dlpPage', 'alerts'), {flush: true})}</div>
    <div id="dlp-detail" class="mt"></div>
    <div class="mt">${card('How far the AI is trusted, per decision type', types, {flush: true, sub: 'shadow: compared only · recommend: pre-filled for the analyst · decide: not available in this version'})}</div>
    <div class="mt" id="dlp-tuning"></div>`));
  dlpTuning();
  if (id) dlpOpen(id);
}
function dlpFilter(f) { DLP_FILTER = f; DLP_OFFSET = 0; Dlp(); }
function dlpPage(o) { DLP_OFFSET = Math.max(0, Number(o) || 0); Dlp(); }
async function dlpRun() {
  toast('Reading DLP alerts and their context…');
  const r = await post('/api/v1/dlp/run');
  toast(`${r.new_alerts} new alert(s) · ${r.escalated} escalated${r.ai_decided ? ' · ' + r.ai_decided + ' decided by the AI' : ''}`);
  Dlp();
}
async function dlpOpen(id) {
  const el = $('#dlp-detail'); if (!el) return;
  const a = (window.__dlp || {})[id] || await api('/api/v1/dlp/alerts/' + encodeURIComponent(id));
  const u = a.untrusted || {};
  const facts = a.evidence.map(e => `<div class="list-row small ev" data-ref="${esc(e.id)}"><span class="tag">${esc(e.id)}</span><div class="grow">${esc(e.claim)}<div class="t-sub">${esc(toolName(e.source))}</div></div></div>`).join('');
  const reasons = rs => rs.map(r => `<div class="small">${esc(r.text)} ${(r.evidence_ids || []).map(i => `<span class="tag">${esc(i)}</span>`).join('')}${r.code ? ` <span class="muted">(rule ${esc(r.code)})</span>` : ''}</div>`).join('');
  const prefill = a.ai && a.ai.prefilled ? a.ai.outcome : null;
  const form = a.analyst ? `<div class="small">Ruled <b>${esc(OUTCOME_LABEL[a.analyst.outcome])}</b> by ${esc(a.analyst.by || 'an analyst')}${a.analyst.source === 'tool' ? ' in the DLP tool' : ''}${a.analyst.at ? ' on ' + dt(a.analyst.at) : ''}${a.analyst.reason ? ': ' + esc(a.analyst.reason) : ''}</div>`
    : can('investigate') && inDomain('dlp') ? `${prefill ? `<div class="small muted" style="margin-bottom:6px">The AI recommends: ${esc(OUTCOME_LABEL[prefill])}. Accept it in one click; choosing the other needs a reason.</div>` : ''}
      <label class="small" for="dlp-reason">Reason</label><input class="input" id="dlp-reason" maxlength="2000" placeholder="Why (required to overrule the AI's recommendation)">
      <div class="inline" style="margin-top:8px;gap:8px">${btn('Close as benign', 'dlpDecide', [a.id, 'close_benign'], prefill === 'close_benign' ? 'primary' : '')}${btn('Escalate', 'dlpDecide', [a.id, 'escalate'], prefill === 'escalate' || !prefill ? 'primary' : '')}</div>`
    : '<div class="small muted">Waiting for an analyst.</div>';
  el.innerHTML = card(esc(a.rule), `<div class="grid g-2e">
      <div><div class="small strong">Facts the decision rests on</div>${facts}${investigationHtml(a)}</div>
      <div>
        <div class="small strong">Computed disposition</div><div style="margin:4px 0">${outcomeChip(a.computed.outcome)} ${chip(a.severity)}</div>${reasons(a.computed.reasons)}
        ${a.never_auto.length ? `<div class="small" style="margin-top:6px">Never closed automatically: ${esc(a.never_auto.join('; '))}.</div>` : ''}
        <div class="small strong" style="margin-top:12px">The AI's decision <span class="muted">(${esc(cap(a.stage))} stage)</span></div>
        ${a.ai && a.ai.outcome ? `<div style="margin:4px 0">${outcomeChip(a.ai.outcome)}</div>${reasons(a.ai.reasons)}<div class="t-sub">${esc(a.ai.model || 'model')} · ${a.ai.effective_outcome ? 'within the guardrails it could ' + esc(OUTCOME_LABEL[a.ai.effective_outcome].toLowerCase()) : 'a person decides: the computed check does not agree, or the alert is never automatic'}</div>`
          : `<div class="small muted">${a.ai ? 'The model answered without a usable, cited decision (' + esc(a.ai.source) + '): the computed disposition stands.' : 'Not decided by the model.'}</div>`}
        <div class="small strong" style="margin-top:12px">Written by the sender <span class="muted">(shown as data; no rule reads it)</span></div>
        <dl class="kv small"><dt>Subject</dt><dd>${esc(u.subject || '–')}</dd><dt>Files</dt><dd>${esc((u.file_names || []).join(', ') || '–')}</dd><dt>Destination</dt><dd>${esc(u.destination || '–')}</dd></dl>
        <div class="small strong" style="margin-top:12px">Ruling</div>${form}
        ${a.case_id ? `<div class="small" style="margin-top:8px">${caseLink(a.case_id, 'Open the case')}</div>` : ''}
      </div></div>`, {sub: `${esc(cap(a.channel))} · ${dt(a.event_time)}`, right: a.deep_link ? `<a class="small" href="${esc(safeUrl(a.deep_link))}" target="_blank" rel="noopener noreferrer">Open in the tool</a>` : ''});
  el.scrollIntoView({behavior: 'smooth', block: 'start'});
}
const LOOKUP_LABEL = {sign_in_history: 'Sign-in history', sender_history: "Sender's other DLP alerts", destination_history: 'Who else sent there',
  device_alerts: 'Alerts on the device', privileged_access: 'Privileged access', open_cases: 'Open cases', watch_lists: 'Watch lists'};
function investigationHtml(a) {
  const inv = a.investigation;
  const again = can('investigate') && inDomain('dlp') ? btn(inv ? 'Investigate again' : 'Investigate', 'dlpInvestigate', [a.id], 'sm') : '';
  if (!inv) return `<div class="small strong" style="margin-top:12px">Investigation</div><div class="small muted">Not investigated yet. ${again}</div>`;
  const by = inv.planned_by === 'model' ? `the model chose ${inv.steps.length} look-up(s)${inv.model ? ' (' + esc(inv.model) + ')' : ''}` : `the platform's standard checks (no model)`;
  const steps = inv.steps.map(s => `<div class="list-row small"><div class="grow"><b>${esc(LOOKUP_LABEL[s.lookup] || s.lookup)}</b>${s.why ? ` <span class="muted">- ${esc(s.why)}</span>` : ''}
    ${s.findings.map(id => { const x = inv.findings.find(f => f.id === id) || {}; return `<div class="ev" data-ref="${esc(id)}"><span class="tag">${esc(id)}</span> ${esc(x.claim || '')} <span class="t-sub">${esc(toolName(x.source || ''))}</span></div>`; }).join('')}</div></div>`).join('');
  return `<div class="inline" style="margin-top:12px;justify-content:space-between"><div class="small strong">Investigation <span class="muted">(${by}; read-only look-ups from a fixed menu)</span></div>${again}</div>
    ${steps || empty('No look-up ran.')}${(inv.notes || []).length ? `<div class="t-sub">${esc(inv.notes.join('; '))}</div>` : ''}`;
}
async function dlpInvestigate(id) {
  toast('Investigating…');
  const r = await post(`/api/v1/dlp/alerts/${encodeURIComponent(id)}/investigate`);
  toast(r.llm_notice || `Investigated: ${(r.investigation || {}).findings ? r.investigation.findings.length : 0} finding(s)`, !!r.llm_notice);
  if (window.__dlp) window.__dlp[id] = r;
  dlpOpen(id);
}
async function dlpDecide(id, outcome) {
  await post(`/api/v1/dlp/alerts/${encodeURIComponent(id)}/decision`, {outcome, reason: ($('#dlp-reason') || {}).value || ''});
  toast(outcome === 'escalate' ? 'Escalated: the case is open' : 'Closed as benign');
  refreshStatus(); Dlp();
}
async function decTarget(type) {
  const a = Number(($('#tg-a-' + CSS.escape(type)) || {}).value), n = Number(($('#tg-n-' + CSS.escape(type)) || {}).value);
  if (!a || !n) { toast('Enter the agreement target and the minimum number of decided items', true); return; }
  await api(`/api/v1/decisions/${encodeURIComponent(type)}/target`, {method: 'PUT', body: JSON.stringify({agreement_percent: a, min_sample: n})});
  toast('Target set'); Dlp();
}
async function decStage(type, stage) {
  const r = await post(`/api/v1/decisions/${encodeURIComponent(type)}/stage`, {stage, reason: ''});
  toast(r.status === 'pending' ? 'Promotion proposed: a second lead approves it' : `Now at ${stage}`); Dlp();
}
async function decProposal(id, verb) { await post(`/api/v1/decisions/proposals/${id}/${verb}`, {reason: ''}); toast(verb === 'approve' ? 'Promotion approved' : 'Proposal rejected'); Dlp(); }

Object.assign(window.VIEWS, {ciso: Ciso, controls: Controls, dlp: Dlp});
Object.assign(ALLOWED, {dlpInvestigate, dlpFilter, dlpPage, dlpRun, dlpOpen, dlpDecide, decTarget, decStage, decProposal});

// ================================================================= Dome Connect: configuration snapshots and changes
// Every snapshot is the tool's own export, read in full; nothing here changes a tool.
const REASON_LABEL = {scheduled: 'Scheduled', manual: 'Taken by hand', before_change: 'Before a change', after_change: 'After a change'};
async function Config(id) {
  const __g = GEN;
  const o = await api('/api/v1/config-snapshots');
  const manage = can('manage_connectors');
  const rows = o.tools.map(t => {
    const w = t.change_in_progress, l = t.latest;
    const acts = !t.exports_config || !manage ? '' : w
      ? btn('After change', 'cfgAfter', [t.tool], 'sm primary')
      : `<span class="inline" style="gap:4px"><input class="input sm" style="width:150px" maxlength="120" id="cfg-ref-${esc(t.tool)}" placeholder="Change reference" aria-label="Change reference for ${esc(toolName(t.tool))}">${btn('Before change', 'cfgBefore', [t.tool], 'sm')}${btn('Snapshot now', 'cfgTake', [t.tool], 'sm ghost')}</span>`;
    return `<tr><td class="t-title">${esc(toolName(t.tool))}</td>
      <td>${t.exports_config ? status('ok', 'Exported') : status('info', 'Not exported by the tool')}</td>
      <td class="small">${l ? `${nf(l.items)} item(s) · ${esc(REASON_LABEL[l.reason] || l.reason)} ${dt(l.taken_at)}<div class="t-sub">confirmed ${dt(l.confirmed_at)}</div>` : '<span class="muted">none yet</span>'}</td>
      <td class="small">${w ? `<b>${esc(w.reference)}</b><div class="t-sub">since ${dt(w.since)} · ${esc(w.by)}</div>` : '<span class="muted">-</span>'}</td><td>${acts}</td></tr>`;
  });
  const changes = o.changes.map(c => `<tr class="click" data-fn="cfgOpen" data-args="${arg(c.to)}"><td class="nowrap">${dt(c.at)}</td><td>${esc(toolName(c.tool))}</td>
    <td>${c.planned ? status('ok', 'Recorded change') : status('high', 'Unplanned')}</td><td class="small">${esc(c.reference || '-')}</td>
    <td class="small">${nf(c.diff.changed.length)} changed · ${nf(c.diff.added.length)} added · ${nf(c.diff.removed.length)} removed</td></tr>`);
  setMainG(__g, page('Dome Connect · configuration', 'A snapshot of each tool\'s configuration where the tool can export it: what changed, whether the change was recorded, and the Dome Score before and after it. A change is recorded with a before-change snapshot (its ticket or name) and an after-change one.',
    btn('Refresh', 'refreshPage', [], 'ghost', 'refresh'),
    `<div class="grid g-kpi">${kpi('Tools exporting configuration', nf(o.tools.filter(t => t.exports_config).length), `of ${nf(o.tools.length)} connected`)}
      ${kpi('Changes in progress', nf(o.tools.filter(t => t.change_in_progress).length))}${kpi('Unplanned changes', nf(o.unplanned_recent), 'last 7 days', o.unplanned_recent > 0)}</div>
    <div class="mt">${card('Tools', table(['Tool', 'Configuration', 'Newest snapshot', 'Change in progress', ''], rows), {flush: true})}</div>
    <div class="mt">${card('Changes', table(['When', 'Tool', 'Kind', 'Reference', 'What changed'], changes, {empty: 'No change between snapshots yet.'}), {flush: true})}</div>
    <div id="cfg-detail" class="mt"></div>`));
  if (id) cfgOpen(id);
}
function diffHtml(d) {
  const rows = [...d.added.map(x => `<div class="list-row small">${status('ok', 'Added')}<span class="grow">${esc(x.name)}</span></div>`),
    ...d.removed.map(x => `<div class="list-row small">${status('high', 'Removed')}<span class="grow">${esc(x.name)}</span></div>`),
    ...d.changed.map(x => `<div class="list-row small">${status('medium', 'Changed')}<div class="grow"><b>${esc(x.name)}</b>${x.fields.map(f => `<div class="t-sub mono">${esc(f.field)}: ${esc(fmtVal(f.before))} → ${esc(fmtVal(f.after))}</div>`).join('')}</div></div>`)];
  return rows.join('') || empty('No difference.');
}
async function cfgOpen(sid) {
  const el = $('#cfg-detail'); if (!el) return;
  const s = await api('/api/v1/config-snapshots/' + encodeURIComponent(sid));
  el.innerHTML = card(`${esc(toolName(s.tool))} · snapshot ${esc(s.id)}`, s.change ? diffHtml(s.change.diff) : empty('The first snapshot of this tool: nothing to compare with.'),
    {sub: `${esc(REASON_LABEL[s.reason] || s.reason)} ${dt(s.taken_at)}${s.reference ? ' · ' + esc(s.reference) : ''}${s.posture_score != null ? ' · Dome Score ' + esc(s.posture_score) : ''}`});
  el.scrollIntoView({behavior: 'smooth', block: 'start'});
}
async function cfgTake(tool) { await post(`/api/v1/config-snapshots/${encodeURIComponent(tool)}/take`, {}); toast('Snapshot taken'); Config(); }
async function cfgBefore(tool) {
  const ref = ($('#cfg-ref-' + CSS.escape(tool)) || {}).value || '';
  if (!ref.trim()) { toast('Enter the change reference (ticket or name) first', true); return; }
  await post(`/api/v1/config-snapshots/${encodeURIComponent(tool)}/before-change`, {reference: ref.trim()});
  toast('Before-change snapshot taken: make the change, then take the after-change snapshot'); Config();
}
async function cfgAfter(tool) {
  const r = await post(`/api/v1/config-snapshots/${encodeURIComponent(tool)}/after-change`, {});
  toast(`${r.reference}: ${r.diff.count} item(s) changed${r.posture_change == null ? '' : ' · Dome Score ' + (r.posture_change >= 0 ? '+' : '') + r.posture_change}`, r.posture_dipped);
  Config(r.after.id);
}
Object.assign(window.VIEWS, {config: Config});
Object.assign(ALLOWED, {cfgOpen, cfgTake, cfgBefore, cfgAfter});

// ================================================================= DLP rule-change proposals
// The platform proposes, a second lead approves, an engineer makes the change in the DLP tool, the platform checks it.
const RC_STATUS = {proposed: ['medium', 'Awaiting a second lead'], approved: ['info', 'Approved - to be made in the tool'],
  applied: ['ok', 'Made in the tool'], rejected: ['high', 'Rejected'], withdrawn: ['info', 'Withdrawn']};
const pvLine = pv => (pv.effect === 'reclassifies'
  ? `hides nothing by itself; the classifier matched ${nf(pv.affected)} of ${nf(pv.rule_alerts)} alert(s) in ${esc(pv.days)} days: ${nf(pv.affected_closed_benign)} closed as benign, ${nf(pv.affected_undecided)} undecided, ${nf(pv.affected_escalated)} escalated - the effect is measured after the change`
  : `hides ${nf(pv.hidden)} of ${nf(pv.rule_alerts)} alert(s) in ${esc(pv.days)} days: ${nf(pv.hidden_closed_benign)} closed as benign, ${nf(pv.hidden_undecided)} undecided, ${nf(pv.hidden_escalated)} escalated`)
  + ((pv.warnings || []).length ? `. <span class="warn-text">${esc(pv.warnings.join('; '))}</span>` : '');
async function dlpTuning() {
  const el = $('#dlp-tuning'); if (!el) return;
  const t = await api('/api/v1/dlp/tuning');
  window.__rc = t;
  const lead = can('tune_detections') && inDomain('dlp'), eng = can('manage_connectors');
  const sug = t.suggestions.map((x, i) => `<div class="list-row small"><div class="grow"><b>${esc(x.change)}</b><div class="t-sub">${esc(x.reason)}. Preview: ${pvLine(x.preview)}.</div>
    ${x.evidence.overrides_with_reasons.length ? `<div class="t-sub">Analysts overruling the AI said: ${esc(x.evidence.overrides_with_reasons.join(' · '))}</div>` : ''}</div>${lead ? btn('Propose', 'rcPropose', [i], 'sm') : ''}</div>`).join('');
  const qual = (t.quality || []).map((x, i) => `<div class="list-row small"><div class="grow"><b>${esc(x.change)}</b><div class="t-sub">${esc(x.reason)}. Preview: ${pvLine(x.preview)}.</div></div>${lead ? btn('Propose', 'rcPropose', [i, 'quality'], 'sm') : ''}</div>`).join('');
  const rows = t.proposals.map(r => {
    const [k, label] = RC_STATUS[r.status] || ['info', r.status];
    const v = r.verification;
    const acts = r.status === 'proposed' && lead ? (r.proposed_by === ME.id ? btn('Withdraw', 'rcStep', [r.id, 'reject'], 'sm') : btn('Approve', 'rcStep', [r.id, 'approve'], 'sm primary') + btn('Reject', 'rcStep', [r.id, 'reject'], 'sm'))
      : r.status === 'approved' && eng ? `<span class="inline" style="gap:4px"><input class="input sm" style="width:130px" maxlength="120" id="rc-ref-${esc(r.id)}" placeholder="Change reference" aria-label="Change reference">${btn('Made in the tool', 'rcStep', [r.id, 'applied'], 'sm')}</span>` : '';
    return `<tr><td class="t-title" style="white-space:normal">${esc(r.change)}<div class="t-sub">${esc(r.reason)}</div></td><td>${status(k, label)}${r.change_reference ? `<div class="t-sub">${esc(r.change_reference)}</div>` : ''}</td>
      <td class="small">${pvLine(r.preview)}</td><td class="small">${v ? `${esc(v.configuration)}<div class="t-sub">${nf(v.matching_alerts_since)} matching alert(s) since</div>` : '<span class="muted">-</span>'}</td>
      <td class="small">${esc(r.proposed_by)}${r.decided_by ? ` → ${esc(r.decided_by)}` : ''}</td><td>${acts}</td></tr>`;
  });
  el.innerHTML = card('Rule changes for the DLP tool', `${sug ? `<div style="padding:12px 14px;border-bottom:1px solid var(--border)"><div class="small strong">Suggested from analysts' rulings</div>${sug}</div>` : ''}`
    + `${qual ? `<div style="padding:12px 14px;border-bottom:1px solid var(--border)"><div class="small strong">Classification quality</div><div class="t-sub">How the rule recognises the data: text read from images (OCR), number patterns that an exact data match (EDM) would replace, keywords that document fingerprints would replace</div>${qual}</div>` : ''}`
    + table(['Change', 'Status', 'Effect on past alerts', 'Took effect?', 'Proposed → decided', ''], rows, {empty: 'No rule change proposed yet.'}),
    {flush: true, sub: 'the platform never edits a rule in the tool: an engineer makes the approved change'});
}
async function rcPropose(i, list) {
  const x = window.__rc[list === 'quality' ? 'quality' : 'suggestions'][i];
  await post('/api/v1/dlp/tuning', {rule: x.rule, kind: x.kind, params: x.params, reason: x.reason, drafted_by: 'suggestion'});
  toast('Proposed: a second lead approves it'); dlpTuning();
}
async function rcStep(id, verb) {
  const ref = ($('#rc-ref-' + id) || {}).value || '';
  if (verb === 'applied' && !ref.trim()) { toast('Enter the change reference first', true); return; }
  await post(`/api/v1/dlp/tuning/${id}/${verb}`, {note: verb === 'reject' ? 'Not now' : '', reference: ref.trim()});
  toast({approve: 'Approved: an engineer makes the change in the tool', reject: 'Done', applied: 'Recorded as made in the tool'}[verb]); dlpTuning();
}
Object.assign(ALLOWED, {rcPropose, rcStep});

Object.assign(ALLOWED, {takeUrgent, askCyberDome, askIdea, askToggle, askClear, execPeriod, execBucket, execBrief,
  domeWeight, resetDomeWeights, domeMode, domeRebase, domeDraft, domeSuggest, domeReview, domeAsk, domeFix, domeDecide,
  aiProvider, saveIntegration, testIntegration, refreshCatalogue, addModel, approveLine, rollbackLine, unblockModel});
