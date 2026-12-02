// Browser tour: drives the real console in Chrome/Edge against a running server, loads the sample estate through
// the API, visits every screen (3 roles, light + dark), audits layout at 1440/1280/1024/768/390 px, runs an axe-core
// accessibility scan (WCAG 2.1 A/AA) on every screen in both themes, saves screenshots.
//   npm install            (once, in this folder; uses the installed Chrome/Edge - no browser download)
//   SOC_BASE=http://127.0.0.1:8765 node tour.js
// Exit code 0 = no problems. Problems (JS errors, HTTP 5xx, clipped / off-screen / squeezed content) are listed.
// Needs a server started with a fresh database (see scripts/verify_features.py --browser, which does this).
const {chromium} = require('playwright-core');
const fs = require('fs');
const path = require('path');
const REPO = path.resolve(__dirname, '..', '..');
const BASE = process.env.SOC_BASE || 'http://127.0.0.1:8765';
const OUT = process.env.SOC_SHOTS || path.join(REPO, 'docs', 'screenshots');
// SOC_TOUR_ESTATE=<estate.json from scripts/build_estate_variant.py> runs the tour on another sample estate
const EST = process.env.SOC_TOUR_ESTATE ? JSON.parse(fs.readFileSync(process.env.SOC_TOUR_ESTATE, 'utf8')) : {
  org: 'acme-demo.com', lead: 'lena@acme-demo.com', focus_upn: 'jane.doe@acme-demo.com', campaign_cve: 'CVE-2021-44228',
  phish_subject_token: 'password expires', corpus_dir: path.join(REPO, 'artifacts', 'phishing', 'corpus'),
  uploads: ['supplier_bank_change.eml', 'supplier_lookalike_payment.eml', 'bec_ceo_fraud.eml', 'quishing_qr.eml',
            'legit_vendor_invoice.eml', 'marketing_spam.eml']};
const CORPUS = EST.corpus_dir;
const BROWSER = process.env.SOC_BROWSER || ['C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', '/usr/bin/google-chrome', '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'].find(p => fs.existsSync(p));
fs.mkdirSync(OUT, {recursive: true});
const problems = [];
const a11yNotes = [];   // moderate / minor accessibility findings: reported, not failing
const AXE = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');

async function token(user, roles) { return (await (await fetch(`${BASE}/api/v1/dev/token?user=${user}&roles=${roles}`)).json()).token; }
async function call(tok, method, p, body) {
  const r = await fetch(BASE + p, {method, headers: {Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json'}, body: body ? JSON.stringify(body) : undefined});
  if (!r.ok) problems.push(`${method} ${p} -> ${r.status} ${(await r.text()).slice(0, 200)}`);
  return r.headers.get('content-type')?.includes('json') ? r.json() : null;
}
async function upload(tok, file) {
  const fd = new FormData();
  fd.append('file', new Blob([fs.readFileSync(path.join(CORPUS, file))], {type: 'message/rfc822'}), file);
  const r = await fetch(BASE + '/api/v1/phishing/submit', {method: 'POST', headers: {Authorization: 'Bearer ' + tok}, body: fd});
  if (!r.ok) problems.push(`upload ${file} -> ${r.status}`);
  return r.json();
}

async function settle(page) {
  await page.waitForFunction(() => !document.querySelector('#main .skeleton'), null, {timeout: 90000}).catch(() => problems.push('timeout ' + page.url()));
  await page.waitForTimeout(350);
}
const AUDIT = () => {
  const out = [], vw = document.documentElement.clientWidth;
  const desc = el => `${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/).join('.') : ''} "${(el.textContent || '').trim().slice(0, 40)}"`;
  const inScroller = el => { for (let p = el.parentElement; p; p = p.parentElement) { const o = getComputedStyle(p).overflowX; if (o === 'auto' || o === 'scroll') return true; } return false; };
  for (const el of document.querySelectorAll('body *')) {
    if (el.closest('svg') || el.closest('#toast')) continue;
    const cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden') continue;
    const r = el.getBoundingClientRect();
    if (!el.children.length && (el.textContent || '').trim() && cs.display !== 'inline' && r.height > 0 && r.width < 24 && el.scrollWidth > r.width + 4)
      out.push('squeezed ' + desc(el));  // text box collapsed by its neighbours
    // a one-word label (a tool name, tag or chip) broken across lines by its neighbours ("phis / hing")
    if (el.matches('.ev .ref, .tag, .chip') && !/\s/.test((el.textContent || '').trim())) {
      const rg = document.createRange(); rg.selectNodeContents(el);       // the text's own line boxes, not the (stretched) box
      if (new Set([...rg.getClientRects()].map(x => Math.round(x.top))).size > 1) out.push('label broken ' + desc(el));
    }
    if (!r.width || !r.height) continue;
    if ((cs.overflowX === 'hidden' || cs.overflowX === 'clip') && el.scrollWidth > el.clientWidth + 1 && !el.classList.contains('clamp') && el.tagName !== 'SELECT')
      out.push('clipped ' + desc(el));
    if (r.right > vw + 1 && !inScroller(el)) out.push('off-screen ' + desc(el));
    if (!el.children.length && cs.display !== 'inline' && cs.overflowX === 'visible' && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1 && !inScroller(el))
      out.push('text-overflow ' + desc(el));
  }
  if (vw >= 1260)   // at desktop widths no table should need sideways scrolling (narrower screens may scroll)
    for (const t of document.querySelectorAll('.table-wrap'))
      if (t.scrollWidth > t.clientWidth + 1) out.push(`table needs sideways scroll (${t.scrollWidth - t.clientWidth}px) ` + desc(t.querySelector('th') || t));
  return [...new Set(out)].slice(0, 12);
};
async function axe(page, label) {
  if (!(await page.evaluate(() => !!window.axe))) await page.addScriptTag({content: AXE});
  const res = await page.evaluate(() => window.axe.run(document, {runOnly: {type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']}}));
  for (const v of res.violations) {
    const where = v.nodes.slice(0, 3).map(n => n.target.join(' ')).join(' | ');
    (['serious', 'critical'].includes(v.impact) ? problems : a11yNotes).push(`${label}: a11y ${v.impact} ${v.id} (${v.nodes.length}) ${where}`);
  }
}
async function audit(page, label) {
  const issues = await page.evaluate(AUDIT);
  issues.forEach(i => problems.push(`${label}: ${i}`));
}
async function shot(page, name, full = true) {
  await audit(page, name);
  const junk = await page.evaluate(() => (document.body.innerText.match(/\[native code\]|\bundefined\b|\bNaN\b|\[object Object\]/) || [''])[0]);
  if (junk) problems.push(`${name}: page shows "${junk}"`);                // a template bug leaking into the screen
  if (await page.evaluate(() => { const b = document.getElementById('sched-status'); return !!b && !b.hidden; }))
    problems.push(`${name}: scheduler banner shown although the scheduler is running`);
  await page.screenshot({path: `${OUT}/${name}.png`, fullPage: full});
  console.log('saved', name);
}
async function visit(page, hash, name, full = true) {
  await page.goto(`${BASE}/#/${hash}`);
  await settle(page);
  const t = await page.evaluate(() => { const x = document.getElementById('toast'); return x && !x.hidden && x.classList.contains('err') ? x.textContent : ''; });
  if (t) problems.push(`${hash}: ${t}`);
  const ov = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  if (ov > 2) problems.push(`${hash}: horizontal overflow ${ov}px`);
  await shot(page, name, full);
}

(async () => {
  // ---------- sample data through the real API, as the scheduler would load it
  const lead = await token(EST.lead, 'lead');
  console.log('loading samples...');
  await call(lead, 'POST', '/api/v1/vm/refresh');
  await call(lead, 'POST', '/api/v1/incidents/run');
  await call(lead, 'POST', '/api/v1/phishing/ingest');
  for (const f of EST.uploads)
    await upload(lead, f);
  await call(lead, 'POST', '/api/v1/vm/campaigns', {cve: EST.campaign_cve, notify_via: 'ticket'});
  await call(lead, 'POST', '/api/v1/vm/misconfigurations/route');
  await call(lead, 'POST', '/api/v1/intelligence/refresh');
  const ops = await token(`otto@${EST.org}`, 'automation_admin');
  for (const j of ['intelligence', 'follow_up', 'retention', 'notify']) await call(ops, 'POST', `/api/v1/jobs/${j}/run`);
  const cases = await call(lead, 'GET', '/api/v1/cases');
  const phishCase = cases.find(c => c.domain === 'phishing' && c.title.includes(EST.phish_subject_token)) || cases.find(c => c.domain === 'phishing');
  const incCase = cases.find(c => c.domain === 'incident' && c.severity === 'critical') || cases.find(c => c.domain === 'incident');
  const jane = await call(lead, 'GET', `/api/v1/entities/find?kind=identity&key=upn&value=${encodeURIComponent(EST.focus_upn)}`);

  const browser = await chromium.launch({executablePath: BROWSER, headless: true, ignoreDefaultArgs: ['--hide-scrollbars']});
  const ctx = await browser.newContext({viewport: {width: 1440, height: 900}, deviceScaleFactor: 1, bypassCSP: true}); // harness only: CSP blocks Playwright's eval-based waits
  const page = await ctx.newPage();
  page.on('pageerror', e => problems.push('pageerror: ' + e.message));
  page.on('dialog', d => { problems.push('XSS: a dialog opened: ' + d.message()); d.dismiss(); });
  page.on('console', m => { if (m.type() === 'error') problems.push('console: ' + m.text()); });
  page.on('response', r => { if (r.status() >= 500) problems.push(`HTTP ${r.status()} ${r.url()}`); });

  // ---------- sign-in (light), then real UI sign-in as lead
  await page.goto(BASE + '/');
  await page.waitForSelector('#si-user');
  await shot(page, '00-sign-in', false);
  await page.fill('#si-user', EST.lead);
  await page.selectOption('#si-role', 'lead');
  await page.click('[data-fn="signIn"]');
  await page.waitForSelector('.sidebar');
  await settle(page);

  await visit(page, 'overview', '01-overview');
  await page.goto(`${BASE}/#/intelligence`); await settle(page);
  await page.fill('#iq', `Is ${EST.focus_upn} compromised and what should we do first?`);
  await page.click('[data-fn="askIntel"]');
  await page.waitForFunction(() => !document.querySelector('#ia .spin') && document.querySelector('#ia').textContent.length > 40, null, {timeout: 120000});
  await page.$$eval('#main details', ds => ds.slice(0, 2).forEach(d => { d.open = true; }));   // findings' evidence audited open
  await shot(page, '02-intelligence');
  await visit(page, 'cases', '03-cases', false);
  const term = EST.focus_upn.split('@')[0].split(/[._]/)[0];          // e.g. "jane": finds cases, identity, findings
  await page.fill('#global-q', term);
  await page.press('#global-q', 'Enter');
  await page.waitForFunction(() => location.hash.startsWith('#/search/'));
  await settle(page);
  if (!(await page.$$eval('#main .card', cs => cs.length))) problems.push('search showed no result groups');
  await shot(page, '29-search');
  await visit(page, `cases/${phishCase.id}`, '04-case-phishing');
  const analysis = await page.evaluate(() => [...document.querySelectorAll('#main .card-h h2')].map(h => h.textContent).includes('Analysis'));
  if (!analysis) problems.push('phishing case: the Analysis card (models vs rules) is missing');
  await page.hover('abbr.cite').catch(() => {});
  if (await page.$('[data-fn="showMore"]')) {          // "+N more" opens the rest of the list in place
    const id = await page.getAttribute('[data-fn="showMore"]', 'aria-controls');
    await page.click('[data-fn="showMore"]');
    if (await page.$eval(`#${id}`, el => el.hidden || !el.getBoundingClientRect().height)) problems.push('"+N more" did not open the rest of the list');
  } else problems.push('phishing case: no "+N more" list to open (the campaign purge has more than 3 targets)');
  await page.goto(`${BASE}/#/cases/${incCase.id}`); await settle(page);   // own the case and leave a note, in the UI
  await page.click('[data-fn="assignCase"]'); await settle(page);
  await page.fill('#note-text', 'Spoke to the user: laptop handed to IT for re-imaging. Waiting on EDR isolation approval.');
  await page.click('[data-fn="addNote"]'); await settle(page);
  if (!(await page.textContent('#main')).includes('laptop handed to IT')) problems.push('case note not shown after adding it');
  await page.goto(`${BASE}/#/overview`); await settle(page);             // leave and come back: fresh page, top of it
  await page.goto(`${BASE}/#/cases/${incCase.id}`); await settle(page);
  await page.evaluate(() => { window.scrollTo(0, 0); const t = document.getElementById('toast'); if (t) t.hidden = true; });
  await shot(page, '05-case-incident');
  await visit(page, `entity/${jane.id}`, '06-entity-360');
  await visit(page, 'approvals', '07-approvals');
  {                                             // "why and what": an action with cited evidence, opened in the list
    const acts = await call(lead, 'GET', '/api/v1/actions?status=recommended,pending_approval');
    const a = acts.find(x => x.case && (x.evidence_ids || []).length);
    if (!a) problems.push('approvals: no action with cited evidence to open');
    else {
      await page.click(`[aria-controls="ad-${a.id}"]`);
      await page.waitForFunction(id => { const r = document.getElementById('ad-' + id); return r && r.dataset.loaded; }, a.id, {timeout: 30000})
        .catch(() => problems.push('approvals: the why-and-what panel did not load'));
      const refs = await page.$$eval(`#ad-${a.id} .adgrid .list-row .mono.strong`, xs => xs.map(x => x.textContent.trim()));
      if (refs.join(',') !== a.evidence_ids.join(','))
        problems.push(`screen/API mismatch - approvals "evidence cited in the panel": screen ${refs.join(',')}, API ${a.evidence_ids.join(',')}`);
      await page.$eval(`#ad-${a.id}`, r => r.scrollIntoView({block: 'center'}));
      await shot(page, '07b-approval-detail', false);
    }
  }
  await visit(page, `story/${phishCase.id}`, '24-attack-story');
  const llmOn = (await call(lead, 'GET', '/api/v1/llm/status')).configured;
  if (llmOn) {                                  // real model: the evidence-bound review, photographed as it renders
    await page.click('[data-fn="runDeep"]');
    await page.waitForFunction(() => document.querySelector('#deep .prose') || document.querySelector('#deep .callout'), null, {timeout: 180000});
    await settle(page);
    if (!(await page.$('#deep .prose'))) problems.push('deep analysis did not complete');
    await page.evaluate(() => { const t = document.querySelector('#toast'); if (t) t.remove(); });
    await page.setViewportSize({width: 1440, height: 4000});        // whole card on screen: no scrolling under the sticky bar
    await page.waitForTimeout(300);
    await page.locator('#deep').locator('xpath=ancestor::section[1]').screenshot({path: `${OUT}/28-deep-analysis.png`});
    await page.setViewportSize({width: 1440, height: 900});
    console.log('saved 28-deep-analysis');
    await audit(page, 'deep analysis');
  }
  await visit(page, 'phishing', '08-phishing', false);
  await visit(page, 'suppliers', '09-supplier-risk');
  await page.goto(`${BASE}/#/vulnerabilities`); await settle(page);
  await page.fill('#vq', 'which internet facing hosts have KEV vulnerabilities?');
  await page.click('[data-fn="vmAsk"]'); await page.waitForTimeout(1200);
  await shot(page, '10-vulnerabilities');
  {                                             // a finding opens from its CVE: the detail, its score as the API has it
    const first = (await call(lead, 'GET', '/api/v1/vm/findings'))[0];
    if (!first) problems.push('vulnerabilities: no finding to open');
    else {
      await page.click(`a[href="#/vulnerabilities/${first.id}"]`); await settle(page);
      const shown = await page.$eval('.kpi .value', e => e.textContent.trim()).catch(() => '');
      if (shown !== Number(first.score).toFixed(3)) problems.push(`screen/API mismatch - finding "priority score": screen ${shown}, API ${first.score}`);
      await shot(page, '10b-vulnerability-detail');
    }
  }
  await visit(page, 'cloud', '11-cloud-posture', false);
  await visit(page, 'coverage', '12-attack-coverage');
  await visit(page, 'shadow-it', '13-shadow-it');
  await visit(page, 'integrations', '14-integrations');
  await visit(page, 'policy', '15-automation-policy');
  await visit(page, 'reports', '16-reports', false);
  await page.fill('#rq', 'A one-page board brief on phishing and supplier risk this quarter, as slides');
  await page.click('[data-fn="reportPlan"]');
  await page.waitForSelector('#rplan .plan-box', {timeout: 90000});
  await shot(page, '25-report-plan', false);
  await page.click('[data-fn="buildPlanned"]');
  await page.waitForSelector('#rout .rep-sec', {timeout: 180000});
  await settle(page);
  await audit(page, 'report generated');
  await page.evaluate(() => { const t = document.querySelector('#toast'); if (t) t.remove(); });
  await page.evaluate(() => window.scrollTo(0, document.querySelector('#rout').getBoundingClientRect().top + window.scrollY - 70));
  await page.waitForTimeout(300);
  await shot(page, '26-report-generated', false);
  await visit(page, 'audit', '17-audit', false);
  { // diagnostics: the trace of the analyst question asked above (request, audit event, model calls)
    const withTrace = (await call(lead, 'GET', '/api/v1/audit?event_type=intelligence.ask&limit=5') || []).find(x => x.trace_id);
    if (!withTrace) problems.push('no audit event carries a trace id');
    else {
      await visit(page, `trace/${withTrace.trace_id}`, '17b-trace', false);
      if (!(await page.textContent('#main')).includes('intelligence.ask')) problems.push('trace view does not show its audit event');
    }
  }

  // ---------- what the screens show must equal what the API computes (every KPI, badge and tab count)
  const kpis = async (hash) => { await page.goto(`${BASE}/#/${hash}`); await settle(page);
    return page.$$eval('.kpi', els => Object.fromEntries(els.map(e => [e.querySelector('.label').textContent.trim(), e.querySelector('.value').textContent.trim()]))); };
  const same = (where, label, shown, expected) => { if (String(shown) !== String(expected)) problems.push(`screen/API mismatch - ${where} "${label}": screen ${shown}, API ${expected}`); };
  const ov = await call(lead, 'GET', '/api/v1/dashboard/overview');
  let k = await kpis('overview');
  same('overview', 'Open cases', k['Open cases'], ov.cases.open);
  same('overview', 'Awaiting approval', k['Awaiting approval'], ov.actions.pending_approval);
  same('overview', 'Open insights', k['Open insights'], ov.insights.open);
  same('overview', 'Open vulnerabilities', k['Open vulnerabilities'], ov.vulnerability.open_findings);
  const dome = await call(lead, 'GET', '/api/v1/dome-score');
  same('overview', 'Dome Score', k['Dome Score'], dome.score == null ? '–' : dome.score);
  await page.goto(`${BASE}/#/dome-score`); await settle(page);
  same('dome score', 'ring', (await page.textContent('.dome-ring .num')).trim(), dome.score == null ? '–' : dome.score);
  const shown = await page.$$eval('#main table tbody tr', rs => rs.map(r => r.querySelector('.score').textContent.trim()));
  same('dome score', 'pillar scores', shown.join(','), dome.pillars.map(p => p.score == null ? '–' : p.score).join(','));
  // a weight moved on screen is previewed by the server, and nothing is saved
  const only = Object.fromEntries(dome.pillars.map(p => [p.key, p.key === 'vulnerability' ? 30 : 5]));   // the sliders' 5-30 range
  for (const [key, v] of Object.entries(only)) await page.fill(`#dn-${key}`, String(v));
  await page.waitForFunction(() => /not saved/.test(document.getElementById('dome-preview').textContent), null, {timeout: 15000}).catch(() => {});
  const pv = await call(lead, 'POST', '/api/v1/dome-score/preview', {weights: only});
  same('dome score', 'preview', (await page.textContent('#dome-preview b')).trim(), pv.score == null ? '–' : pv.score);
  await shot(page, '41-dome-score-preview');
  same('dome score', 'weights after a preview', JSON.stringify((await call(lead, 'GET', '/api/v1/dome-score')).weights), JSON.stringify(dome.weights));
  // the menu retracts to a rail of icons from its own button, stays so after a reload, and expands again
  await page.click('#nav-toggle'); await page.waitForTimeout(400);
  const rail = await page.evaluate(() => ({w: document.querySelector('.sidebar').getBoundingClientRect().width,
    labels: [...document.querySelectorAll('.nav-label')].some(l => l.getBoundingClientRect().width > 0),
    expanded: document.getElementById('nav-toggle').getAttribute('aria-expanded')}));
  if (rail.w > 72 || rail.labels || rail.expanded !== 'false') problems.push(`menu did not collapse: ${JSON.stringify(rail)}`);
  await page.reload(); await settle(page);
  if (!(await page.$('.shell.nav-collapsed'))) problems.push('the collapsed menu was not remembered after a reload');
  await shot(page, '42-menu-collapsed', false); await axe(page, 'collapsed menu');
  await page.click('#nav-toggle'); await page.waitForTimeout(400);
  if (await page.$('.shell.nav-collapsed') || (await page.evaluate(() => document.querySelector('.sidebar').getBoundingClientRect().width)) < 200)
    problems.push('menu did not expand again');
  const asum = await call(lead, 'GET', '/api/v1/actions/summary?status=recommended,pending_approval');
  same('sidebar', 'Approvals badge', (await page.textContent('#nav-approvals')).trim(), asum.total);
  await page.goto(`${BASE}/#/approvals`); await settle(page);
  const tabs = await page.$$eval('.seg button', bs => Object.fromEntries(bs.map(b => [b.childNodes[0].textContent.trim().toLowerCase(), b.querySelector('.muted') ? b.querySelector('.muted').textContent.trim() : ''])));
  same('approvals', 'All tab', tabs.all, asum.total);
  for (const [d, n] of Object.entries(asum.by_domain)) same('approvals', `${d} tab`, tabs[d], n);
  same('approvals', 'rows listed', await page.$$eval('table tbody tr:not(.adetail)', r => r.length), Math.min(asum.total, 500));
  const csum = await call(lead, 'GET', '/api/v1/cases/summary');
  await page.goto(`${BASE}/#/cases`); await settle(page);
  const ctabs = await page.$$eval('.seg button', bs => Object.fromEntries(bs.map(b => [b.childNodes[0].textContent.trim().toLowerCase(), b.querySelector('.muted') ? b.querySelector('.muted').textContent.trim() : ''])));
  same('cases', 'All tab', ctabs.all, csum.total);
  for (const d of ['phishing', 'incident', 'vulnerability']) same('cases', `${d} tab`, ctabs[d], csum.by_domain[d] || 0);
  const pm = await call(lead, 'GET', '/api/v1/phishing/metrics'); k = await kpis('phishing');
  same('phishing', 'Reported', k['Reported'], pm.reported); same('phishing', 'Auto-closed', k['Auto-closed'], pm.auto_closed);
  same('phishing', 'Campaigns', k['Campaigns'], pm.campaigns); same('phishing', 'Repeat clickers', k['Repeat clickers'], pm.repeat_clickers.length);
  const vm = await call(lead, 'GET', '/api/v1/vm/metrics'); k = await kpis('vulnerabilities');
  same('vulnerabilities', 'Open findings', k['Open findings'], vm.open); same('vulnerabilities', 'CISA KEV', k['CISA KEV'], vm.kev_open);
  same('vulnerabilities', 'Internet-exposed', k['Internet-exposed'], vm.internet_exposed_open); same('vulnerabilities', 'Past SLA', k['Past SLA'], vm.sla_breached);
  const mis = (await call(lead, 'GET', '/api/v1/vm/misconfigurations')).metrics; k = await kpis('cloud');
  same('cloud', 'Open', k['Open'], mis.open); same('cloud', 'Past SLA', k['Past SLA'], mis.overdue); same('cloud', 'False closures', k['False closures'], mis.false_closures);
  const sh = (await call(lead, 'GET', '/api/v1/dashboard/shadow-it')).summary; k = await kpis('shadow-it');
  same('shadow IT', 'Unsanctioned services', k['Unsanctioned services'], sh.unsanctioned_services);
  same('shadow IT', 'Users involved', k['Users involved'], sh.users_on_unsanctioned_services);
  same('shadow IT', 'Risky sites reached', k['Risky sites reached'], sh.risky_destinations_reached);
  const cv = (await call(lead, 'GET', '/api/v1/dashboard/attack-coverage')).summary; k = await kpis('coverage');
  same('coverage', 'Weighted coverage', k['Weighted coverage'], cv.weighted_coverage_pct + '%'); same('coverage', 'Firing', k['Firing'], cv.firing);
  same('coverage', 'Priority blind spots', k['Priority blind spots'], cv.priority_blind_spots);
  const story = await call(lead, 'GET', `/api/v1/cases/${phishCase.id}/story`); k = await kpis(`story/${phishCase.id}`);
  same('attack story', 'Steps', k['Steps'], story.steps.length); same('attack story', 'Hosts', k['Hosts'], story.blast_radius.stats.hosts);
  same('attack story', 'Users reached', k['Users reached'], `${story.blast_radius.stats.users_interacted} / ${story.blast_radius.stats.users_received}`);
  const risk = await call(lead, 'GET', `/api/v1/intelligence/entities/${jane.id}/risk`);
  await page.goto(`${BASE}/#/entity/${jane.id}`); await settle(page);
  same('entity 360', 'risk score', (await page.$eval('.kpi .value', e => e.childNodes[0].textContent.trim())), risk.score);
  console.log('screen/API cross-check done');

  // ---------- dark mode via the real toggle
  await page.goto(`${BASE}/#/overview`); await settle(page);
  await page.click('#theme-btn'); await page.waitForTimeout(300);
  await shot(page, '20-dark-overview');
  await visit(page, `cases/${phishCase.id}`, '21-dark-case');
  await visit(page, 'coverage', '22-dark-coverage');
  await visit(page, `entity/${jane.id}`, '23-dark-entity-360');
  await visit(page, `story/${phishCase.id}`, '27-dark-attack-story');
  await page.click('#theme-btn');

  // ---------- admin: access management, with a service-account key created in the UI
  await page.click('.user'); await page.click('[data-fn="signOut"]'); await page.waitForSelector('#si-user');
  await page.fill('#si-user', `ada@${EST.org}`); await page.selectOption('#si-role', 'admin');
  await page.click('[data-fn="signIn"]'); await page.waitForSelector('.sidebar');
  await page.goto(`${BASE}/#/access`); await settle(page);
  await page.fill('#kn', 'prometheus'); await page.click('[data-fn="newKey"]'); await page.waitForTimeout(1200);
  if (!(await page.$('#kout code'))) problems.push('service-account key was not shown');
  await page.evaluate(() => { const c = document.querySelector('#kout code'); if (c) c.textContent = c.textContent.slice(0, 7) + '•'.repeat(24) + '  (masked for the screenshot)'; });
  await shot(page, '18-access');
  await visit(page, 'ai-usage', '33-ai-usage');
  if (!(await page.$('[data-fn="saveLlmPolicy"]'))) problems.push('admin cannot save AI usage limits');
  // AI integration: the provider and its write-only credentials, and the model versions each chosen model follows
  if (!(await page.$('#ai-prov'))) problems.push('AI integration: no provider choice for the administrator');
  if (!/Model versions/.test(await page.textContent('#main'))) problems.push('AI integration: no model versions card');
  await page.selectOption('#ai-prov', 'enterprise_gateway');
  if (!(await page.$('#ai-s-auth_token')) || !(await page.$('#ai-s-session_token'))) problems.push('AI integration: the gateway asks for no auth / session token');
  if ((await page.getAttribute('#ai-s-auth_token', 'type')) !== 'password') problems.push('AI integration: a token field shows what is typed');
  await page.goto(`${BASE}/#/integrations`); await settle(page);
  if (await page.$('[data-fn="notifyTest"]')) {
    await page.click('[data-fn="notifyTest"]'); await page.waitForTimeout(1500);
    const t = await page.evaluate(() => { const x = document.getElementById('toast'); return x && !x.hidden ? [x.classList.contains('err'), x.textContent] : [false, '']; });
    if (t[0] || !t[1].includes('Test message sent')) problems.push('send test message: ' + (t[1] || 'no confirmation'));
  }
  // connector administration: a preflight checklist, the configure panel, a change proposed for approval
  await page.click('[data-fn="preflight"][data-args=\'["crowdstrike"]\']');
  await page.waitForSelector('#cfgpanel .card', {timeout: 60000});
  if (!(await page.textContent('#cfgpanel')).includes('Preflight')) problems.push('preflight result not shown');
  await shot(page, '30-preflight', false);
  await page.click('[data-fn="configure"][data-args=\'["crowdstrike"]\']');
  await page.waitForSelector('#cf-stage');
  await page.fill('#cf-user_domain', 'corp.example'); await page.fill('#cf-note', 'UPN suffix for bare user names');
  await shot(page, '31-configure-connector', false);
  await page.click('[data-fn="proposeConfig"]'); await page.waitForTimeout(1500); await settle(page);
  if (!(await page.textContent('#main')).includes('awaiting approval')) problems.push('proposed change not listed for approval');
  await shot(page, '32-change-awaiting-approval', false);
  // the executive view is the CISO's alone: not in an admin's menu (nor a lead's, checked below)
  if (await page.$('.nav-item[data-nav="executive"]')) problems.push('the admin is offered the executive view');
  // CISO: lands on the executive view without asking for it, sees the same figures as the API, and can change nothing
  // switching user from the admin's page: sign-out clears it, so the CISO lands on the executive view
  await page.click('.user'); await page.click('[data-fn="signOut"]'); await page.waitForSelector('#si-user');
  await page.fill('#si-user', `cleo@${EST.org}`); await page.selectOption('#si-role', 'ciso');
  await page.click('[data-fn="signIn"]'); await page.waitForSelector('.sidebar'); await settle(page);
  if (!/Executive view/.test(await page.textContent('#main h1'))) problems.push('CISO did not land on the executive view');
  const cisoMenu = await page.$$eval('.nav-item', xs => xs.map(x => x.dataset.nav).join(','));
  if (cisoMenu !== 'executive,dome-score,reports') problems.push(`CISO menu should be the essentials only, got: ${cisoMenu}`);
  await page.evaluate(() => { const t = document.getElementById('toast'); if (t) t.hidden = true; });   // an earlier step's message
  await shot(page, '43-executive');
  const ex = await page.evaluate(async () => {
    const r = await fetch('/api/v1/executive?days=30&tz_offset_minutes=' + (-new Date().getTimezoneOffset()),
      {headers: {Authorization: 'Bearer ' + sessionStorage.getItem('soc_token')}});
    const v = await r.json();
    return {tiles: v.headline.map(h => h.value == null ? '–' : Number(h.value).toLocaleString() + (h.unit || '')),
            shown: [...document.querySelectorAll('.exec-kpi .value')].map(x => x.textContent.trim()),
            counts: Object.values(v.agenda.counts).map(String),
            tabs: [...document.querySelectorAll('[data-fn="execBucket"] .muted')].map(x => x.textContent.trim())};
  });
  same('executive', 'headline figures', ex.shown.join(' | '), ex.tiles.join(' | '));
  same('executive', 'agenda counts', ex.tabs.join(','), ex.counts.join(','));
  await page.$eval('.exec-more', d => { d.open = true; });                 // the detail cards, audited open
  await audit(page, 'executive view (CISO), more detail open');
  await axe(page, 'executive view (CISO)');
  await page.goto(`${BASE}/#/approvals`); await settle(page);
  if (await page.$('[data-fn="act"], [data-fn="approveBundle"]')) problems.push('CISO is offered an approval button');

  // auditor: compliance pack
  await page.click('.user'); await page.click('[data-fn="signOut"]'); await page.waitForSelector('#si-user');
  await page.fill('#si-user', `audrey@${EST.org}`); await page.selectOption('#si-role', 'auditor');
  await page.click('[data-fn="signIn"]'); await page.waitForSelector('.sidebar');
  await page.goto(`${BASE}/#/reports`); await settle(page);
  await page.click('[data-fn="compliancePack"]');
  await page.waitForSelector('#comp .callout', {timeout: 60000});
  await page.evaluate(() => { document.querySelector('#comp').closest('section').scrollIntoView({block: 'center'}); });
  await page.waitForTimeout(400);
  await shot(page, '19-compliance-pack', false);

  // ---------- stored XSS: open every screen that displays the hostile e-mail
  // (uploaded only now, after the screenshots, so the documentation never shows the probe)
  // stored-XSS probe: script in every field the console displays (subject, sender, body link, attachment name)
  const XSS = `<img src=x onerror="window.__xss='img'"><script>window.__xss='script'</script>`;
  const xssMail = [`From: "Mallory ${XSS}" <mallory@evil.example>`, `To: ${EST.focus_upn}`,
    `Subject: Invoice ${XSS}`, 'Message-ID: <xss-probe@evil.example>', 'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="b1"', '', '--b1', 'Content-Type: text/html; charset=utf-8', '',
    `<p>Pay now ${XSS} <a href="javascript:window.__xss='href'">here</a> https://evil.example/pay?q="><svg onload=window.__xss='svg'></p>`,
    '--b1', `Content-Type: application/octet-stream; name="a${XSS}.pdf"`,
    `Content-Disposition: attachment; filename="a${XSS}.pdf"`, 'Content-Transfer-Encoding: base64', '', 'JVBERi0xLjQK', '--b1--', ''].join('\r\n');
  const fdx = new FormData();
  fdx.append('file', new Blob([xssMail], {type: 'message/rfc822'}), 'xss.eml');
  const xr = await fetch(BASE + '/api/v1/phishing/submit', {method: 'POST', headers: {Authorization: 'Bearer ' + lead}, body: fdx});
  if (!xr.ok) problems.push(`xss probe upload -> ${xr.status}`);
  const xssCase = (await call(lead, 'GET', '/api/v1/cases')).find(c => (c.title || '').includes('onerror'));
  if (!xssCase) problems.push('xss probe case not created');
  if (xssCase) {
    for (const r of [`cases/${xssCase.id}`, `story/${xssCase.id}`, 'cases', 'phishing', 'approvals', 'overview', 'intelligence', 'audit']) {
      await page.goto(`${BASE}/#/${r}`); await settle(page);
      const hit = await page.evaluate(() => ({flag: window.__xss || null,
        injected: document.querySelectorAll('#main img[src="x"], #main svg[onload], #main script, #main a[href^="javascript:"]').length}));
      if (hit.flag || hit.injected) problems.push(`XSS on ${r}: executed=${hit.flag} injected elements=${hit.injected}`);
    }
    console.log('stored-XSS probe checked');
  }

  // an analyst signs in without choosing a domain and sees phishing, incident and vulnerability cases alike
  // (domain scoping stays available through Entra app roles and access grants - covered by the API tests)
  await page.click('.user'); await page.click('[data-fn="signOut"]'); await page.waitForSelector('#si-user');
  if (await page.$('#si-scope')) problems.push('sign-in form still offers a per-domain data scope');
  await page.fill('#si-user', `ann@${EST.org}`); await page.selectOption('#si-role', 'analyst');
  await page.click('[data-fn="signIn"]'); await page.waitForSelector('.sidebar');
  const nav = await page.$$eval('[data-nav]', as => as.map(a => a.dataset.nav));
  if (!nav.includes('phishing') || !nav.includes('vulnerabilities')) problems.push('analyst sign-in: menu misses a domain - ' + nav.join(','));
  const analystCases = await page.evaluate(async () => (await (await fetch('/api/v1/cases', {headers: {Authorization: 'Bearer ' + sessionStorage.getItem('soc_token')}})).json()).map(c => c.domain));
  for (const d of ['phishing', 'incident']) if (!analystCases.includes(d)) problems.push(`analyst sign-in: no ${d} cases listed`);

  // ---------- layout audit at narrower widths, every screen, both themes
  await page.click('.user'); await page.click('[data-fn="signOut"]'); await page.waitForSelector('#si-user');
  await page.fill('#si-user', EST.lead); await page.selectOption('#si-role', 'lead');
  await page.click('[data-fn="signIn"]'); await page.waitForSelector('.sidebar');
  if (await page.$('.nav-item[data-nav="executive"]')) problems.push('a lead is offered the executive view');
  await settle(page);                                   // a new user starts on their own landing page, not the last one's
  if (!/^Overview/.test((await page.textContent('#main h1')).trim())) problems.push(`after switching user the lead did not land on the overview (${await page.evaluate(() => location.hash)})`);
  // ---------- tuning: a request in words becomes a draft rule and its preview (nothing is stored)
  await page.goto(`${BASE}/#/tuning`); await settle(page);
  await page.fill('#tune-req', 'Red-team exercise on lab-* hosts for the next 5 days');
  await page.click('[data-fn="tuneDraft"]'); await page.waitForSelector('#tf-reason');
  await page.click('[data-fn="tunePreview"]'); await page.waitForSelector('#tune-pv .callout');
  await shot(page, '37-tuning-draft'); await axe(page, 'tuning draft + preview');
  if (!/exercise/i.test(await page.textContent('#tune-pv'))) problems.push('tuning: the preview does not describe the exercise rule');
  await page.click('[data-fn="tuneBlank"][data-args*="vuln_priority"]'); await page.waitForSelector('#tf-sla_p1');
  await page.click('[data-fn="tunePreview"]'); await page.waitForSelector('#tune-pv .callout');
  await page.evaluate(() => window.scrollTo(0, 0)); await shot(page, '38-tuning-vuln-priority'); await axe(page, 'tuning vulnerability priority preview');
  if (!/open findings/i.test(await page.textContent('#tune-pv'))) problems.push('tuning: the vulnerability preview does not count the open findings');
  const routes = ['executive', 'overview', 'dome-score', 'intelligence', 'cases', `cases/${phishCase.id}`, `cases/${incCase.id}`, `entity/${jane.id}`, 'approvals',
    `story/${phishCase.id}`, 'phishing', 'suppliers', 'vulnerabilities', 'cloud', 'coverage', 'shadow-it', 'integrations', 'policy', 'ai-usage', 'reports', 'access', 'audit',
    'watchlists', 'tuning', `search/${encodeURIComponent(term)}`];
  // 390 px is a phone: tables scroll sideways there, so axe also runs at that width (a scroll region must be focusable)
  for (const [w, theme] of [[1280, 'light'], [1280, 'dark'], [1024, 'light'], [1024, 'dark'], [768, 'light'], [390, 'light']]) {
    await page.setViewportSize({width: w, height: 900});
    await page.evaluate(t => { document.documentElement.setAttribute('data-theme', t); }, theme);
    for (const r of routes) { await page.goto(`${BASE}/#/${r}`); await settle(page); await audit(page, `${w}px ${theme} ${r}`);
      if (w === 1280 || w === 390) await axe(page, `${w}px ${theme} ${r}`);
      const ov = await page.evaluate(() => {   // how far the page scrolls sideways, and the element reaching furthest
        let worst = null, right = window.innerWidth;
        const scrolled = el => { for (let q = el.parentElement; q; q = q.parentElement) { const o = getComputedStyle(q).overflowX; if (o === 'auto' || o === 'scroll') return true; } return false; };
        for (const el of document.querySelectorAll('body *')) { if (scrolled(el)) continue; const x = el.getBoundingClientRect().right; if (x > right + 1) { right = x; worst = el; } }
        const name = worst ? `${worst.tagName.toLowerCase()}${worst.id ? '#' + worst.id : ''}.${String(worst.className || '').trim().split(/\s+/).join('.')}` : '';
        return [document.documentElement.scrollWidth - window.innerWidth, name];
      });
      if (ov[0] > 2) problems.push(`${w}px ${r}: page overflow ${ov[0]}px (${ov[1]})`); }
    console.log('audited', w, theme, routes.length, 'screens');
  }
  await browser.close();
  if (a11yNotes.length) console.log('\nACCESSIBILITY NOTES (moderate/minor):\n - ' + [...new Set(a11yNotes)].join('\n - '));
  console.log('\nPROBLEMS:', problems.length ? '\n - ' + problems.join('\n - ') : 'none');
  fs.writeFileSync(path.join(OUT, 'tour-result.json'), JSON.stringify({problems,
    screenshots: fs.readdirSync(OUT).filter(f => f.endsWith('.png')).length, audited_widths: [1440, 1280, 1024, 768, 390], a11y_notes: [...new Set(a11yNotes)], llm: llmOn}, null, 1));
  process.exit(problems.length ? 1 : 0);
})().catch(e => { console.error('CRASH', e); console.log('PROBLEMS so far:', problems); process.exit(2); });
