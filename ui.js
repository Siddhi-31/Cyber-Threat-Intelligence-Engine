/**
 * ui.js — Cyber Threat Intelligence Engine
 * All DOM updates, animation, and state management.
 * Depends on window.CTIE from algorithm.js
 */

"use strict";

/* ── State ── */
let steps     = [];
let stepIdx   = 0;
let timer     = null;
let threatMap = [];   // per-position verdict: 'critical' | 'suspected' | 'clean' | null
let verdicts  = [];   // { idx, type, ed } for verdict board

let stats = { hashes: 0, cmp: 0, crit: 0, susp: 0 };

const DELAYS = [700, 350, 160, 70, 18];

/* ── DOM ── */
const g = id => document.getElementById(id);

/* ── Clock ── */
setInterval(() => {
  const now = new Date();
  g('clock').textContent =
    String(now.getHours()).padStart(2,'0') + ':' +
    String(now.getMinutes()).padStart(2,'0') + ':' +
    String(now.getSeconds()).padStart(2,'0');
}, 1000);

/* ── Ticker messages ── */
const TICKERS = [
  'MONITORING NETWORK STREAMS — CRITICAL INFRASTRUCTURE PROTECTION ACTIVE',
  'RABIN-KARP ENGINE ONLINE — ROLLING HASH READY',
  'EDIT DISTANCE MODULE STANDBY — MUTATION DETECTION ENABLED',
  'ALL SYSTEMS NOMINAL — AWAITING SIGNATURE INPUT',
];
let tickerIdx = 0;
setInterval(() => {
  if (!g('btn-run').disabled) {
    tickerIdx = (tickerIdx + 1) % TICKERS.length;
    g('ticker').textContent = TICKERS[tickerIdx];
  }
}, 4000);

/* ── Helpers ── */
function setStat(key, val, max) {
  g('s-' + key).textContent = val;
  const bar = g('bar-' + key);
  if (bar && max > 0) bar.style.width = Math.min(100, (val / max) * 100) + '%';
}

function setThreatLevel(level) {
  const el = g('tl-val');
  el.className = 'tl-val ' + level;
  el.textContent = level.toUpperCase();
}

function log(html, cls) {
  const term = g('terminal');
  const line = document.createElement('div');
  line.className = 'term-line';
  line.innerHTML = `<span class="tp">CTIE&gt;</span> <span class="${cls || ''}">${html}</span>`;
  term.appendChild(line);
  term.scrollTop = term.scrollHeight;
}

function setHashBadge(id, val, cls) {
  const badge = g(id + '-badge');
  const vEl   = g(id + '-val');
  if (!badge || !vEl) return;
  badge.className = 'hb' + (cls ? ' ' + cls : '');
  vEl.textContent = val;
}

function setPipeline(stage, verdict) {
  // Stage highlight
  g('ps1').className = 'pipe-stage' + (stage === 1 ? ' active' : '');
  g('ps2').className = 'pipe-stage' + (stage === 2 ? ' active' : '');

  // Arrow labels
  if (stage >= 1) {
    g('pa1').querySelector('.pa-label').textContent = 'hash match?';
  }
  if (stage >= 2) {
    g('pa2').querySelector('.pa-label').textContent = 'edits ≤ k?';
  }

  // Verdict
  const pv = g('pv');
  const pvIcon = g('pv-icon');
  const pvText = g('pv-text');
  if (!verdict) {
    pv.className = 'pipe-verdict';
    pvIcon.textContent = '?';
    pvText.textContent = 'AWAITING';
  } else if (verdict === 'critical') {
    pv.className = 'pipe-verdict critical';
    pvIcon.textContent = '⬡';
    pvText.textContent = 'CRITICAL';
  } else if (verdict === 'suspected') {
    pv.className = 'pipe-verdict suspected';
    pvIcon.textContent = '◈';
    pvText.textContent = 'SUSPECTED';
  } else {
    pv.className = 'pipe-verdict clean';
    pvIcon.textContent = '○';
    pvText.textContent = 'CLEAN';
  }
}

function setSystemStatus(s) {
  const el = g('sys-status');
  el.className = 'ph-status' + (s !== 'offline' ? ' ' + s : '');
  el.textContent = s.toUpperCase();
}

/* ── Render char rows ── */
function renderChars(text, pattern, highlights) {
  _buildRow('pat-row', pattern, Array(pattern.length).fill('pattern'));
  _buildRow('txt-row', text, highlights || []);
}

function _buildRow(rowId, str, classes) {
  const row = g(rowId);
  row.innerHTML = '';
  for (let i = 0; i < str.length; i++) {
    const cell = document.createElement('div');
    cell.className = 'cc';
    const box = document.createElement('div');
    box.className = 'cb' + (classes[i] ? ' ' + classes[i] : '');
    box.textContent = str[i];
    const idx = document.createElement('div');
    idx.className = 'ci';
    idx.textContent = i;
    cell.appendChild(box);
    cell.appendChild(idx);
    row.appendChild(cell);
  }
}

/* ── Threat Map ── */
function initThreatMap(n) {
  threatMap = new Array(n).fill(null);
  renderThreatMap(n);
}

function renderThreatMap(n) {
  const container = g('threat-map');
  container.innerHTML = '';
  const len = n || threatMap.length;
  for (let i = 0; i < len; i++) {
    const cell = document.createElement('div');
    cell.className = 'tm-cell' +
      (threatMap[i] === 'critical' ? ' tm-crit' :
       threatMap[i] === 'suspected' ? ' tm-susp' :
       threatMap[i] === 'clean' ? ' tm-clean' : '');
    cell.title = 'i=' + i;
    cell.textContent = i;
    container.appendChild(cell);
  }
}

/* ── Verdict Board ── */
function addVerdict(idx, type, ed, text, pattern) {
  verdicts.push({ idx, type, ed });
  const list = g('verdict-list');
  const empty = list.querySelector('.vl-empty');
  if (empty) empty.remove();

  const item = document.createElement('div');
  item.className = 'verdict-item vi-' + (type === 'critical' ? 'crit' : type === 'suspected' ? 'susp' : 'clean');

  const badge = document.createElement('span');
  badge.className = 'vi-badge ' + (type === 'critical' ? 'vc' : type === 'suspected' ? 'vs' : 'vk');
  badge.textContent = type.toUpperCase();

  const idxEl = document.createElement('span');
  idxEl.className = 'vi-idx';
  idxEl.textContent = 'idx=' + idx;

  const matchEl = document.createElement('span');
  matchEl.className = 'vi-match';
  matchEl.textContent = text.slice(idx, idx + pattern.length);

  const costEl = document.createElement('span');
  costEl.className = 'vi-cost';
  costEl.textContent = type === 'critical' ? 'exact' : 'ed=' + ed;

  item.appendChild(badge);
  item.appendChild(idxEl);
  item.appendChild(matchEl);
  item.appendChild(costEl);
  list.appendChild(item);
}

/* ── DP Table ── */
function renderDP(text, pattern, activeRow, currentPos, k) {
  if (!text || !pattern || pattern.length > text.length) {
    g('dp-table').innerHTML = '';
    g('dp-min').textContent = '—';
    return;
  }
  const { dp, minVal, minCol } = CTIE.buildEditDistanceTable(text, pattern);
  const m = pattern.length, n = text.length;

  let html = '<tr><th></th><th>ε</th>';
  for (let j = 0; j < n; j++) html += `<th>${text[j]}</th>`;
  html += '</tr>';

  for (let i = 0; i <= m; i++) {
    const lbl = i === 0 ? 'ε' : pattern[i - 1];
    html += `<tr><th>${lbl}</th>`;
    for (let j = 0; j <= n; j++) {
      let cls = '';
      if (activeRow !== undefined && i === activeRow) cls = ' class="da"';
      else if (i === m && j === minCol) {
        const val = dp[m][j];
        cls = val === 0 ? ' class="db"' : val <= k ? ' class="dd"' : ' class="da"';
      } else if (i === m && dp[m][j] === 0) cls = ' class="db"';
      else if (i === m && dp[m][j] <= k && k > 0) cls = ' class="dd"';
      html += `<td${cls}>${dp[i][j]}</td>`;
    }
    html += '</tr>';
  }

  g('dp-table').innerHTML = html;
  g('dp-min').textContent = minVal;
}

/* ── Apply step ── */
function applyStep(step, text, pattern, k) {
  const m = pattern.length;
  const n = text.length;
  const hl = new Array(n).fill('');

  switch (step.type) {

    case 'error':
      log(step.msg, 't-crit');
      finish();
      break;

    case 'init':
      setHashBadge('ph', 'h=' + step.patHash, 'active');
      setHashBadge('wh', 'h=' + step.winHash, 'active');
      setHashBadge('ed', '—', '');
      setSystemStatus('scanning');
      g('ticker').textContent = 'SCAN INITIATED — STAGE 1 RABIN-KARP ONLINE';
      g('ticker').className = 'ticker active';
      g('blink-dot').className = 'blink-dot active';
      initThreatMap(n - m + 1);
      renderChars(text, pattern, hl);
      renderDP(text, pattern, 0, 0, k);
      setPipeline(1, null);
      log(`scan initiated — signature hash=${step.patHash} k=${k}`, 't-info');
      break;

    case 'hashcheck': {
      stats.hashes++;
      setStat('hashes', stats.hashes, n);
      const hit = step.patHash === step.winHash;
      setHashBadge('ph', 'h=' + step.patHash, hit ? 'hit' : 'active');
      setHashBadge('wh', 'h=' + step.winHash, 'active');
      for (let kk = step.i; kk < step.i + m && kk < n; kk++) hl[kk] = 'scanning';
      renderChars(text, pattern, hl);
      renderDP(text, pattern, Math.min(step.i + 1, m), step.i, k);
      setPipeline(1, null);
      log(`i=${step.i} wh=${step.winHash} ${hit ? '== sig_hash → STAGE 1 verify' : '!= sig_hash → STAGE 2 check'}`,
        hit ? 't-ok' : 't-roll');
      break;
    }

    case 'charcheck':
      stats.cmp++;
      setStat('cmp', stats.cmp, n * m);
      for (let kk = step.i; kk < step.i + m && kk < n; kk++)
        hl[kk] = kk === step.i + step.j ? (step.ok ? 'scanning' : 'mismatch') : 'scanning';
      renderChars(text, pattern, hl);
      log(`  char[${step.j}] T[${step.i+step.j}]='${text[step.i+step.j]}' P[${step.j}]='${pattern[step.j]}' ${step.ok ? '✓' : '✗'}`,
        step.ok ? 't-ok' : 't-roll');
      break;

    case 'exact':
      stats.crit++;
      setStat('crit', stats.crit, n);
      for (let kk = step.i; kk < step.i + m; kk++) hl[kk] = 'critical';
      renderChars(text, pattern, hl);
      threatMap[step.i] = 'critical';
      renderThreatMap();
      setPipeline(1, 'critical');
      setThreatLevel('critical');
      addVerdict(step.i, 'critical', 0, text, pattern);
      log(`⚠ CRITICAL THREAT @ index ${step.i} — exact signature match`, 't-crit');
      break;

    case 'spurious':
      setHashBadge('wh', 'h=' + step.winHash, 'spurious');
      for (let kk = step.i; kk < step.i + m; kk++) hl[kk] = 'scanning';
      renderChars(text, pattern, hl);
      log(`  spurious hit @ i=${step.i} — hash collision, initiating STAGE 2`, 't-susp');
      setPipeline(2, null);
      break;

    case 'stage2': {
      setHashBadge('ed', 'ed=' + step.ed, step.ed === 0 ? 'hit' : step.ed <= k ? 'mutation' : '');
      for (let kk = step.i; kk < step.i + m && kk < n; kk++) hl[kk] = 'scanning';
      renderChars(text, pattern, hl);
      renderDP(text, pattern, m, step.i, k);
      setPipeline(2, null);
      log(`  STAGE 2 @ i=${step.i} edit_distance=${step.ed} tolerance=${k}`, 't-info');
      break;
    }

    case 'mutation':
      stats.susp++;
      setStat('susp', stats.susp, n);
      for (let kk = step.i; kk < step.i + m; kk++) hl[kk] = 'suspected';
      renderChars(text, pattern, hl);
      threatMap[step.i] = 'suspected';
      renderThreatMap();
      setPipeline(2, 'suspected');
      if (g('tl-val').className.indexOf('critical') === -1) setThreatLevel('medium');
      addVerdict(step.i, 'suspected', step.ed, text, pattern);
      log(`◈ SUSPECTED MUTATION @ index ${step.i} — ed=${step.ed} ≤ k=${k}`, 't-susp');
      break;

    case 'clean':
      for (let kk = step.i; kk < step.i + m; kk++) hl[kk] = 'clean';
      renderChars(text, pattern, hl);
      threatMap[step.i] = 'clean';
      renderThreatMap();
      setPipeline(step.ed !== undefined ? 2 : 1, 'clean');
      if (g('tl-val').className === 'tl-val none') setThreatLevel('low');
      log(`  clean @ i=${step.i}${step.ed !== undefined ? ' ed=' + step.ed : ''}`, 't-roll');
      break;

    case 'roll':
      setHashBadge('wh', 'h=' + step.newHash, 'active');
      log(`  roll hash ${step.oldHash} → ${step.newHash}`, 't-roll');
      break;

    case 'done':
      log(`scan complete — ${stats.crit} critical  ${stats.susp} suspected  ${stats.hashes} hash_checks  ${stats.cmp} char_compares`, 't-ok');
      g('ticker').textContent = `SCAN COMPLETE — ${stats.crit} CRITICAL ${stats.susp} SUSPECTED THREATS DETECTED`;
      finish();
      break;
  }
}

/* ── Controls ── */
function getInputs() {
  return {
    text:    g('txt').value.trim().toUpperCase(),
    pattern: g('pat').value.trim().toUpperCase(),
    k:       parseInt(g('k-slider').value),
  };
}

function startScan() {
  resetAll();
  const { text, pattern, k } = getInputs();
  if (!text || !pattern || pattern.length > text.length) {
    log('error — signature must be shorter than log stream', 't-crit');
    return;
  }
  steps   = CTIE.buildScanSteps(text, pattern, k);
  stepIdx = 0;
  g('btn-run').disabled  = true;
  g('btn-step').disabled = false;

  const delay = DELAYS[parseInt(g('speed').value) - 1];
  timer = setInterval(() => {
    if (stepIdx < steps.length) applyStep(steps[stepIdx++], text, pattern, k);
    else clearInterval(timer);
  }, delay);
}

function stepOnce() {
  const { text, pattern, k } = getInputs();
  if (!steps.length) {
    if (!text || !pattern || pattern.length > text.length) return;
    steps   = CTIE.buildScanSteps(text, pattern, k);
    stepIdx = 0;
    g('terminal').innerHTML = '';
    g('btn-run').disabled = true;
  }
  if (stepIdx < steps.length) applyStep(steps[stepIdx++], text, pattern, k);
}

function resetAll() {
  clearInterval(timer);
  steps = []; stepIdx = 0; verdicts = []; threatMap = [];
  stats = { hashes: 0, cmp: 0, crit: 0, susp: 0 };

  ['hashes','cmp','crit','susp'].forEach(k => {
    const el = g('s-' + k); if (el) el.textContent = '0';
    const bar = g('bar-' + k); if (bar) bar.style.width = '0%';
  });

  g('btn-run').disabled  = false;
  g('btn-step').disabled = true;
  g('terminal').innerHTML =
    '<div class="term-line"><span class="tp">CTIE&gt;</span> <span class="t-dim">system initialized. awaiting scan input.</span></div>';
  g('verdict-list').innerHTML =
    '<div class="vl-empty">No threats detected yet. Initiate scan to begin analysis.</div>';
  g('threat-map').innerHTML = '';
  g('blink-dot').className = 'blink-dot';
  g('ticker').textContent = 'SYSTEM READY — AWAITING LOG INPUT';
  g('ticker').className = 'ticker';

  setHashBadge('ph', '—', '');
  setHashBadge('wh', '—', '');
  setHashBadge('ed', '—', '');
  setThreatLevel('none');
  setSystemStatus('offline');
  setPipeline(0, null);

  const { text, pattern, k } = getInputs();
  renderChars(text, pattern, []);
  renderDP(text, pattern, undefined, 0, k);
}

function finish() {
  clearInterval(timer);
  setSystemStatus('online');
  g('btn-run').disabled  = false;
  g('btn-step').disabled = true;
  g('blink-dot').className = 'blink-dot';
}

function onInputChange() {
  const t = g('txt').value.trim(), p = g('pat').value.trim();
  g('txt-meta').textContent = t.length + ' chars · log stream';
  g('pat-meta').textContent = p.length + ' chars · threat signature';
}

/* ── Init ── */
window.addEventListener('DOMContentLoaded', () => {
  onInputChange();
  const { text, pattern, k } = getInputs();
  renderChars(text, pattern, []);
  renderDP(text, pattern, undefined, 0, k);
});

window.startScan     = startScan;
window.stepOnce      = stepOnce;
window.resetAll      = resetAll;
window.onInputChange = onInputChange;
