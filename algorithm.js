/**
 * algorithm.js — Cyber Threat Intelligence Engine
 * Core algorithm logic. Zero UI dependencies.
 *
 * Stage 1: Rabin-Karp rolling hash — exact signature match
 * Stage 2: Edit Distance DP — mutation variant detection
 */

"use strict";

const BASE = 31;
const MOD  = 1_000_000_009;

/* ── Modular exponentiation (BigInt to avoid float precision loss) ── */
function modPow(base, exp, mod) {
  let r = 1n, b = BigInt(base) % BigInt(mod),
      e = BigInt(exp), m = BigInt(mod);
  while (e > 0n) {
    if (e % 2n === 1n) r = r * b % m;
    e >>= 1n; b = b * b % m;
  }
  return Number(r);
}

/* ── Polynomial hash of str[start..start+len-1] ── */
function computeHash(str, start, len) {
  let h = 0n, m = BigInt(MOD);
  for (let i = 0; i < len; i++) {
    h = (h * BigInt(BASE) + BigInt(str.charCodeAt(start + i) - 64)) % m;
  }
  return Number(h);
}

/* ── O(1) rolling hash: drop outgoing, add incoming ── */
function rollHash(prev, outCode, inCode, highPow) {
  const m = BigInt(MOD);
  let h = (BigInt(prev) - BigInt(outCode - 64) * BigInt(highPow) % m + m) % m;
  return Number((h * BigInt(BASE) + BigInt(inCode - 64)) % m);
}

/* ── Edit distance between pattern and text[start..start+m-1] ── */
function editDistance(text, start, pattern) {
  const m = pattern.length;
  const sub = text.slice(start, start + m);
  // Standard Levenshtein between two equal-length strings
  const dp = Array.from({ length: m + 1 }, () => new Array(m + 1).fill(0));
  for (let i = 0; i <= m; i++) { dp[i][0] = i; dp[0][i] = i; }
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= m; j++)
      dp[i][j] = sub[i-1] === pattern[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j-1], dp[i-1][j], dp[i][j-1]);
  return dp[m][m];
}

/**
 * Build full two-stage scan step sequence.
 *
 * Step types:
 *   init       — system start
 *   hashcheck  — stage 1 hash comparison
 *   charcheck  — stage 1 character verification
 *   exact      — confirmed exact match (CRITICAL)
 *   spurious   — hash collision, stage 2 triggered
 *   stage2     — edit distance computed for window
 *   mutation   — edit distance <= k (SUSPECTED)
 *   clean      — edit distance > k (CLEAN)
 *   roll       — rolling hash update
 *   done       — scan complete
 */
function buildScanSteps(text, pattern, k) {
  const n = text.length, m = pattern.length;
  if (!text || !pattern || m > n)
    return [{ type: 'error', msg: 'Signature must be shorter than log stream.' }];

  const steps   = [];
  const patHash = computeHash(pattern, 0, m);
  const highPow = modPow(BASE, m - 1, MOD);
  let   winHash = computeHash(text, 0, m);

  steps.push({ type: 'init', patHash, winHash, k });

  for (let i = 0; i <= n - m; i++) {
    steps.push({ type: 'hashcheck', i, patHash, winHash });

    if (winHash === patHash) {
      // Stage 1: verify characters
      let matched = true;
      for (let j = 0; j < m; j++) {
        const ok = text[i + j] === pattern[j];
        steps.push({ type: 'charcheck', i, j, ok, patHash, winHash });
        if (!ok) { matched = false; break; }
      }

      if (matched) {
        steps.push({ type: 'exact', i, patHash, winHash });
      } else {
        // Spurious hit → Stage 2
        const ed = editDistance(text, i, pattern);
        steps.push({ type: 'spurious', i, patHash, winHash, ed });
        steps.push({ type: 'stage2', i, ed, k });
        steps.push({ type: ed <= k ? 'mutation' : 'clean', i, ed, k });
      }
    } else {
      // No hash match → Stage 2 for approximate check
      const ed = editDistance(text, i, pattern);
      steps.push({ type: 'stage2', i, ed, k });
      steps.push({ type: ed <= k && ed > 0 ? 'mutation' : 'clean', i, ed, k });
    }

    if (i < n - m) {
      const nw = rollHash(winHash, text.charCodeAt(i), text.charCodeAt(i + m), highPow);
      steps.push({ type: 'roll', i, oldHash: winHash, newHash: nw });
      winHash = nw;
    }
  }

  steps.push({ type: 'done' });
  return steps;
}

/* ── Full edit distance table (for DP visualization) ── */
function buildEditDistanceTable(text, pattern) {
  const m = pattern.length, n = text.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = 0;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      dp[i][j] = pattern[i-1] === text[j-1]
        ? dp[i-1][j-1]
        : 1 + Math.min(dp[i-1][j-1], dp[i-1][j], dp[i][j-1]);

  let minVal = Infinity, minCol = -1;
  for (let j = 0; j <= n; j++)
    if (dp[m][j] < minVal) { minVal = dp[m][j]; minCol = j; }

  return { dp, minVal, minCol };
}

window.CTIE = {
  buildScanSteps,
  buildEditDistanceTable,
  BASE, MOD
};
