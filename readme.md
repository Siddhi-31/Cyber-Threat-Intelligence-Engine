# Cyber Threat Intelligence Engine (CTIE)
**DAA Assignment · LLJ-II Activity 1**

---

## Case Study

A national cybersecurity operations center monitors network log streams across critical infrastructure. Known malware signatures are scanned in real time using a **two-stage detection pipeline**:

- **Stage 1 — Rabin-Karp** (Unit 5: String Matching): Rolling hash exact signature match
- **Stage 2 — Edit Distance DP** (Unit 4: Dynamic Programming): Mutation variant detection

---

## Threat Classification

| Level | Condition | Color |
|-------|-----------|-------|
| CRITICAL | Exact signature match (edit distance = 0) | 🔴 Red |
| SUSPECTED | Edit distance ≤ k (configurable mutation tolerance) | 🟡 Amber |
| CLEAN | Edit distance > k | 🟢 Green |

---

## How to Run

1. Put all 4 files in one folder
2. Open `index.html` in Chrome / Firefox / Edge
3. No server, no install required

---

## Files

```
ctie/
├── index.html     ← UI structure
├── style.css      ← Cybersecurity ops center dark theme
├── algorithm.js   ← Rabin-Karp + Edit Distance logic
├── ui.js          ← Animation and DOM controller
└── README.md
```

---

## Good demo inputs

| Log Stream | Signature | k | What to show |
|-----------|-----------|---|-------------|
| `AABAACAADAABAABA` | `AABA` | 2 | Multiple exact matches |
| `AABACAADAABAABA` | `AABA` | 2 | Mix of exact + mutations |
| `EXPLOITV1EXPL0ITV1` | `EXPLOITV1` | 2 | Mutation detection (0→O) |
| `AAAAAA` | `AAA` | 1 | Spurious hits + stage 2 trigger |
