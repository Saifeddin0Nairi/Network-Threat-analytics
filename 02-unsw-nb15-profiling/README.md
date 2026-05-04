# 02 — UNSW-NB15: Behavioral Profiling for Intrusion Detection

End-to-end exploratory analysis of the UNSW-NB15 IDS benchmark — preparing the dataset for downstream supervised attack classification.

## Dataset

**UNSW-NB15** — created by the Australian Centre for Cyber Security (ACCS) at UNSW Canberra. Modern IDS benchmark covering 9 attack families.

- **Source file:** `data/UNSW_NB15_training-set.csv` (~82k flows, 49 features) — committed to repo.
- **Working sample:** 5,000 flows × 11 security-relevant columns, fixed seed `42` (created by the notebook → `unsw_nb15_sample.csv`, gitignored).

### Selected columns

| Feature | Type | Security relevance |
|---|---|---|
| `dur` | float | Flow duration — long sessions = beaconing / exfiltration |
| `proto` | str | Transport protocol (TCP/UDP/ICMP/...) |
| `sbytes` | int | Source bytes — exfiltration indicator (T1041) |
| `dbytes` | int | Destination bytes — payload retrieval signal |
| `sttl` | int | Source TTL — OS fingerprinting & spoofing detection |
| `dttl` | int | Destination TTL |
| `sloss` | int | Source packet loss — congestion / scanning |
| `dloss` | int | Destination packet loss |
| `service` | str | App-layer service (http, ssh, dns, ...) |
| `attack_cat` | str | Multi-class attack family (Normal + 9 attacks) |
| `label` | int | Binary attack label (0/1) |

## Methodology

1. **Data reduction** — keep 11 of 49 features; sample 5,000 rows with fixed seed for fast iteration.
2. **Cleaning** — null check (0% missing); duplicate detection (1,641 found → removed; sample reduced to 3,359 rows).
3. **Univariate** — distributions of `label` (binary) and `attack_cat` (multi-class).
4. **Descriptive stats** — `describe()` on numeric features; mean/median ratio on `sbytes` (skew indicator).
5. **Visualization (Plotly)** — 5 charts with security-aware preprocessing:
   - Bar chart of `attack_cat` frequency
   - Stacked bar of attacks by protocol (top-5 + Other bucketing)
   - Histogram of `sbytes` (`log1p` transform — severe right-skew)
   - Boxplot of `dur` per `attack_cat` (P99 clip for readability)
   - Scatter `sbytes` × `dbytes` (log-log axes), colored by attack class

## Key technical decisions (with security rationale)

| Decision | Why | Pitfall avoided |
|---|---|---|
| `log1p` on `sbytes` | Mean/median ratio ≈ 16× → severe right-skew | Histograms dominated by mega-flow outliers |
| Top-5 + "Other" for `proto` | High cardinality after one-hot encoding | Sparse, brittle features |
| P99 clip for boxplot **only** | Boxplots become readable | Clipping training data discards rare attack signal |
| Drop duplicates on the sample | Same `(proto, bytes, dur)` may legitimately recur | Inflated frequency counts bias EDA |
| Will use SMOTE **post split** | Synthetic samples in test set = data leakage | Inflated metrics, undetected in production |
| Will use `RobustScaler` over `StandardScaler` | Median/IQR resilient to heavy tails | Scaler skewed by the very outliers we care about |

## Findings

- **Class balance (binary):** 57.5% Normal · 42.5% Attack — moderately balanced at binary level.
- **Class balance (multi-class):** **severe imbalance** — Exploits (625) vs Worms (2). Without resampling, no model will detect rare-but-critical classes.
- **Skew:** `sbytes` mean ≫ median (ratio ≈ 16×) → `log1p` transform mandatory.
- **Behavioral separability:**
  - **Normal** traffic clusters where `sbytes ≈ dbytes` (proportional req/resp).
  - **Exploits** show high `sbytes` with low `dbytes` — one-way payload delivery.
  - **Reconnaissance** concentrates at low values on both axes — lightweight probes.
- **Engineered feature suggestion:** `sbytes/dbytes` ratio — asymmetric traffic is a strong attack indicator.

## MITRE ATT&CK mapping

| `attack_cat` | Closest ATT&CK technique |
|---|---|
| `Reconnaissance` | T1046 — Network Service Discovery |
| `Exploits` | T1190 — Exploit Public-Facing Application |
| `Backdoor` | T1505 — Server Software Component |
| `Shellcode` | T1059 — Command & Scripting Interpreter |
| `DoS` | T1499 — Endpoint Denial of Service |
| `Worms` | T1210 — Exploitation of Remote Services |
| `Fuzzers` | T1595 — Active Scanning |
| `Generic` | T1110.002 — Password Cracking (brute force) |

## Threats to validity

- **Label noise** — UNSW-NB15 has documented mislabeled flows; findings sensitive to relabeling should be flagged.
- **Synthetic origin** — generated on an IXIA testbed (2015); distributions may not match modern enterprise traffic.
- **Concept drift** — modern attack TTPs (encrypted C2, living-off-the-land) are under-represented.
- **Sample size** — 3,359 rows post-dedup is small; conclusions are EDA-level, not statistically robust.

## Run

```bash
jupyter notebook unsw-nb15-eda.ipynb
```

The notebook reads `./data/UNSW_NB15_training-set.csv` directly; the working sample (`unsw_nb15_sample.csv`) is regenerated on first run.

## Files

- `unsw-nb15-eda.ipynb` — full EDA notebook (Plotly, with rendered outputs)
- `data/UNSW_NB15_training-set.csv` — full training set (15MB, ~82k flows)

## Citation

> Moustafa, N., & Slay, J. (2015). *UNSW-NB15: a comprehensive data set for network intrusion detection systems*. IEEE Military Communications and Information Systems Conference (MilCIS).
