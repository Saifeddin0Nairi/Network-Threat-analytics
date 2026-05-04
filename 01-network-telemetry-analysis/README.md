# 01 — Network Telemetry Threat Analysis

Visual exploration of cybersecurity session telemetry to surface behavioral patterns that distinguish malicious sessions from benign traffic — with framing toward downstream SIEM/IDS detection rules.

## Dataset

**`cybersecurity_intrusion_data.csv`** — 9,537 sessions, 11 features.

| Feature | Type | Security relevance |
|---|---|---|
| `session_id` | str | Unique identifier (dropped for analysis) |
| `network_packet_size` | int | Abnormal sizes → covert channels, fragmentation attacks |
| `protocol_type` | TCP/UDP/ICMP | ICMP-heavy → recon (T1046); UDP floods → DoS |
| `login_attempts` | int | High count → credential stuffing precursor |
| `session_duration` | float (s) | Long-tail sessions → C2 beaconing, exfiltration |
| `encryption_used` | DES / AES / None | Weak crypto (DES) or absent → potential MitM target |
| `ip_reputation_score` | float [0,1] | Threat-intel-derived prior probability of malice |
| `failed_logins` | int | **Brute force** signal (T1110) |
| `browser_type` | str | UA fingerprinting; rare/unusual UAs flag automation |
| `unusual_time_access` | bool | Off-hours access → **T1078** valid-account abuse |
| `attack_detected` | 0/1 | Ground truth label |

## Class distribution

| Class | Count | Share |
|---|---|---|
| Normal (`0`) | 5,273 | 55.3% |
| Attack (`1`) | 4,264 | 44.7% |

> Near-balanced — useful pedagogically, but **not realistic** for production SOC environments where attacks are typically <1% of traffic. This is a known limitation of training datasets.

## Protocol distribution

| Protocol | Count | Share |
|---|---|---|
| TCP | 6,624 | 69.5% |
| UDP | 2,406 | 25.2% |
| ICMP | 507 | 5.3% |

## Methodology

1. **Schema audit** — type validation, missing-value scan via `df.info()`.
2. **Univariate visualization** — bar chart of label distribution; histogram of packet sizes.
3. **Bivariate visualization** — stacked bars by protocol × label; box plot of session duration by label.
4. **Multivariate** — scatter plot of packet size × duration, colored by attack status.
5. **Custom Plotly GO** — hand-styled bar chart to demonstrate `plotly.graph_objects` fluency.

## Visualizations produced

| # | Type | Library | Purpose |
|---|---|---|---|
| 1 | Bar | Plotly Express | Attack vs benign frequency |
| 2 | Bar (custom) | Plotly GO | Styled comparison with annotations |
| 3 | Pie / Stacked bar | Plotly Express | Protocol distribution |
| 4 | Histogram | Plotly Express | `network_packet_size` distribution |
| 5 | Box plot | Plotly Express | `session_duration` per label |
| 6 | Scatter | Plotly Express | Packet size vs duration, colored by label |

## Findings

- **Protocol asymmetry:** TCP dominates the dataset (69.5%) and accounts for the majority of attack sessions in absolute terms — consistent with TCP's role as the carrier for HTTP/SSH/RDP exploitation.
- **Packet size:** distribution is roughly normal (mean ≈ 500 B, σ ≈ 198) with a right tail; outliers in the 1000+ B range warrant inspection for jumbo-frame abuse or payload smuggling.
- **Session duration vs label:** box plot reveals duration distributions diverge between classes — actionable feature for downstream classifiers.
- **Failed logins:** capped at 5 in this dataset, but the joint `(failed_logins, login_attempts)` ratio is the real signal for brute-force detection.

## MITRE ATT&CK mapping

| Pattern observed | ATT&CK technique |
|---|---|
| Repeated `failed_logins` + high `login_attempts` | **T1110** — Brute Force |
| ICMP-heavy short sessions | **T1046** — Network Service Discovery |
| `unusual_time_access = 1` with elevated reputation risk | **T1078** — Valid Accounts (off-hours abuse) |
| Outlier `network_packet_size` with TCP/UDP | **T1041** — Exfiltration over C2 |
| `encryption_used = None` on sensitive flows | **T1040** — Network Sniffing (passive opportunity) |

## Defensive use case

Each visualization seeds a concrete detection artifact:
- **Splunk SPL stub:**
  ```
  index=auth (failed_logins>=3 OR login_attempts>=8) ip_reputation_score>0.5
  | stats count by src_ip
  ```
- **Suricata threshold rule prototype:** `threshold: type both, track by_src, count 5, seconds 60` on auth events.
- **ML feature set:** `[network_packet_size, login_attempts, failed_logins, ip_reputation_score, unusual_time_access]` — strong baseline for Logistic Regression / Random Forest / Isolation Forest.

## Run

```bash
jupyter notebook notebook.ipynb
```

Notebook reads the dataset from `./data/cybersecurity_intrusion_data.csv`.

## Files

- `notebook.ipynb` — full analysis notebook (Plotly, with rendered outputs)
- `data/cybersecurity_intrusion_data.csv` — dataset (9,537 sessions)
