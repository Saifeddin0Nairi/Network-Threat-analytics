# Network Threat Analytics

Applied security analytics on network intrusion telemetry — exploratory data analysis, behavioral profiling, and detection hypothesis development on real-world IDS datasets.

> Portfolio project for cybersecurity internship applications.
> Built as part of the Research Master's program in Cybersecurity Engineering.

---

## 🛡️ Skills demonstrated

- **Network forensics** — flow-level analysis (duration, byte ratios, protocol mix)
- **Threat detection logic** — brute-force, DoS, recon, exfiltration signatures
- **Statistical analysis** — distribution analysis, skew handling, P99 outlier detection
- **MITRE ATT&CK** mapping — translating findings into adversary techniques
- **Data engineering** — handling severely imbalanced datasets (UNSW-NB15)
- **Visualization** — Plotly dashboards optimized for security telemetry
- **Reproducibility** — clean notebooks, pinned dependencies, documented methodology

**Stack:** Python · Pandas · NumPy · Plotly · scikit-learn · Jupyter

---

## 📂 Projects

### [01 — Network Telemetry Threat Analysis](./01-network-telemetry-analysis)
Behavioral analysis of 9,537 network sessions across 11 features (packet size, protocol, login patterns, IP reputation, off-hours access). Identified candidate brute-force, recon, and off-hours abuse patterns through Plotly-based distributional analysis.
> **Key finding:** TCP carries 69.5% of sessions and the majority of attack traffic in absolute terms; `(failed_logins, login_attempts, ip_reputation_score, unusual_time_access)` jointly form a strong feature set for downstream supervised detection.

### [02 — UNSW-NB15 Behavioral Profiling](./02-unsw-nb15-profiling)
Full EDA pipeline on the UNSW-NB15 IDS benchmark. Distribution analysis across 9 attack categories (DoS, Exploits, Reconnaissance, Worms, Backdoor, Shellcode, Fuzzers, Analysis, Generic), correlation analysis, and feature transformation strategy for ML-ready output.
> **Key finding:** Severe class imbalance (Worms < 0.1%) requires SMOTE post-split; `dur` and `sbytes` require `log1p` transformation; high-cardinality `proto`/`service` benefit from top-N bucketing.

---

## 🎯 Defensive context

Each analysis is framed around real SOC use cases:
- Feature engineering for **SIEM detection rules** (Splunk SPL, Elastic EQL).
- Baselining flow distributions for **anomaly detection**.
- MITRE ATT&CK mapping (T1110 Brute Force, T1046 Network Service Discovery, T1499 Endpoint DoS).

---

## 🚀 Quick start

```bash
git clone https://github.com/<your-username>/network-threat-analytics.git
cd network-threat-analytics
pip install -r requirements.txt
jupyter notebook
```

Notebooks are also Colab-ready.

---

## 👤 About

**Saif Eddin Nairi** — Cybersecurity Engineering (4th year) · Research Master's, PhD-track.
Interested in: detection engineering, threat hunting, ML for security, network forensics.

📫 [LinkedIn](https://linkedin.com/in/saif-eddin-nairi-407a06264/?skipRedirect=true) · 📧 saifeddinnairi@gamil.com

## 📝 License

MIT — see [LICENSE](./LICENSE).

---

<sub>*Originally developed as part of the Data Analytics curriculum during my Cybersecurity Engineering studies; extended with security-focused analysis, MITRE ATT&CK mapping, and detection-engineering framing for portfolio purposes.*</sub>
"# Network-Threat-analytics" 
