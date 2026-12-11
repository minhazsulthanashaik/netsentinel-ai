# Threat Taxonomy & Alert Contract (Phase 0)

## 1. Dual Detection Philosophy
NetSentinel AI uses two complementary detection paths whose outputs stay visible and separate in analysis and UI workflows:
- **Supervised Classification**: Assigns a known traffic/attack label and class probability/confidence based on labelled training data.
- **Unsupervised Anomaly Detection**: Computes an anomaly score and flag (`anomaly_flag`) measuring deviation from learned baseline behavior, including patterns absent from or underrepresented in labelled training data. An anomaly flag is **not** a confirmed attack label.

## 2. Normalized Traffic & Threat Categories
Because public datasets use varying label names across captures and versions, Phase 1 ETL will normalize raw labels into a controlled taxonomy:

| Normalized Category | Scope & Typical Examples | Notes |
| :--- | :--- | :--- |
| `BENIGN` | Normal background/operational network flows | Baseline reference class |
| `RECON_SCAN` | Port scans, network sweeps, probing activity | Low-volume/repetitive connection probes |
| `BRUTE_FORCE` | Repeated authentication/login attempts (e.g., SSH/FTP/web) | Elevated connection/attempt frequency |
| `DOS_DDOS` | High-rate flooding or resource exhaustion flows | High packet/byte rates or burst timing |
| `EXPLOIT_INTRUSION` | Web/application/network exploit or unauthorized access flows | Dataset-specific attack classes mapped carefully |
| `BOTNET_C2` | Command-and-control or periodic beaconing patterns | Repetitive timing/intervals or anomalous flows |
| `OTHER_MALICIOUS` | Other labelled malicious flows outside the core buckets | Preserves specificity without forcing bad fits |
| `UNKNOWN` | Unlabelled or held-out unseen records during evaluation | Never silently mislabelled as `BENIGN` |

## 3. Alert Record Fields
Every generated alert record must include:
- `alert_id`: Unique identifier for the alert.
- `created_at`: Timestamp when the alert was created.
- `flow_reference`: Identifier/reference to the source flow or capture record (avoiding unnecessary PII/raw payloads).
- `predicted_class`: Supervised model's predicted traffic category.
- `class_confidence`: Model probability/confidence output (calibrated before treating as reliable confidence).
- `anomaly_score`: Continuous outlier/deviation score from the anomaly model.
- `anomaly_flag`: Boolean indicator derived from the configured anomaly threshold.
- `severity`: Policy-derived severity band (`informational`, `low`, `medium`, `high`).
- `explanation`: Top contributing features (e.g., from SHAP) plus a concise plain-language summary of model behavior.
- `model_version`: Identifier/version of the trained model artifact(s) used.
- `dataset_version`: Identifier/version of the dataset or schema used.
- `review_status`: Analyst workflow state (`new`, `investigating`, `benign/false positive`, `confirmed`, `closed`).