# NetSentinel AI

Intelligent Network Security & Anomaly Detection Platform — a modular, locally deployable defensive analytics system that combines supervised threat classification, unsupervised anomaly detection, and explainable alert evidence.

## Core Capabilities (Planned Across Phases)
- **Supervised Threat Classification**: Classify known network traffic/attack categories from flow-level features (Random Forest baseline to XGBoost candidate).
- **Unsupervised Anomaly Detection**: Flag unusual flow behavior independent of attack labels (Isolation Forest baseline).
- **Explainable Alerts & Triage**: Surface top contributing features (SHAP), plain-language summaries, configurable severity bands (`informational`, `low`, `medium`, `high`), and review statuses (`new`, `investigating`, `benign/false positive`, `confirmed`, `closed`).
- **API & Dashboard**: FastAPI inference/alert service, DuckDB/PostgreSQL storage, and Streamlit + Plotly monitoring interface.

> **Scope & Safety Note**: NetSentinel AI is a defensive decision-support tool. It does not automatically block traffic. Initial development uses public datasets and authorized/isolated lab environments; never commit secrets, raw PCAPs, or sensitive data.

## Repository Structure
- `configs/`: Feature schema, threshold/severity policy, and model configuration contracts.
- `docs/`: Architecture, data card, model card, threat taxonomy, and privacy/safety documentation.
- `data/`: Local raw/processed data (gitignored) and small sample fixtures.
- `src/`: Modular ingestion, feature extraction/mapping, ETL/validation, models, explainability, alerts, API, and storage code.
- `dashboard/`: Streamlit application and pages.
- `tests/`: Unit and integration test suites.
- `artifacts/`: Local trained model artifacts and evaluation reports (gitignored).

## Modular Roadmap
- **Phase 0 (Design)**: Feature schema, dataset/threat taxonomy, repository structure, and privacy/safety plan.
- **Phase 1 (Data Foundation)**: Ingestion, validation, cleaning, EDA, and reproducible train/val/test splits.
- **Phase 2 (ML Baseline)**: Supervised baseline models, imbalance handling, evaluation report, and saved pipeline artifact.
- **Phase 3 (Anomaly Engine)**: Isolation Forest baseline, validation threshold/alert-rate analysis, and holdout comparison.
- **Phase 4 (Explainability & Alerts)**: SHAP explanations, alert schema, severity policy, and version traceability.
- **Phase 5 (API & Storage)**: FastAPI endpoints, DuckDB/PostgreSQL persistence, and contract/integration tests.
- **Phase 6 (Dashboard)**: Streamlit + Plotly views for monitoring, filtering, batch analysis, and alert review.
- **Phase 7 (Hardening)**: Logging, error handling, drift checks, documentation, and local/optional Docker demo setup.