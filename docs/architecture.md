<!-- docs/architecture.md -->
# NetSentinel AI — System Architecture (Phase 7)

## 1. End-to-End Pipeline Flow
1. **Ingestion (`src/ingestion/`)**: Loads flow CSV records (and authorized PCAPs when enabled) with normalized headers and metadata.
2. **Feature Mapping & Validation (`src/features/`, `src/pipelines/`)**: Maps raw dataset fields to `configs/feature_schema.yaml`, normalizes protocol/threat labels, checks ranges/nulls/duplicates, and produces deterministic `train` / `validation` / `test` splits plus a versioned manifest.
3. **Dual Detection (`src/models/`)**:
   - **Supervised Classifier**: Predicts traffic/threat category and class probabilities (`majority_class`, `rule_baseline`, `weighted_knn_baseline`).
   - **Unsupervised Anomaly Scorer**: Computes a deviation score and threshold flag (`knn_isolation_baseline`), kept visible alongside classification rather than conflated into a single verdict.
4. **Explainability, Severity & Alerts (`src/explainability/`, `src/alerts/`)**: Computes standardized feature contributions and plain-language summaries, applies configurable severity rules (`informational`, `low`, `medium`, `high`), and manages review statuses (`new`, `investigating`, `benign/false positive`, `confirmed`, `closed`).
5. **Serving, Storage & UI (`src/api/`, `src/storage/`, `dashboard/`)**: Handles single/batch analysis, alert filtering/updates, flow/batch analytics records, drift checks, and Streamlit/view-model views.

## 2. Operational & Safety Boundaries
- **Advisory Only**: No automated inline blocking or firewall mutation.
- **Train-Only Fitting**: Imputers, scalers, and anomaly references are fit strictly on training data; thresholds are tuned on validation data without test-set resampling.
- **Local-First & Safe**: Credentials/secrets belong in `.env` (never committed); PCAPs and raw datasets remain gitignored; live capture requires explicit authorization.