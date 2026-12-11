<!-- docs/model_card.md -->
# NetSentinel AI — Model Card (Phase 7)

## 1. Intended Use & Scope
- **Intended Use**: Defensive network flow triage, anomaly deviation scoring, and explainable alert review for analysts, lab operators, and security learners.
- **Out of Scope**: Automated traffic blocking, replacing an enterprise IDS/SIEM, or treating anomaly scores/SHAP-style feature attributions as confirmed attack verdicts or causal proof.

## 2. Models & Training Discipline
- **Supervised Path**: Baseline modes (`majority_class`, `rule_baseline`, `weighted_knn_baseline`) trained on canonical flow features with class-imbalance weights and train-only imputation/scaling.
- **Unsupervised Path**: Distance/isolation-style outlier scorer (`knn_isolation_baseline`) evaluated against operational alert-rate bounds on validation data and checked on labelled holdout splits as a deviation proxy.
- **Drift Monitoring**: `check_feature_drift` monitors shifts between observed flow feature means and training baseline distributions.

## 3. Known Limitations & Reporting Rules
- Always report measured metrics (macro-F1, per-class precision/recall, confusion matrix, benign false-positive rate, and anomaly alert rate) from reproducible splits rather than fixed accuracy promises.
- Performance on public flow benchmarks (such as CIC-IDS2017, UNSW-NB15, or TON_IoT) may not transfer directly to production networks, encrypted traffic, or novel attack techniques.