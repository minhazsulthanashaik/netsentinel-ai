# Data Card & Data Strategy (Phase 0)

## 1. Candidate Datasets
- **Primary Benchmark (`CIC-IDS2017`)**: Flow-based dataset containing benign traffic and multiple attack scenarios; selected as the primary starting point for supervised multi-class classification and baseline evaluation.
- **Secondary Comparison (`UNSW-NB15`)**: Labelled network dataset used for independent validation or cross-dataset comparison, accounting for schema and feature definition differences.
- **Optional Extension (`TON_IoT`)**: Telemetry and IoT-related network dataset for evaluating IoT-oriented traffic behavior once core pipelines are established.

## 2. Licensing & Terms Check
Before redistributing, publishing, or using any dataset beyond local experimentation, verify the official dataset license, citation requirements, and terms of use from its source repository. Raw datasets and PCAPs remain excluded from Git via `.gitignore`.

## 3. Split & Preprocessing Rules
- **Anti-Leakage Splits**: Prefer time-based, host-based, or capture-based splits where dataset metadata allows; avoid naive random splitting when near-duplicate flows or capture sessions could leak across train, validation, and test partitions.
- **Train-Only Fitting**: Fit imputers, encoders, scalers, and anomaly baselines strictly on the training partition, then apply fitted transformers to validation and test partitions. Never resample the test set.
- **Validation & Thresholding**: Tune model hyperparameters and anomaly/severity thresholds on validation data and operational alert-rate trade-offs—not on the test set.

## 4. Data Quality Checks (Phase 1 Target)
- Schema validation against `configs/feature_schema.yaml`
- Duplicate row detection and handling
- Missing value rate inspection and handling
- Impossible or out-of-range value checks (e.g., negative byte/packet counts or durations)
- Class imbalance reporting and feature drift checks