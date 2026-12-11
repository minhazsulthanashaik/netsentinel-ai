from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from typing import Any
import yaml

from src.features.schema_mapper import get_canonical_feature_specs, load_feature_schema


@dataclass
class TrainedClassifierArtifact:
    model_version: str
    model_type: str
    feature_names: list[str]
    numeric_features: list[str]
    categorical_features: list[str]
    classes: list[str]
    imputation_medians: dict[str, float]
    imputation_modes: dict[str, str]
    scaler_means: dict[str, float]
    scaler_stds: dict[str, float]
    class_weights: dict[str, float]
    training_samples: list[dict[str, Any]]
    rule_port_map: dict[int, str]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "model_type": self.model_type,
            "feature_names": self.feature_names,
            "numeric_features": self.numeric_features,
            "categorical_features": self.categorical_features,
            "classes": self.classes,
            "imputation_medians": self.imputation_medians,
            "imputation_modes": self.imputation_modes,
            "scaler_means": self.scaler_means,
            "scaler_stds": self.scaler_stds,
            "class_weights": self.class_weights,
            "training_samples": self.training_samples,
            "rule_port_map": {str(k): v for k, v in self.rule_port_map.items()},
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> TrainedClassifierArtifact:
        raw_ports = payload.get("rule_port_map", {})
        port_map = {int(k): str(v) for k, v in raw_ports.items()}
        return cls(
            model_version=str(payload["model_version"]),
            model_type=str(payload["model_type"]),
            feature_names=list(payload["feature_names"]),
            numeric_features=list(payload["numeric_features"]),
            categorical_features=list(payload["categorical_features"]),
            classes=list(payload["classes"]),
            imputation_medians={k: float(v) for k, v in payload["imputation_medians"].items()},
            imputation_modes={k: str(v) for k, v in payload["imputation_modes"].items()},
            scaler_means={k: float(v) for k, v in payload["scaler_means"].items()},
            scaler_stds={k: float(v) for k, v in payload["scaler_stds"].items()},
            class_weights={k: float(v) for k, v in payload["class_weights"].items()},
            training_samples=list(payload.get("training_samples", [])),
            rule_port_map=port_map,
            created_at=str(payload["created_at"]),
        )


def load_jsonl_rows(path: str | Path) -> list[dict[str, Any]]:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Split file not found: {file_path}")
    rows: list[dict[str, Any]] = []
    with file_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _compute_median(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    mid = len(s) // 2
    if len(s) % 2 == 1:
        return float(s[mid])
    return float((s[mid - 1] + s[mid]) / 2.0)


def _compute_mode(values: list[str], fallback: str = "OTHER") -> str:
    if not values:
        return fallback
    counts = Counter(values)
    # Deterministic tie-break by class/value name
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def _compute_class_weights(labels: list[str]) -> dict[str, float]:
    total = len(labels)
    counts = Counter(labels)
    n_classes = max(len(counts), 1)
    weights: dict[str, float] = {}
    for cls_name, cnt in counts.items():
        weights[cls_name] = round(total / (n_classes * max(cnt, 1)), 6)
    return weights


def transform_row_features(
    row: dict[str, Any],
    artifact: TrainedClassifierArtifact,
) -> list[float]:
    """Transform a single raw/canonical flow row into scaled numeric vector using train-fitted stats."""
    vector: list[float] = []

    for col in artifact.numeric_features:
        raw_val = row.get(col)
        val: float
        if raw_val is None or raw_val == "":
            val = artifact.imputation_medians.get(col, 0.0)
        else:
            try:
                num = float(raw_val)
                val = artifact.imputation_medians.get(col, 0.0) if (math.isnan(num) or math.isinf(num)) else num
            except (ValueError, TypeError):
                val = artifact.imputation_medians.get(col, 0.0)

        mean = artifact.scaler_means.get(col, 0.0)
        std = artifact.scaler_stds.get(col, 1.0)
        safe_std = std if std > 1e-9 else 1.0
        vector.append((val - mean) / safe_std)

    for col in artifact.categorical_features:
        raw_val = row.get(col)
        val_str = (
            artifact.imputation_modes.get(col, "OTHER")
            if (raw_val is None or str(raw_val).strip() == "")
            else str(raw_val).strip().upper()
        )
        # Deterministic hashed numeric encoding for categorical fields
        encoded = float(sum((idx + 1) * ord(ch) for idx, ch in enumerate(val_str)) % 97) / 97.0
        vector.append(encoded)

    return vector


def train_classifier_baseline(
    train_rows: list[dict[str, Any]],
    schema_path: str | Path = "configs/feature_schema.yaml",
    model_config_path: str | Path | None = "configs/model_config.yaml",
    label_col: str = "threat_label",
    model_type: str = "weighted_knn_baseline",
    model_version: str = "phase2-baseline-v0.1.0",
) -> TrainedClassifierArtifact:
    """Fit preprocessing and a baseline classifier strictly on training rows."""
    if not train_rows:
        raise ValueError("Cannot train classifier on empty training rows.")

    schema = load_feature_schema(schema_path)
    specs = get_canonical_feature_specs(schema)

    numeric_features = [s["name"] for s in specs if s.get("dtype") in {"float64", "int64"}]
    categorical_features = [s["name"] for s in specs if s.get("dtype") not in {"float64", "int64"}]
    feature_names = numeric_features + categorical_features

    supported_types = {"majority_class", "rule_baseline", "weighted_knn_baseline"}
    if model_type not in supported_types:
        raise ValueError(
            f"Unsupported model_type '{model_type}' for Phase 2 baseline. "
            f"Choose from {sorted(supported_types)}."
        )

    if model_config_path and Path(model_config_path).exists():
        with Path(model_config_path).open("r", encoding="utf-8") as handle:
            _ = yaml.safe_load(handle)

    labels = [str(r.get(label_col, "UNKNOWN")).strip() or "UNKNOWN" for r in train_rows]
    classes = sorted(set(labels))
    class_weights = _compute_class_weights(labels)

    # Fit imputers strictly on train_rows
    imputation_medians: dict[str, float] = {}
    for col in numeric_features:
        valid_nums: list[float] = []
        for r in train_rows:
            v = r.get(col)
            if v is not None and v != "":
                try:
                    num = float(v)
                    if not (math.isnan(num) or math.isinf(num)):
                        valid_nums.append(num)
                except (ValueError, TypeError):
                    pass
        imputation_medians[col] = _compute_median(valid_nums)

    imputation_modes: dict[str, str] = {}
    for col in categorical_features:
        valid_cats = [
            str(r.get(col)).strip().upper()
            for r in train_rows
            if r.get(col) is not None and str(r.get(col)).strip() != ""
        ]
        imputation_modes[col] = _compute_mode(valid_cats, fallback="OTHER")

    # Fit scaler strictly on imputed train_rows
    imputed_matrix: list[list[float]] = []
    for r in train_rows:
        row_vec: list[float] = []
        for col in numeric_features:
            raw_v = r.get(col)
            if raw_v is None or raw_v == "":
                row_vec.append(imputation_medians[col])
            else:
                try:
                    num = float(raw_v)
                    row_vec.append(imputation_medians[col] if (math.isnan(num) or math.isinf(num)) else num)
                except (ValueError, TypeError):
                    row_vec.append(imputation_medians[col])
        imputed_matrix.append(row_vec)

    scaler_means: dict[str, float] = {}
    scaler_stds: dict[str, float] = {}
    for idx, col in enumerate(numeric_features):
        col_vals = [row_vec[idx] for row_vec in imputed_matrix]
        mean = sum(col_vals) / len(col_vals)
        variance = sum((x - mean) ** 2 for x in col_vals) / len(col_vals)
        std = math.sqrt(variance)
        scaler_means[col] = round(mean, 8)
        scaler_stds[col] = round(std if std > 1e-9 else 1.0, 8)

    draft_artifact = TrainedClassifierArtifact(
        model_version=model_version,
        model_type=model_type,
        feature_names=feature_names,
        numeric_features=numeric_features,
        categorical_features=categorical_features,
        classes=classes,
        imputation_medians=imputation_medians,
        imputation_modes=imputation_modes,
        scaler_means=scaler_means,
        scaler_stds=scaler_stds,
        class_weights=class_weights,
        training_samples=[],
        rule_port_map={22: "BRUTE_FORCE", 23: "BRUTE_FORCE", 80: "DOS_DDOS"},
        created_at=datetime.now(timezone.utc).isoformat(),
    )

    training_samples: list[dict[str, Any]] = []
    for r, lbl in zip(train_rows, labels):
        training_samples.append(
            {
                "features": transform_row_features(r, draft_artifact),
                "label": lbl,
            }
        )
    draft_artifact.training_samples = training_samples
    return draft_artifact


def save_classifier_artifact(artifact: TrainedClassifierArtifact, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(artifact.to_dict(), indent=2), encoding="utf-8")
    return dest


def load_classifier_artifact(artifact_path: str | Path) -> TrainedClassifierArtifact:
    path = Path(artifact_path)
    if not path.exists():
        raise FileNotFoundError(f"Model artifact not found: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    return TrainedClassifierArtifact.from_dict(payload)