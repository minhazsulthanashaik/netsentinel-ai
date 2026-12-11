from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
from typing import Any
import yaml

from src.features.schema_mapper import get_canonical_feature_specs, load_feature_schema


@dataclass
class AnomalyDetectorArtifact:
    model_version: str
    model_type: str
    score_direction: str
    feature_names: list[str]
    numeric_features: list[str]
    imputation_medians: dict[str, float]
    scaler_means: dict[str, float]
    scaler_stds: dict[str, float]
    reference_vectors: list[list[float]]
    centroid_vector: list[float]
    train_raw_scores: list[float]
    threshold: float
    target_max_alert_rate: float
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "model_type": self.model_type,
            "score_direction": self.score_direction,
            "feature_names": self.feature_names,
            "numeric_features": self.numeric_features,
            "imputation_medians": self.imputation_medians,
            "scaler_means": self.scaler_means,
            "scaler_stds": self.scaler_stds,
            "reference_vectors": self.reference_vectors,
            "centroid_vector": self.centroid_vector,
            "train_raw_scores": self.train_raw_scores,
            "threshold": self.threshold,
            "target_max_alert_rate": self.target_max_alert_rate,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> AnomalyDetectorArtifact:
        return cls(
            model_version=str(payload["model_version"]),
            model_type=str(payload["model_type"]),
            score_direction=str(payload.get("score_direction", "higher_is_more_anomalous")),
            feature_names=list(payload["feature_names"]),
            numeric_features=list(payload["numeric_features"]),
            imputation_medians={k: float(v) for k, v in payload["imputation_medians"].items()},
            scaler_means={k: float(v) for k, v in payload["scaler_means"].items()},
            scaler_stds={k: float(v) for k, v in payload["scaler_stds"].items()},
            reference_vectors=[
                [float(x) for x in vec] for vec in payload.get("reference_vectors", [])
            ],
            centroid_vector=[float(x) for x in payload.get("centroid_vector", [])],
            train_raw_scores=[float(x) for x in payload.get("train_raw_scores", [])],
            threshold=float(payload.get("threshold", 0.65)),
            target_max_alert_rate=float(payload.get("target_max_alert_rate", 0.05)),
            created_at=str(payload["created_at"]),
        )


def _compute_median(values: list[float]) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    mid = len(s) // 2
    if len(s) % 2 == 1:
        return float(s[mid])
    return float((s[mid - 1] + s[mid]) / 2.0)


def transform_anomaly_row(
    row: dict[str, Any],
    artifact: AnomalyDetectorArtifact,
) -> list[float]:
    """Transform a single flow row into a train-standardized numeric feature vector."""
    vec: list[float] = []
    for col in artifact.numeric_features:
        raw_val = row.get(col)
        if raw_val is None or raw_val == "":
            val = artifact.imputation_medians.get(col, 0.0)
        else:
            try:
                num = float(raw_val)
                val = (
                    artifact.imputation_medians.get(col, 0.0)
                    if (math.isnan(num) or math.isinf(num))
                    else num
                )
            except (ValueError, TypeError):
                val = artifact.imputation_medians.get(col, 0.0)

        mean = artifact.scaler_means.get(col, 0.0)
        std = artifact.scaler_stds.get(col, 1.0)
        safe_std = std if std > 1e-9 else 1.0
        vec.append((val - mean) / safe_std)
    return vec


def _distance(a: list[float], b: list[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _raw_outlier_distance(vec: list[float], artifact: AnomalyDetectorArtifact) -> float:
    """Compute a normalized [0.0, 1.0) deviation score from reference training vectors."""
    if not artifact.reference_vectors or not vec:
        return 0.0

    dists = sorted(_distance(vec, ref) for ref in artifact.reference_vectors)
    k = min(3, len(dists))
    knn_mean_dist = sum(dists[:k]) / k
    centroid_dist = _distance(vec, artifact.centroid_vector) if artifact.centroid_vector else knn_mean_dist
    combined = 0.7 * knn_mean_dist + 0.3 * centroid_dist

    # Smooth bounded score in [0.0, 1.0): 0 when identical to reference, approaches 1 as distance grows
    return round(combined / (1.0 + combined), 6)


def train_anomaly_detector(
    train_rows: list[dict[str, Any]],
    schema_path: str | Path = "configs/feature_schema.yaml",
    thresholds_path: str | Path | None = "configs/thresholds.yaml",
    model_type: str = "knn_isolation_baseline",
    model_version: str = "phase3-anomaly-v0.1.0",
    threshold_override: float | None = None,
) -> AnomalyDetectorArtifact:
    """Fit an unsupervised anomaly baseline strictly on training flow rows."""
    if not train_rows:
        raise ValueError("Cannot train anomaly detector on empty training rows.")

    supported_types = {"knn_isolation_baseline"}
    if model_type not in supported_types:
        raise ValueError(
            f"Unsupported anomaly model_type '{model_type}'. "
            f"Choose from {sorted(supported_types)}."
        )

    schema = load_feature_schema(schema_path)
    specs = get_canonical_feature_specs(schema)
    numeric_features = [s["name"] for s in specs if s.get("dtype") in {"float64", "int64"}]

    default_threshold = 0.65
    target_max_alert_rate = 0.05
    score_direction = "higher_is_more_anomalous"

    if thresholds_path and Path(thresholds_path).exists():
        with Path(thresholds_path).open("r", encoding="utf-8") as handle:
            cfg = yaml.safe_load(handle) or {}
        anom_cfg = cfg.get("anomaly_detection", {})
        default_threshold = float(anom_cfg.get("illustrative_score_threshold", default_threshold))
        target_max_alert_rate = float(anom_cfg.get("target_max_alert_rate", target_max_alert_rate))
        score_direction = str(anom_cfg.get("score_direction", score_direction))

    threshold = float(threshold_override) if threshold_override is not None else default_threshold

    # 1. Fit medians strictly on train_rows
    imputation_medians: dict[str, float] = {}
    for col in numeric_features:
        valid_nums: list[float] = []
        for r in train_rows:
            raw_v = r.get(col)
            if raw_v is not None and raw_v != "":
                try:
                    num = float(raw_v)
                    if not (math.isnan(num) or math.isinf(num)):
                        valid_nums.append(num)
                except (ValueError, TypeError):
                    pass
        imputation_medians[col] = _compute_median(valid_nums)

    # 2. Fit mean/std strictly on imputed train_rows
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
                    row_vec.append(
                        imputation_medians[col] if (math.isnan(num) or math.isinf(num)) else num
                    )
                except (ValueError, TypeError):
                    row_vec.append(imputation_medians[col])
        imputed_matrix.append(row_vec)

    scaler_means: dict[str, float] = {}
    scaler_stds: dict[str, float] = {}
    n_cols = len(numeric_features)
    n_rows = len(imputed_matrix)

    for idx, col in enumerate(numeric_features):
        col_vals = [row_vec[idx] for row_vec in imputed_matrix]
        mean = sum(col_vals) / n_rows
        variance = sum((x - mean) ** 2 for x in col_vals) / n_rows
        std = math.sqrt(variance)
        scaler_means[col] = round(mean, 8)
        scaler_stds[col] = round(std if std > 1e-9 else 1.0, 8)

    scaled_refs: list[list[float]] = []
    for row_vec in imputed_matrix:
        scaled_vec = [
            (row_vec[i] - scaler_means[col]) / scaler_stds[col]
            for i, col in enumerate(numeric_features)
        ]
        scaled_refs.append(scaled_vec)

    centroid = [
        sum(vec[i] for vec in scaled_refs) / n_rows for i in range(n_cols)
    ]

    artifact = AnomalyDetectorArtifact(
        model_version=model_version,
        model_type=model_type,
        score_direction=score_direction,
        feature_names=list(numeric_features),
        numeric_features=numeric_features,
        imputation_medians=imputation_medians,
        scaler_means=scaler_means,
        scaler_stds=scaler_stds,
        reference_vectors=scaled_refs,
        centroid_vector=centroid,
        train_raw_scores=[],
        threshold=threshold,
        target_max_alert_rate=target_max_alert_rate,
        created_at=datetime.now(timezone.utc).isoformat(),
    )

    artifact.train_raw_scores = [_raw_outlier_distance(vec, artifact) for vec in scaled_refs]
    return artifact


def save_anomaly_artifact(artifact: AnomalyDetectorArtifact, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(artifact.to_dict(), indent=2), encoding="utf-8")
    return dest


def load_anomaly_artifact(artifact_path: str | Path) -> AnomalyDetectorArtifact:
    path = Path(artifact_path)
    if not path.exists():
        raise FileNotFoundError(f"Anomaly artifact not found: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    return AnomalyDetectorArtifact.from_dict(payload)