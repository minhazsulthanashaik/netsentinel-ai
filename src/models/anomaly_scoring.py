from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from src.models.train_anomaly import (
    AnomalyDetectorArtifact,
    _raw_outlier_distance,
    transform_anomaly_row,
)


@dataclass(frozen=True)
class AnomalyPrediction:
    anomaly_score: float
    anomaly_flag: bool
    threshold_used: float
    model_version: str
    signal_note: str = "unsupervised_deviation_proxy_not_confirmed_attack"


@dataclass
class AnomalyEvaluationReport:
    model_version: str
    split_name: str
    total_samples: int
    threshold: float
    flagged_count: int
    alert_rate: float
    precision_on_non_benign: float
    recall_on_non_benign: float
    benign_flag_rate: float
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "split_name": self.split_name,
            "total_samples": self.total_samples,
            "threshold": self.threshold,
            "flagged_count": self.flagged_count,
            "alert_rate": self.alert_rate,
            "precision_on_non_benign": self.precision_on_non_benign,
            "recall_on_non_benign": self.recall_on_non_benign,
            "benign_flag_rate": self.benign_flag_rate,
            "evaluated_at": self.evaluated_at,
        }


def score_flow_anomalies(
    rows: list[dict[str, Any]],
    artifact: AnomalyDetectorArtifact,
    threshold: float | None = None,
) -> list[AnomalyPrediction]:
    """Score flow rows for unsupervised deviation without using class labels."""
    if not rows:
        return []

    active_threshold = float(threshold) if threshold is not None else artifact.threshold
    results: list[AnomalyPrediction] = []

    for row in rows:
        vec = transform_anomaly_row(row, artifact)
        score = _raw_outlier_distance(vec, artifact)
        flag = score >= active_threshold
        results.append(
            AnomalyPrediction(
                anomaly_score=score,
                anomaly_flag=flag,
                threshold_used=active_threshold,
                model_version=artifact.model_version,
            )
        )

    return results


def select_validation_threshold(
    val_rows: list[dict[str, Any]],
    artifact: AnomalyDetectorArtifact,
    max_alert_rate: float | None = None,
    candidate_thresholds: list[float] | None = None,
) -> float:
    """Choose a threshold on validation data respecting operational alert-rate bounds."""
    if not val_rows:
        return artifact.threshold

    rate_cap = float(max_alert_rate) if max_alert_rate is not None else artifact.target_max_alert_rate
    scores = [_raw_outlier_distance(transform_anomaly_row(r, artifact), artifact) for r in val_rows]

    candidates = (
        sorted({float(t) for t in candidate_thresholds})
        if candidate_thresholds
        else [round(0.05 * i, 2) for i in range(1, 20)]
    )

    n = len(scores)
    feasible: list[tuple[float, float]] = []
    for t in candidates:
        flagged = sum(1 for s in scores if s >= t)
        rate = flagged / n
        if rate <= rate_cap:
            feasible.append((t, rate))

    if feasible:
        # Pick the lowest threshold whose alert rate stays within the target cap
        feasible.sort(key=lambda item: (item[0], item[1]))
        return feasible[0][0]

    # Fallback if even highest candidate exceeds cap: pick threshold giving lowest alert rate
    best_t = max(candidates)
    return best_t


def evaluate_anomaly_holdout(
    rows: list[dict[str, Any]],
    artifact: AnomalyDetectorArtifact,
    label_col: str = "threat_label",
    split_name: str = "test",
    threshold: float | None = None,
) -> AnomalyEvaluationReport:
    """Evaluate anomaly alert rate and non-benign deviation alignment on a labelled holdout split."""
    if not rows:
        raise ValueError("Cannot evaluate anomaly detector on empty rows.")

    active_threshold = float(threshold) if threshold is not None else artifact.threshold
    preds = score_flow_anomalies(rows, artifact, threshold=active_threshold)
    flags = [p.anomaly_flag for p in preds]
    labels = [str(r.get(label_col, "UNKNOWN")).strip() or "UNKNOWN" for r in rows]

    total = len(rows)
    flagged_count = sum(1 for f in flags if f)
    alert_rate = round(flagged_count / total, 6)

    tp_non_benign = sum(1 for f, lbl in zip(flags, labels) if f and lbl != "BENIGN")
    total_non_benign = sum(1 for lbl in labels if lbl != "BENIGN")

    benign_total = sum(1 for lbl in labels if lbl == "BENIGN")
    benign_flagged = sum(1 for f, lbl in zip(flags, labels) if f and lbl == "BENIGN")

    precision = round(tp_non_benign / flagged_count, 6) if flagged_count > 0 else 0.0
    recall = round(tp_non_benign / total_non_benign, 6) if total_non_benign > 0 else 0.0
    benign_flag_rate = round(benign_flagged / benign_total, 6) if benign_total > 0 else 0.0

    return AnomalyEvaluationReport(
        model_version=artifact.model_version,
        split_name=split_name,
        total_samples=total,
        threshold=active_threshold,
        flagged_count=flagged_count,
        alert_rate=alert_rate,
        precision_on_non_benign=precision,
        recall_on_non_benign=recall,
        benign_flag_rate=benign_flag_rate,
        evaluated_at=datetime.now(timezone.utc).isoformat(),
    )


def save_anomaly_report(report: AnomalyEvaluationReport, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return dest