from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from src.models.predict import predict_flow_rows
from src.models.train_classifier import TrainedClassifierArtifact


@dataclass
class ClassificationEvaluationReport:
    model_version: str
    model_type: str
    split_name: str
    total_samples: int
    macro_f1: float
    benign_false_positive_rate: float
    per_class_metrics: dict[str, dict[str, float]]
    confusion_matrix: dict[str, dict[str, int]]
    evaluated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "model_type": self.model_type,
            "split_name": self.split_name,
            "total_samples": self.total_samples,
            "macro_f1": self.macro_f1,
            "benign_false_positive_rate": self.benign_false_positive_rate,
            "per_class_metrics": self.per_class_metrics,
            "confusion_matrix": self.confusion_matrix,
            "evaluated_at": self.evaluated_at,
        }


def evaluate_classifier_rows(
    rows: list[dict[str, Any]],
    artifact: TrainedClassifierArtifact,
    label_col: str = "threat_label",
    split_name: str = "validation",
) -> ClassificationEvaluationReport:
    """Evaluate predictions with macro-F1, per-class precision/recall, and confusion matrix."""
    if not rows:
        raise ValueError("Cannot evaluate classifier on empty rows.")

    y_true = [str(r.get(label_col, "UNKNOWN")).strip() or "UNKNOWN" for r in rows]
    preds = [p.predicted_class for p in predict_flow_rows(rows, artifact)]

    labels = sorted(set(y_true) | set(preds) | set(artifact.classes))
    cm: dict[str, dict[str, int]] = {actual: {pred: 0 for pred in labels} for actual in labels}

    for actual, pred in zip(y_true, preds):
        cm[actual][pred] += 1

    per_class: dict[str, dict[str, float]] = {}
    f1_scores: list[float] = []

    for lbl in labels:
        tp = cm[lbl][lbl]
        fp = sum(cm[other][lbl] for other in labels if other != lbl)
        fn = sum(cm[lbl][other] for other in labels if other != lbl)

        precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        per_class[lbl] = {
            "precision": round(precision, 6),
            "recall": round(recall, 6),
            "f1": round(f1, 6),
            "support": float(tp + fn),
        }
        f1_scores.append(f1)

    macro_f1 = round(sum(f1_scores) / max(len(f1_scores), 1), 6)

    benign_total = sum(cm.get("BENIGN", {}).values())
    benign_fp = sum(
        count for pred_lbl, count in cm.get("BENIGN", {}).items() if pred_lbl != "BENIGN"
    )
    benign_fpr = round((benign_fp / benign_total), 6) if benign_total > 0 else 0.0

    return ClassificationEvaluationReport(
        model_version=artifact.model_version,
        model_type=artifact.model_type,
        split_name=split_name,
        total_samples=len(rows),
        macro_f1=macro_f1,
        benign_false_positive_rate=benign_fpr,
        per_class_metrics=per_class,
        confusion_matrix=cm,
        evaluated_at=datetime.now(timezone.utc).isoformat(),
    )


def save_evaluation_report(report: ClassificationEvaluationReport, output_path: str | Path) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return dest