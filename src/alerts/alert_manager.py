from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid

from src.alerts.severity_policy import determine_severity, load_thresholds_config
from src.explainability.shap_explainer import FlowExplanation, explain_flow_row
from src.models.anomaly_scoring import AnomalyPrediction
from src.models.predict import ClassificationPrediction
from src.models.train_classifier import TrainedClassifierArtifact


ALLOWED_REVIEW_STATUSES = (
    "new",
    "investigating",
    "benign/false positive",
    "confirmed",
    "closed",
)


@dataclass
class AlertRecord:
    alert_id: str
    created_at: str
    flow_reference: str
    predicted_class: str
    class_confidence: float
    anomaly_score: float
    anomaly_flag: bool
    severity: str
    explanation: dict[str, Any]
    model_version: str
    dataset_version: str
    review_status: str = "new"
    status_history: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "created_at": self.created_at,
            "flow_reference": self.flow_reference,
            "predicted_class": self.predicted_class,
            "class_confidence": self.class_confidence,
            "anomaly_score": self.anomaly_score,
            "anomaly_flag": self.anomaly_flag,
            "severity": self.severity,
            "explanation": self.explanation,
            "model_version": self.model_version,
            "dataset_version": self.dataset_version,
            "review_status": self.review_status,
            "status_history": list(self.status_history),
        }


def build_alert_record(
    flow_row: dict[str, Any],
    classification: ClassificationPrediction,
    anomaly: AnomalyPrediction,
    classifier_artifact: TrainedClassifierArtifact,
    dataset_version: str = "v0.1.0-phase1",
    flow_reference: str | None = None,
    thresholds_cfg: dict[str, Any] | None = None,
    repeated_source_count: int = 1,
    top_k_features: int = 5,
) -> AlertRecord:
    """Build a traceable alert record combining classification, anomaly, and explanation."""
    cfg = thresholds_cfg if thresholds_cfg is not None else load_thresholds_config()
    lifecycle_cfg = cfg.get("alert_lifecycle", {})
    initial_status = str(lifecycle_cfg.get("initial_status", "new"))
    if initial_status not in ALLOWED_REVIEW_STATUSES:
        initial_status = "new"

    now_iso = datetime.now(timezone.utc).isoformat()
    ref = flow_reference or str(flow_row.get("flow_reference") or f"flow-{uuid.uuid4().hex[:12]}")

    explanation_obj: FlowExplanation = explain_flow_row(
        row=flow_row,
        artifact=classifier_artifact,
        predicted_class=classification.predicted_class,
        anomaly_score=anomaly.anomaly_score,
        top_k=top_k_features,
    )

    severity = determine_severity(
        predicted_class=classification.predicted_class,
        class_confidence=classification.class_confidence,
        anomaly_score=anomaly.anomaly_score,
        anomaly_flag=anomaly.anomaly_flag,
        thresholds_cfg=cfg,
        repeated_source_count=repeated_source_count,
    )

    combined_version = f"{classification.model_version}+{anomaly.model_version}"

    return AlertRecord(
        alert_id=f"alrt-{uuid.uuid4().hex[:12]}",
        created_at=now_iso,
        flow_reference=ref,
        predicted_class=classification.predicted_class,
        class_confidence=classification.class_confidence,
        anomaly_score=anomaly.anomaly_score,
        anomaly_flag=anomaly.anomaly_flag,
        severity=severity,
        explanation=explanation_obj.to_dict(),
        model_version=combined_version,
        dataset_version=dataset_version,
        review_status=initial_status,
        status_history=[{"status": initial_status, "changed_at": now_iso}],
    )


def transition_alert_status(alert: AlertRecord, new_status: str) -> AlertRecord:
    """Update an alert's analyst review status after validating against allowed states."""
    status_clean = str(new_status).strip()
    if status_clean not in ALLOWED_REVIEW_STATUSES:
        raise ValueError(
            f"Invalid review_status '{status_clean}'. "
            f"Allowed values: {list(ALLOWED_REVIEW_STATUSES)}"
        )

    changed_at = datetime.now(timezone.utc).isoformat()
    alert.review_status = status_clean
    alert.status_history.append({"status": status_clean, "changed_at": changed_at})
    return alert