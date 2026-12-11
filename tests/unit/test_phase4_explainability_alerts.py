from pathlib import Path
import pytest

from src.alerts.alert_manager import build_alert_record, transition_alert_status
from src.alerts.severity_policy import determine_severity
from src.explainability.shap_explainer import explain_flow_row
from src.models.anomaly_scoring import AnomalyPrediction
from src.models.predict import ClassificationPrediction
from src.models.train_classifier import train_classifier_baseline

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sample_rows() -> list[dict[str, object]]:
    return [
        {
            "fwd_packets": 10.0,
            "bwd_packets": 8.0,
            "fwd_bytes": 1200.0,
            "bwd_bytes": 900.0,
            "total_flow_bytes": 2100.0,
            "flow_duration": 50000.0,
            "flow_packets_per_sec": 360.0,
            "flow_bytes_per_sec": 42000.0,
            "fwd_iat_mean": 5500.0,
            "bwd_iat_mean": 6000.0,
            "pkt_len_mean": 110.5,
            "pkt_len_max": 500.0,
            "pkt_len_min": 40.0,
            "pkt_len_std": 95.2,
            "syn_flag_count": 1.0,
            "ack_flag_count": 8.0,
            "rst_flag_count": 0.0,
            "protocol": "TCP",
            "dst_port": 443,
            "threat_label": "BENIGN",
        },
        {
            "fwd_packets": 250.0,
            "bwd_packets": 0.0,
            "fwd_bytes": 16000.0,
            "bwd_bytes": 0.0,
            "total_flow_bytes": 16000.0,
            "flow_duration": 20.0,
            "flow_packets_per_sec": 12500000.0,
            "flow_bytes_per_sec": 800000000.0,
            "fwd_iat_mean": 0.08,
            "bwd_iat_mean": 0.0,
            "pkt_len_mean": 64.0,
            "pkt_len_max": 64.0,
            "pkt_len_min": 64.0,
            "pkt_len_std": 0.0,
            "syn_flag_count": 200.0,
            "ack_flag_count": 0.0,
            "rst_flag_count": 40.0,
            "protocol": "TCP",
            "dst_port": 80,
            "threat_label": "DOS_DDOS",
        },
    ]


def test_explanation_and_severity_rules():
    rows = _sample_rows()
    artifact = train_classifier_baseline(
        train_rows=rows,
        schema_path=REPO_ROOT / "configs/feature_schema.yaml",
        model_type="weighted_knn_baseline",
        model_version="clf-v1",
    )

    exp = explain_flow_row(
        row=rows[1],
        artifact=artifact,
        predicted_class="DOS_DDOS",
        anomaly_score=0.92,
        top_k=4,
    )
    assert len(exp.top_features) == 4
    assert exp.top_features[0].contribution_score >= exp.top_features[-1].contribution_score
    assert "DOS_DDOS" in exp.summary
    assert "not causal proof" in exp.disclaimer.lower()

    assert (
        determine_severity(
            predicted_class="BENIGN",
            class_confidence=0.40,
            anomaly_score=0.10,
            anomaly_flag=False,
        )
        == "informational"
    )
    assert (
        determine_severity(
            predicted_class="DOS_DDOS",
            class_confidence=0.90,
            anomaly_score=0.90,
            anomaly_flag=True,
        )
        == "high"
    )


def test_alert_creation_and_status_lifecycle():
    rows = _sample_rows()
    artifact = train_classifier_baseline(
        train_rows=rows,
        schema_path=REPO_ROOT / "configs/feature_schema.yaml",
        model_type="weighted_knn_baseline",
        model_version="clf-v1",
    )

    cls_pred = ClassificationPrediction(
        predicted_class="DOS_DDOS",
        class_confidence=0.88,
        class_probabilities={"BENIGN": 0.12, "DOS_DDOS": 0.88},
        model_version="clf-v1",
    )
    anom_pred = AnomalyPrediction(
        anomaly_score=0.89,
        anomaly_flag=True,
        threshold_used=0.65,
        model_version="anom-v1",
    )

    alert = build_alert_record(
        flow_row=rows[1],
        classification=cls_pred,
        anomaly=anom_pred,
        classifier_artifact=artifact,
        dataset_version="ds-v0.1",
        flow_reference="flow-001",
    )

    payload = alert.to_dict()
    required_keys = {
        "alert_id",
        "created_at",
        "flow_reference",
        "predicted_class",
        "class_confidence",
        "anomaly_score",
        "anomaly_flag",
        "severity",
        "explanation",
        "model_version",
        "dataset_version",
        "review_status",
    }
    assert required_keys.issubset(payload.keys())
    assert alert.review_status == "new"

    transition_alert_status(alert, "investigating")
    assert alert.review_status == "investigating"
    assert len(alert.status_history) == 2

    with pytest.raises(ValueError):
        transition_alert_status(alert, "invalid_status")