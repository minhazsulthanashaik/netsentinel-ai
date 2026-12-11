from pathlib import Path

from src.models.evaluate import evaluate_classifier_rows, save_evaluation_report
from src.models.predict import predict_flow_rows
from src.models.train_classifier import (
    load_classifier_artifact,
    save_classifier_artifact,
    train_classifier_baseline,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _synthetic_train_rows() -> list[dict[str, object]]:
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
            "fwd_packets": 3.0,
            "bwd_packets": 2.0,
            "fwd_bytes": 240.0,
            "bwd_bytes": 180.0,
            "total_flow_bytes": 420.0,
            "flow_duration": 1500.0,
            "flow_packets_per_sec": 3333.0,
            "flow_bytes_per_sec": 280000.0,
            "fwd_iat_mean": 500.0,
            "bwd_iat_mean": 700.0,
            "pkt_len_mean": 84.0,
            "pkt_len_max": 120.0,
            "pkt_len_min": 60.0,
            "pkt_len_std": 24.0,
            "syn_flag_count": 2.0,
            "ack_flag_count": 2.0,
            "rst_flag_count": 0.0,
            "protocol": "TCP",
            "dst_port": 22,
            "threat_label": "BRUTE_FORCE",
        },
        {
            "fwd_packets": 150.0,
            "bwd_packets": 0.0,
            "fwd_bytes": 9600.0,
            "bwd_bytes": 0.0,
            "total_flow_bytes": 9600.0,
            "flow_duration": 50.0,
            "flow_packets_per_sec": 3000000.0,
            "flow_bytes_per_sec": 192000000.0,
            "fwd_iat_mean": 0.3,
            "bwd_iat_mean": 0.0,
            "pkt_len_mean": 64.0,
            "pkt_len_max": 64.0,
            "pkt_len_min": 64.0,
            "pkt_len_std": 0.0,
            "syn_flag_count": 100.0,
            "ack_flag_count": 0.0,
            "rst_flag_count": 20.0,
            "protocol": "TCP",
            "dst_port": 80,
            "threat_label": "DOS_DDOS",
        },
    ]


def test_train_predict_save_and_evaluate(tmp_path: Path):
    train_rows = _synthetic_train_rows()
    schema_path = REPO_ROOT / "configs/feature_schema.yaml"

    artifact = train_classifier_baseline(
        train_rows=train_rows,
        schema_path=schema_path,
        model_type="weighted_knn_baseline",
        model_version="phase2-test-v1",
    )

    expected_fwd_mean = (10.0 + 3.0 + 150.0) / 3.0
    assert abs(artifact.scaler_means["fwd_packets"] - expected_fwd_mean) < 1e-5

    artifact_file = tmp_path / "models" / "classifier_v1.json"
    save_classifier_artifact(artifact, artifact_file)
    loaded = load_classifier_artifact(artifact_file)

    preds = predict_flow_rows(train_rows, loaded)
    assert len(preds) == 3
    for p in preds:
        assert p.predicted_class in loaded.classes
        assert 0.0 <= p.class_confidence <= 1.0
        assert abs(sum(p.class_probabilities.values()) - 1.0) < 1e-4

    report = evaluate_classifier_rows(train_rows, loaded, split_name="train_smoke")
    assert report.total_samples == 3
    assert 0.0 <= report.macro_f1 <= 1.0
    assert 0.0 <= report.benign_false_positive_rate <= 1.0

    report_file = tmp_path / "reports" / "eval_v1.json"
    save_evaluation_report(report, report_file)
    assert report_file.exists()


def test_majority_and_rule_baselines():
    train_rows = _synthetic_train_rows()
    schema_path = REPO_ROOT / "configs/feature_schema.yaml"

    maj_art = train_classifier_baseline(
        train_rows=train_rows,
        schema_path=schema_path,
        model_type="majority_class",
    )
    maj_preds = predict_flow_rows(train_rows, maj_art)
    assert len({p.predicted_class for p in maj_preds}) == 1

    rule_art = train_classifier_baseline(
        train_rows=train_rows,
        schema_path=schema_path,
        model_type="rule_baseline",
    )
    rule_preds = predict_flow_rows(train_rows, rule_art)
    assert rule_preds[1].predicted_class == "BRUTE_FORCE"
    assert rule_preds[2].predicted_class == "DOS_DDOS"