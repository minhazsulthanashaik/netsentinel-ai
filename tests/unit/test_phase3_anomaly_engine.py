from pathlib import Path

from src.models.anomaly_scoring import (
    evaluate_anomaly_holdout,
    save_anomaly_report,
    score_flow_anomalies,
    select_validation_threshold,
)
from src.models.train_anomaly import (
    load_anomaly_artifact,
    save_anomaly_artifact,
    train_anomaly_detector,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _baseline_normal_rows() -> list[dict[str, object]]:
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
            "dst_port": 443,
            "threat_label": "BENIGN",
        },
        {
            "fwd_packets": 12.0,
            "bwd_packets": 9.0,
            "fwd_bytes": 1350.0,
            "bwd_bytes": 950.0,
            "total_flow_bytes": 2300.0,
            "flow_duration": 52000.0,
            "flow_packets_per_sec": 403.0,
            "flow_bytes_per_sec": 44200.0,
            "fwd_iat_mean": 5200.0,
            "bwd_iat_mean": 5800.0,
            "pkt_len_mean": 109.5,
            "pkt_len_max": 480.0,
            "pkt_len_min": 40.0,
            "pkt_len_std": 90.0,
            "syn_flag_count": 1.0,
            "ack_flag_count": 9.0,
            "rst_flag_count": 0.0,
            "dst_port": 443,
            "threat_label": "BENIGN",
        },
        {
            "fwd_packets": 9.0,
            "bwd_packets": 7.0,
            "fwd_bytes": 1100.0,
            "bwd_bytes": 800.0,
            "total_flow_bytes": 1900.0,
            "flow_duration": 48000.0,
            "flow_packets_per_sec": 333.0,
            "flow_bytes_per_sec": 39500.0,
            "fwd_iat_mean": 5700.0,
            "bwd_iat_mean": 6200.0,
            "pkt_len_mean": 118.7,
            "pkt_len_max": 520.0,
            "pkt_len_min": 40.0,
            "pkt_len_std": 98.0,
            "syn_flag_count": 1.0,
            "ack_flag_count": 7.0,
            "rst_flag_count": 0.0,
            "dst_port": 443,
            "threat_label": "BENIGN",
        },
    ]


def test_anomaly_train_score_threshold_and_evaluate(tmp_path: Path):
    train_rows = _baseline_normal_rows()
    schema_path = REPO_ROOT / "configs/feature_schema.yaml"
    thresholds_path = REPO_ROOT / "configs/thresholds.yaml"

    artifact = train_anomaly_detector(
        train_rows=train_rows,
        schema_path=schema_path,
        thresholds_path=thresholds_path,
        model_version="phase3-test-v1",
        threshold_override=0.50,
    )

    art_path = tmp_path / "models" / "anomaly_v1.json"
    save_anomaly_artifact(artifact, art_path)
    loaded = load_anomaly_artifact(art_path)

    outlier_row = {
        "fwd_packets": 5000.0,
        "bwd_packets": 0.0,
        "fwd_bytes": 320000.0,
        "bwd_bytes": 0.0,
        "total_flow_bytes": 320000.0,
        "flow_duration": 10.0,
        "flow_packets_per_sec": 500000.0,
        "flow_bytes_per_sec": 32000000.0,
        "fwd_iat_mean": 0.01,
        "bwd_iat_mean": 0.0,
        "pkt_len_mean": 64.0,
        "pkt_len_max": 64.0,
        "pkt_len_min": 64.0,
        "pkt_len_std": 0.0,
        "syn_flag_count": 4500.0,
        "ack_flag_count": 0.0,
        "rst_flag_count": 200.0,
        "dst_port": 80,
        "threat_label": "DOS_DDOS",
    }

    eval_rows = [train_rows[0], outlier_row]
    preds = score_flow_anomalies(eval_rows, loaded)
    assert len(preds) == 2
    assert 0.0 <= preds[0].anomaly_score < 1.0
    assert 0.0 <= preds[1].anomaly_score < 1.0
    assert preds[1].anomaly_score > preds[0].anomaly_score
    assert preds[1].anomaly_flag is True

    chosen_t = select_validation_threshold(eval_rows, loaded, max_alert_rate=0.60)
    assert 0.0 <= chosen_t <= 1.0

    report = evaluate_anomaly_holdout(eval_rows, loaded, split_name="holdout_smoke")
    assert report.total_samples == 2
    assert 0.0 <= report.alert_rate <= 1.0
    assert 0.0 <= report.precision_on_non_benign <= 1.0
    assert 0.0 <= report.recall_on_non_benign <= 1.0

    report_path = tmp_path / "reports" / "anomaly_eval.json"
    save_anomaly_report(report, report_path)
    assert report_path.exists()