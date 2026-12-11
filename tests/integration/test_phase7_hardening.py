from pathlib import Path

from dashboard.view_models import build_model_performance_view, build_overview_view
from src.api.main import NetSentinelApp
from src.models.train_anomaly import train_anomaly_detector
from src.models.train_classifier import train_classifier_baseline
from src.pipelines.etl import run_phase1_etl
from src.pipelines.hardening import check_feature_drift, get_logger, log_structured_event

REPO_ROOT = Path(__file__).resolve().parents[2]


def _raw_flows() -> list[dict[str, object]]:
    return [
        {
            " Total Fwd Packets ": 10,
            "Total Backward Packets": 8,
            "Total Length of Fwd Packets": 1200.0,
            "Total Length of Bwd Packets": 900.0,
            "Flow Duration": 50000.0,
            "Flow Packets/s": 360.0,
            "Flow Bytes/s": 42000.0,
            "Fwd IAT Mean": 5500.0,
            "Bwd IAT Mean": 6000.0,
            "Packet Length Mean": 110.5,
            "Max Packet Length": 500.0,
            "Min Packet Length": 40.0,
            "Packet Length Std": 95.2,
            "SYN Flag Count": 1,
            "ACK Flag Count": 8,
            "RST Flag Count": 0,
            "Protocol": 6,
            "Destination Port": 443,
            "Label": "BENIGN",
        },
        {
            " Total Fwd Packets ": 200,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 12800.0,
            "Total Length of Bwd Packets": 0.0,
            "Flow Duration": 30.0,
            "Flow Packets/s": 6666666.0,
            "Flow Bytes/s": 426666666.0,
            "Fwd IAT Mean": 0.15,
            "Bwd IAT Mean": 0.0,
            "Packet Length Mean": 64.0,
            "Max Packet Length": 64.0,
            "Min Packet Length": 64.0,
            "Packet Length Std": 0.0,
            "SYN Flag Count": 150,
            "ACK Flag Count": 0,
            "RST Flag Count": 25,
            "Protocol": 6,
            "Destination Port": 80,
            "Label": "DDoS",
        },
        {
            " Total Fwd Packets ": 12,
            "Total Backward Packets": 9,
            "Total Length of Fwd Packets": 1350.0,
            "Total Length of Bwd Packets": 950.0,
            "Flow Duration": 52000.0,
            "Flow Packets/s": 403.0,
            "Flow Bytes/s": 44200.0,
            "Fwd IAT Mean": 5200.0,
            "Bwd IAT Mean": 5800.0,
            "Packet Length Mean": 109.5,
            "Max Packet Length": 480.0,
            "Min Packet Length": 40.0,
            "Packet Length Std": 90.0,
            "SYN Flag Count": 1,
            "ACK Flag Count": 9,
            "RST Flag Count": 0,
            "Protocol": 6,
            "Destination Port": 443,
            "Label": "BENIGN",
        },
    ]


def test_phase7_drift_logging_and_full_pipeline(tmp_path: Path):
    schema_path = REPO_ROOT / "configs/feature_schema.yaml"
    thresholds_path = REPO_ROOT / "configs/thresholds.yaml"

    etl_res = run_phase1_etl(
        raw_rows=_raw_flows(),
        schema_path=schema_path,
        output_dir=tmp_path / "processed",
        dataset_version="phase7-e2e",
    )
    assert etl_res.train_path.exists()

    seed_rows = [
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
            "protocol": "TCP",
            "dst_port": 443,
            "threat_label": "BENIGN",
        },
    ]

    _ = train_classifier_baseline(train_rows=seed_rows, schema_path=schema_path)
    anom_art = train_anomaly_detector(
        train_rows=seed_rows,
        schema_path=schema_path,
        thresholds_path=thresholds_path,
    )

    shifted_rows = [{"fwd_packets": 9000.0, "syn_flag_count": 8000.0}]
    drift_report = check_feature_drift(shifted_rows, anom_art, z_shift_threshold=2.0)
    assert drift_report.has_drift is True
    assert "fwd_packets" in drift_report.drifted_features

    logger = get_logger("netsentinel.test", log_file=tmp_path / "netsentinel.log")
    msg = log_structured_event(logger, "phase7_check", {"drifted_count": len(drift_report.drifted_features)})
    assert "phase7_check" in msg
    assert (tmp_path / "netsentinel.log").exists()

    app = NetSentinelApp.create_default(
        seed_rows=seed_rows,
        schema_path=schema_path,
        thresholds_path=thresholds_path,
        alerts_path=tmp_path / "alerts.json",
        analytics_dir=tmp_path / "analytics",
    )
    app.handle("POST", "/api/v1/flows/analyze", payload={"features": seed_rows[0]})
    assert build_overview_view(app)["total_analyzed_flows"] == 1
    assert "classifier" in build_model_performance_view(app)

    assert (REPO_ROOT / "docs/architecture.md").exists()
    assert (REPO_ROOT / "docs/model_card.md").exists()