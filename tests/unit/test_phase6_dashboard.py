import json
from pathlib import Path

from dashboard.view_models import (
    build_alert_details_view,
    build_model_performance_view,
    build_overview_view,
    build_threat_monitoring_view,
    build_traffic_explorer_view,
    export_alerts_csv,
    export_alerts_json,
    submit_batch_from_json_text,
)
from src.api.main import NetSentinelApp

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_rows() -> list[dict[str, object]]:
    return [
        {
            "flow_reference": "flow-benign",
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
            "flow_reference": "flow-attack",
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


def test_dashboard_views_batch_and_exports(tmp_path: Path):
    app = NetSentinelApp.create_default(
        seed_rows=_seed_rows(),
        schema_path=REPO_ROOT / "configs/feature_schema.yaml",
        thresholds_path=REPO_ROOT / "configs/thresholds.yaml",
        alerts_path=tmp_path / "alerts.json",
        analytics_dir=tmp_path / "analytics",
    )

    batch_payload = json.dumps([_seed_rows()[0], _seed_rows()[1]])
    batch_out = submit_batch_from_json_text(app, batch_payload, dataset_version="phase6-ds")
    assert batch_out["batch_summary"]["total_flows"] == 2

    overview = build_overview_view(app)
    assert overview["total_analyzed_flows"] == 2
    assert set(overview["alerts_by_severity"].keys()) == {"informational", "low", "medium", "high"}

    explorer = build_traffic_explorer_view(app, protocol="TCP")
    assert explorer["count"] == 2

    monitoring = build_threat_monitoring_view(app)
    assert monitoring["count"] >= 1
    alert_id = monitoring["alerts"][0]["alert_id"]

    details = build_alert_details_view(app, alert_id)
    assert details is not None
    assert details["alert"]["alert_id"] == alert_id

    perf = build_model_performance_view(app)
    assert "classifier" in perf and "anomaly_detector" in perf

    json_export = export_alerts_json(monitoring["alerts"])
    csv_export = export_alerts_csv(monitoring["alerts"])
    assert alert_id in json_export
    assert alert_id in csv_export