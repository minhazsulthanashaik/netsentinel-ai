from pathlib import Path

from src.api.main import NetSentinelApp

REPO_ROOT = Path(__file__).resolve().parents[2]


def _seed_flows() -> list[dict[str, object]]:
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
            "fwd_packets": 220.0,
            "bwd_packets": 0.0,
            "fwd_bytes": 14080.0,
            "bwd_bytes": 0.0,
            "total_flow_bytes": 14080.0,
            "flow_duration": 25.0,
            "flow_packets_per_sec": 8800000.0,
            "flow_bytes_per_sec": 563200000.0,
            "fwd_iat_mean": 0.1,
            "bwd_iat_mean": 0.0,
            "pkt_len_mean": 64.0,
            "pkt_len_max": 64.0,
            "pkt_len_min": 64.0,
            "pkt_len_std": 0.0,
            "syn_flag_count": 180.0,
            "ack_flag_count": 0.0,
            "rst_flag_count": 30.0,
            "protocol": "TCP",
            "dst_port": 80,
            "threat_label": "DOS_DDOS",
        },
    ]


def test_api_flow_batch_alerts_and_metrics(tmp_path: Path):
    app = NetSentinelApp.create_default(
        seed_rows=_seed_flows(),
        schema_path=REPO_ROOT / "configs/feature_schema.yaml",
        thresholds_path=REPO_ROOT / "configs/thresholds.yaml",
        alerts_path=tmp_path / "alerts.json",
        analytics_dir=tmp_path / "analytics",
    )

    health_resp = app.handle("GET", "/api/v1/health")
    assert health_resp.status_code == 200
    assert health_resp.body["status"] == "ok"

    single_resp = app.handle(
        "POST",
        "/api/v1/flows/analyze",
        payload={
            "flow_reference": "flow-test-1",
            "features": _seed_flows()[1],
        },
    )
    assert single_resp.status_code == 200
    assert "classification" in single_resp.body
    assert "anomaly" in single_resp.body

    batch_resp = app.handle(
        "POST",
        "/api/v1/batches/analyze",
        payload={
            "flows": _seed_flows(),
            "dataset_version": "phase5-test-ds",
        },
    )
    assert batch_resp.status_code == 200
    assert batch_resp.body["batch_summary"]["total_flows"] == 2

    alerts_resp = app.handle("GET", "/api/v1/alerts")
    assert alerts_resp.status_code == 200
    assert alerts_resp.body["count"] >= 1

    first_alert_id = alerts_resp.body["alerts"][0]["alert_id"]
    detail_resp = app.handle("GET", f"/api/v1/alerts/{first_alert_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.body["alert"]["alert_id"] == first_alert_id

    patch_resp = app.handle(
        "PATCH",
        f"/api/v1/alerts/{first_alert_id}/status",
        payload={"review_status": "investigating"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.body["alert"]["review_status"] == "investigating"

    metrics_resp = app.handle("GET", "/api/v1/metrics")
    assert metrics_resp.status_code == 200
    assert metrics_resp.body["flow_metrics"]["total_analyzed_flows"] == 3


def test_api_validation_and_not_found_errors(tmp_path: Path):
    app = NetSentinelApp.create_default(
        seed_rows=_seed_flows(),
        schema_path=REPO_ROOT / "configs/feature_schema.yaml",
        thresholds_path=REPO_ROOT / "configs/thresholds.yaml",
        alerts_path=tmp_path / "alerts.json",
        analytics_dir=tmp_path / "analytics",
    )

    bad_flow = app.handle("POST", "/api/v1/flows/analyze", payload={"features": {}})
    assert bad_flow.status_code == 422

    missing_alert = app.handle("GET", "/api/v1/alerts/nonexistent-id")
    assert missing_alert.status_code == 404