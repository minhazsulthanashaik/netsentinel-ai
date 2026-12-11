from __future__ import annotations

from collections import Counter
import csv
import io
import json
from pathlib import Path
from typing import Any

from src.api.main import NetSentinelApp


def build_overview_view(app: NetSentinelApp) -> dict[str, Any]:
    """Build Overview metrics: analysed flows, alerts by severity, class distribution, and timeline."""
    flows = app.service.analytics_store.list_flows(limit=0)
    alerts = app.service.alert_repo.list_alerts()

    severity_counts = Counter(str(a.get("severity", "informational")) for a in alerts)
    class_counts = Counter(str(f.get("predicted_class", "UNKNOWN")) for f in flows)

    timeline: list[dict[str, Any]] = []
    for idx, f in enumerate(flows):
        timeline.append(
            {
                "step": idx + 1,
                "flow_reference": f.get("flow_reference", f"flow-{idx + 1}"),
                "protocol": f.get("protocol", "OTHER"),
                "predicted_class": f.get("predicted_class", "UNKNOWN"),
                "anomaly_score": float(f.get("anomaly_score", 0.0)),
                "anomaly_flag": bool(f.get("anomaly_flag", False)),
            }
        )

    return {
        "total_analyzed_flows": len(flows),
        "total_alerts": len(alerts),
        "anomaly_flagged_flows": sum(1 for item in timeline if item["anomaly_flag"]),
        "alerts_by_severity": {
            "informational": severity_counts.get("informational", 0),
            "low": severity_counts.get("low", 0),
            "medium": severity_counts.get("medium", 0),
            "high": severity_counts.get("high", 0),
        },
        "attack_category_distribution": dict(class_counts),
        "traffic_timeline": timeline,
    }


def build_traffic_explorer_view(
    app: NetSentinelApp,
    protocol: str | None = None,
    predicted_class: str | None = None,
    anomaly_only: bool = False,
    limit: int = 200,
) -> dict[str, Any]:
    """Filter analysed flow records by protocol, predicted class, or anomaly flag."""
    flows = app.service.analytics_store.list_flows(
        protocol=protocol if protocol and protocol.upper() != "ALL" else None,
        predicted_class=predicted_class if predicted_class and predicted_class.upper() != "ALL" else None,
        limit=0,
    )
    if anomaly_only:
        flows = [f for f in flows if bool(f.get("anomaly_flag", False))]

    if limit > 0:
        flows = flows[-limit:]

    return {
        "count": len(flows),
        "filters": {
            "protocol": protocol or "ALL",
            "predicted_class": predicted_class or "ALL",
            "anomaly_only": anomaly_only,
        },
        "flows": flows,
    }


def build_threat_monitoring_view(
    app: NetSentinelApp,
    severity: str | None = None,
    predicted_class: str | None = None,
    review_status: str | None = None,
    date_prefix: str | None = None,
) -> dict[str, Any]:
    """Build Threat Monitoring view: alert queue, anomaly scores, and repeated flow/source summary."""
    alerts = app.service.alert_repo.list_alerts(
        severity=severity if severity and severity.lower() != "all" else None,
        predicted_class=predicted_class if predicted_class and predicted_class.upper() != "ALL" else None,
        review_status=review_status if review_status and review_status.lower() != "all" else None,
        date_prefix=date_prefix or None,
    )

    ref_counts = Counter(str(a.get("flow_reference", "unknown")) for a in alerts)
    repeated_sources = [
        {"flow_reference": ref, "alert_count": cnt}
        for ref, cnt in sorted(ref_counts.items(), key=lambda item: (-item[1], item[0]))
        if cnt > 1
    ]

    anomaly_distribution = [
        {
            "alert_id": a.get("alert_id"),
            "flow_reference": a.get("flow_reference"),
            "anomaly_score": float(a.get("anomaly_score", 0.0)),
            "anomaly_flag": bool(a.get("anomaly_flag", False)),
            "severity": a.get("severity", "informational"),
            "review_status": a.get("review_status", "new"),
        }
        for a in alerts
    ]

    return {
        "count": len(alerts),
        "alerts": alerts,
        "anomaly_score_distribution": anomaly_distribution,
        "repeated_sources": repeated_sources,
    }


def build_alert_details_view(app: NetSentinelApp, alert_id: str) -> dict[str, Any] | None:
    """Return full alert record, explanation features, and lifecycle history for drill-down."""
    alert = app.service.alert_repo.get_alert(alert_id)
    if alert is None:
        return None

    flow_ref = alert.get("flow_reference")
    matching_flows = [
        f for f in app.service.analytics_store.list_flows(limit=0) if f.get("flow_reference") == flow_ref
    ]

    return {
        "alert": alert,
        "explanation": alert.get("explanation", {}),
        "top_features": alert.get("explanation", {}).get("top_features", []),
        "model_version": alert.get("model_version"),
        "dataset_version": alert.get("dataset_version"),
        "related_flows": matching_flows,
    }


def build_model_performance_view(app: NetSentinelApp) -> dict[str, Any]:
    """Return active model/artifact versions, thresholds, and serving summary."""
    clf_art = app.service.classifier_artifact
    anom_art = app.service.anomaly_artifact
    flows = app.service.analytics_store.list_flows(limit=0)

    pred_counts = Counter(str(f.get("predicted_class", "UNKNOWN")) for f in flows)
    total_flows = len(flows)
    anomaly_rate = (
        round(sum(1 for f in flows if bool(f.get("anomaly_flag", False))) / total_flows, 6)
        if total_flows > 0
        else 0.0
    )

    return {
        "classifier": {
            "model_version": clf_art.model_version,
            "model_type": clf_art.model_type,
            "classes": clf_art.classes,
            "feature_count": len(clf_art.feature_names),
        },
        "anomaly_detector": {
            "model_version": anom_art.model_version,
            "model_type": anom_art.model_type,
            "threshold": anom_art.threshold,
            "target_max_alert_rate": anom_art.target_max_alert_rate,
            "observed_anomaly_rate": anomaly_rate,
        },
        "observed_prediction_counts": dict(pred_counts),
        "drift_note": (
            "Compare live feature means/anomaly rates against training baselines; "
            "flag distribution shifts before trusting high-severity alerts."
        ),
    }


def submit_batch_from_json_text(
    app: NetSentinelApp,
    json_text: str,
    dataset_version: str = "v0.1.0-phase1",
    create_alerts: bool = True,
) -> dict[str, Any]:
    """Parse JSON list of flow objects and submit through the API batch handler."""
    parsed = json.loads(json_text)
    if not isinstance(parsed, list) or not parsed:
        raise ValueError("Batch JSON must be a non-empty list of flow feature dictionaries.")
    resp = app.handle(
        "POST",
        "/api/v1/batches/analyze",
        payload={
            "flows": parsed,
            "dataset_version": dataset_version,
            "create_alerts": create_alerts,
        },
    )
    if resp.status_code != 200:
        raise ValueError(resp.body.get("error", "Batch analysis failed."))
    return resp.body


def export_alerts_json(alerts: list[dict[str, Any]]) -> str:
    return json.dumps(alerts, indent=2, default=str)


def export_alerts_csv(alerts: list[dict[str, Any]]) -> str:
    fieldnames = [
        "alert_id",
        "created_at",
        "flow_reference",
        "predicted_class",
        "class_confidence",
        "anomaly_score",
        "anomaly_flag",
        "severity",
        "model_version",
        "dataset_version",
        "review_status",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for alert in alerts:
        writer.writerow(alert)
    return buf.getvalue()