# src/api/main.py
from __future__ import annotations

from pathlib import Path
from typing import Any

from src.api.routes import NetSentinelService
from src.api.schemas import (
    AlertStatusUpdateRequest,
    ApiResponse,
    BatchAnalyzeRequest,
    FlowAnalyzeRequest,
)
from src.models.train_anomaly import AnomalyDetectorArtifact, train_anomaly_detector
from src.models.train_classifier import TrainedClassifierArtifact, train_classifier_baseline
from src.storage.duckdb_repo import LocalAnalyticsStore
from src.storage.postgres_repo import AlertRepository


class NetSentinelApp:
    """Lightweight router/application wrapper for NetSentinel AI API endpoints."""

    def __init__(self, service: NetSentinelService) -> None:
        self.service = service

    @classmethod
    def create_default(
        cls,
        seed_rows: list[dict[str, Any]],
        schema_path: str | Path = "configs/feature_schema.yaml",
        thresholds_path: str | Path = "configs/thresholds.yaml",
        alerts_path: str | Path = "data/alerts/alerts.json",
        analytics_dir: str | Path = "data/analytics",
    ) -> NetSentinelApp:
        clf_art: TrainedClassifierArtifact = train_classifier_baseline(
            train_rows=seed_rows,
            schema_path=schema_path,
            model_type="weighted_knn_baseline",
            model_version="phase5-clf-v0.1.0",
        )
        anom_art: AnomalyDetectorArtifact = train_anomaly_detector(
            train_rows=seed_rows,
            schema_path=schema_path,
            thresholds_path=thresholds_path,
            model_version="phase5-anom-v0.1.0",
        )
        svc = NetSentinelService(
            classifier_artifact=clf_art,
            anomaly_artifact=anom_art,
            alert_repo=AlertRepository(alerts_path),
            analytics_store=LocalAnalyticsStore(analytics_dir),
        )
        return cls(svc)

    def handle(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        query_params: dict[str, Any] | None = None,
    ) -> ApiResponse:
        verb = method.strip().upper()
        clean_path = path.strip().rstrip("/") or "/"
        body = payload or {}
        query = query_params or {}

        if verb == "GET" and clean_path == "/api/v1/health":
            return self.service.health()
        if verb == "GET" and clean_path == "/api/v1/metrics":
            return self.service.metrics()
        if verb == "POST" and clean_path == "/api/v1/flows/analyze":
            req = FlowAnalyzeRequest(
                features=body.get("features", {}),
                flow_reference=body.get("flow_reference"),
                dataset_version=body.get("dataset_version", "v0.1.0-phase1"),
                create_alert_on_non_benign_or_anomaly=bool(
                    body.get("create_alert_on_non_benign_or_anomaly", True)
                ),
            )
            return self.service.analyze_flow(req)
        if verb == "POST" and clean_path == "/api/v1/batches/analyze":
            req = BatchAnalyzeRequest(
                flows=body.get("flows", []),
                dataset_version=body.get("dataset_version", "v0.1.0-phase1"),
                create_alerts=bool(body.get("create_alerts", True)),
            )
            return self.service.analyze_batch(req)
        if verb == "GET" and clean_path == "/api/v1/alerts":
            return self.service.list_alerts(
                severity=query.get("severity"),
                predicted_class=query.get("predicted_class"),
                review_status=query.get("review_status"),
                date_prefix=query.get("date_prefix"),
            )
        if clean_path.startswith("/api/v1/alerts/") and clean_path.endswith("/status") and verb == "PATCH":
            middle = clean_path[len("/api/v1/alerts/") : -len("/status")].strip("/")
            if not middle:
                return ApiResponse(status_code=400, body={"error": "Missing alert_id."})
            return self.service.update_alert_status(
                middle,
                AlertStatusUpdateRequest(review_status=str(body.get("review_status", ""))),
            )
        if clean_path.startswith("/api/v1/alerts/") and verb == "GET":
            alert_id = clean_path[len("/api/v1/alerts/") :].strip("/")
            if not alert_id:
                return ApiResponse(status_code=400, body={"error": "Missing alert_id."})
            return self.service.get_alert(alert_id)

        return ApiResponse(status_code=404, body={"error": f"Route not found: {verb} {clean_path}"})