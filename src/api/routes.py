# src/api/routes.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import uuid

from src.alerts.alert_manager import AlertRecord, build_alert_record
from src.alerts.severity_policy import load_thresholds_config
from src.api.schemas import (
    AlertStatusUpdateRequest,
    ApiResponse,
    BatchAnalyzeRequest,
    FlowAnalyzeRequest,
)
from src.models.anomaly_scoring import score_flow_anomalies
from src.models.predict import predict_flow_rows
from src.models.train_anomaly import AnomalyDetectorArtifact
from src.models.train_classifier import TrainedClassifierArtifact
from src.storage.duckdb_repo import FlowAnalysisRecord, LocalAnalyticsStore
from src.storage.postgres_repo import AlertRepository


@dataclass
class NetSentinelService:
    classifier_artifact: TrainedClassifierArtifact
    anomaly_artifact: AnomalyDetectorArtifact
    alert_repo: AlertRepository
    analytics_store: LocalAnalyticsStore
    thresholds_cfg: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.thresholds_cfg is None:
            self.thresholds_cfg = load_thresholds_config()

    def health(self) -> ApiResponse:
        return ApiResponse(
            status_code=200,
            body={
                "status": "ok",
                "classifier_version": self.classifier_artifact.model_version,
                "anomaly_version": self.anomaly_artifact.model_version,
                "alerts_store_path": str(self.alert_repo.storage_path),
                "analytics_store_dir": str(self.analytics_store.base_dir),
            },
        )

    def metrics(self) -> ApiResponse:
        return ApiResponse(
            status_code=200,
            body={
                "flow_metrics": self.analytics_store.metrics_summary(),
                "alert_metrics": self.alert_repo.metrics_summary(),
            },
        )

    def analyze_flow(self, request: FlowAnalyzeRequest) -> ApiResponse:
        try:
            request.validate()
        except ValueError as exc:
            return ApiResponse(status_code=422, body={"error": str(exc)})

        row = dict(request.features)
        flow_ref = request.flow_reference or str(row.get("flow_reference") or f"flow-{uuid.uuid4().hex[:12]}")
        row["flow_reference"] = flow_ref

        cls_pred = predict_flow_rows([row], self.classifier_artifact)[0]
        anom_pred = score_flow_anomalies([row], self.anomaly_artifact)[0]

        should_alert = request.create_alert_on_non_benign_or_anomaly and (
            cls_pred.predicted_class not in {"BENIGN", "UNKNOWN"} or anom_pred.anomaly_flag
        )

        alert_dict: dict[str, Any] | None = None
        alert_id: str | None = None

        if should_alert:
            alert_rec: AlertRecord = build_alert_record(
                flow_row=row,
                classification=cls_pred,
                anomaly=anom_pred,
                classifier_artifact=self.classifier_artifact,
                dataset_version=request.dataset_version,
                flow_reference=flow_ref,
                thresholds_cfg=self.thresholds_cfg,
            )
            alert_dict = self.alert_repo.save_alert(alert_rec)
            alert_id = alert_rec.alert_id

        raw_port = row.get("dst_port")
        parsed_port: int | None = None
        if raw_port is not None and raw_port != "":
            try:
                parsed_port = int(float(raw_port))
            except (ValueError, TypeError):
                parsed_port = None

        protocol_str = str(row.get("protocol") or "OTHER").strip().upper()
        flow_rec = FlowAnalysisRecord(
            record_id=f"rec-{uuid.uuid4().hex[:12]}",
            analyzed_at=alert_dict["created_at"] if alert_dict else "",
            flow_reference=flow_ref,
            protocol=protocol_str,
            dst_port=parsed_port,
            predicted_class=cls_pred.predicted_class,
            class_confidence=cls_pred.class_confidence,
            anomaly_score=anom_pred.anomaly_score,
            anomaly_flag=anom_pred.anomaly_flag,
            severity=alert_dict["severity"] if alert_dict else "informational",
            model_version=f"{cls_pred.model_version}+{anom_pred.model_version}",
            dataset_version=request.dataset_version,
            alert_id=alert_id,
        )
        self.analytics_store.append_flow_record(flow_rec)

        return ApiResponse(
            status_code=200,
            body={
                "flow_reference": flow_ref,
                "classification": {
                    "predicted_class": cls_pred.predicted_class,
                    "class_confidence": cls_pred.class_confidence,
                    "class_probabilities": cls_pred.class_probabilities,
                    "model_version": cls_pred.model_version,
                },
                "anomaly": {
                    "anomaly_score": anom_pred.anomaly_score,
                    "anomaly_flag": anom_pred.anomaly_flag,
                    "threshold_used": anom_pred.threshold_used,
                    "model_version": anom_pred.model_version,
                },
                "alert": alert_dict,
            },
        )

    def analyze_batch(self, request: BatchAnalyzeRequest) -> ApiResponse:
        try:
            request.validate()
        except ValueError as exc:
            return ApiResponse(status_code=422, body={"error": str(exc)})

        batch_id = f"batch-{uuid.uuid4().hex[:10]}"
        results: list[dict[str, Any]] = []
        alerts_created = 0

        for idx, flow_dict in enumerate(request.flows):
            ref = str(flow_dict.get("flow_reference") or f"{batch_id}-flow-{idx}")
            single_resp = self.analyze_flow(
                FlowAnalyzeRequest(
                    features=flow_dict,
                    flow_reference=ref,
                    dataset_version=request.dataset_version,
                    create_alert_on_non_benign_or_anomaly=request.create_alerts,
                )
            )
            if single_resp.status_code != 200:
                return ApiResponse(status_code=single_resp.status_code, body=single_resp.body)
            if single_resp.body.get("alert") is not None:
                alerts_created += 1
            results.append(single_resp.body)

        model_ver = f"{self.classifier_artifact.model_version}+{self.anomaly_artifact.model_version}"
        summary = self.analytics_store.record_batch_summary(
            batch_id=batch_id,
            total_flows=len(request.flows),
            alerts_generated=alerts_created,
            model_version=model_ver,
            dataset_version=request.dataset_version,
        )

        return ApiResponse(
            status_code=200,
            body={
                "batch_summary": summary,
                "results": results,
            },
        )

    def list_alerts(
        self,
        severity: str | None = None,
        predicted_class: str | None = None,
        review_status: str | None = None,
        date_prefix: str | None = None,
    ) -> ApiResponse:
        alerts = self.alert_repo.list_alerts(
            severity=severity,
            predicted_class=predicted_class,
            review_status=review_status,
            date_prefix=date_prefix,
        )
        return ApiResponse(status_code=200, body={"count": len(alerts), "alerts": alerts})

    def get_alert(self, alert_id: str) -> ApiResponse:
        found = self.alert_repo.get_alert(alert_id)
        if found is None:
            return ApiResponse(status_code=404, body={"error": f"Alert '{alert_id}' not found."})
        return ApiResponse(status_code=200, body={"alert": found})

    def update_alert_status(self, alert_id: str, request: AlertStatusUpdateRequest) -> ApiResponse:
        try:
            request.validate()
            updated = self.alert_repo.update_status(alert_id, request.review_status)
        except ValueError as exc:
            return ApiResponse(status_code=422, body={"error": str(exc)})

        if updated is None:
            return ApiResponse(status_code=404, body={"error": f"Alert '{alert_id}' not found."})
        return ApiResponse(status_code=200, body={"alert": updated})