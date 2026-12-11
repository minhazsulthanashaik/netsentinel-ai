from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
from typing import Any

from src.alerts.alert_manager import ALLOWED_REVIEW_STATUSES, AlertRecord, transition_alert_status


class AlertRepository:
    """Persistent alert store supporting filtering, inspection, and status lifecycle updates."""

    def __init__(self, storage_path: str | Path = "data/alerts/alerts.json") -> None:
        self.storage_path = Path(storage_path)
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.storage_path.exists():
            self._write_all([])

    def _read_all(self) -> list[dict[str, Any]]:
        if not self.storage_path.exists():
            return []
        raw = self.storage_path.read_text(encoding="utf-8").strip()
        if not raw:
            return []
        data = json.loads(raw)
        return data if isinstance(data, list) else []

    def _write_all(self, alerts: list[dict[str, Any]]) -> None:
        self.storage_path.write_text(json.dumps(alerts, indent=2, default=str), encoding="utf-8")

    def save_alert(self, alert: AlertRecord) -> dict[str, Any]:
        alerts = self._read_all()
        payload = alert.to_dict()
        replaced = False
        for idx, existing in enumerate(alerts):
            if existing.get("alert_id") == payload["alert_id"]:
                alerts[idx] = payload
                replaced = True
                break
        if not replaced:
            alerts.append(payload)
        self._write_all(alerts)
        return payload

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        for item in self._read_all():
            if item.get("alert_id") == alert_id:
                return item
        return None

    def list_alerts(
        self,
        severity: str | None = None,
        predicted_class: str | None = None,
        review_status: str | None = None,
        date_prefix: str | None = None,
    ) -> list[dict[str, Any]]:
        items = self._read_all()
        filtered: list[dict[str, Any]] = []
        for item in items:
            if severity and str(item.get("severity", "")).lower() != severity.strip().lower():
                continue
            if predicted_class and str(item.get("predicted_class", "")).upper() != predicted_class.strip().upper():
                continue
            if review_status and str(item.get("review_status", "")).lower() != review_status.strip().lower():
                continue
            if date_prefix and not str(item.get("created_at", "")).startswith(date_prefix.strip()):
                continue
            filtered.append(item)
        return filtered

    def update_status(self, alert_id: str, new_status: str) -> dict[str, Any] | None:
        status_clean = str(new_status).strip()
        if status_clean not in ALLOWED_REVIEW_STATUSES:
            raise ValueError(
                f"Invalid review_status '{status_clean}'. "
                f"Allowed values: {list(ALLOWED_REVIEW_STATUSES)}"
            )

        alerts = self._read_all()
        for idx, item in enumerate(alerts):
            if item.get("alert_id") == alert_id:
                record = AlertRecord(
                    alert_id=str(item["alert_id"]),
                    created_at=str(item["created_at"]),
                    flow_reference=str(item["flow_reference"]),
                    predicted_class=str(item["predicted_class"]),
                    class_confidence=float(item["class_confidence"]),
                    anomaly_score=float(item["anomaly_score"]),
                    anomaly_flag=bool(item["anomaly_flag"]),
                    severity=str(item["severity"]),
                    explanation=dict(item.get("explanation", {})),
                    model_version=str(item["model_version"]),
                    dataset_version=str(item["dataset_version"]),
                    review_status=str(item.get("review_status", "new")),
                    status_history=list(item.get("status_history", [])),
                )
                transition_alert_status(record, status_clean)
                updated = record.to_dict()
                alerts[idx] = updated
                self._write_all(alerts)
                return updated
        return None

    def metrics_summary(self) -> dict[str, Any]:
        alerts = self._read_all()
        by_severity = dict(Counter(str(a.get("severity", "informational")) for a in alerts))
        by_status = dict(Counter(str(a.get("review_status", "new")) for a in alerts))
        return {
            "total_alerts": len(alerts),
            "by_severity": by_severity,
            "by_review_status": by_status,
        }