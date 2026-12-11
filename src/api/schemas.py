from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class FlowAnalyzeRequest:
    features: dict[str, Any]
    flow_reference: str | None = None
    dataset_version: str = "v0.1.0-phase1"
    create_alert_on_non_benign_or_anomaly: bool = True

    def validate(self) -> None:
        if not isinstance(self.features, dict) or len(self.features) == 0:
            raise ValueError("Request 'features' must be a non-empty dictionary.")
        if "dst_port" in self.features and self.features["dst_port"] is not None:
            try:
                port = int(float(self.features["dst_port"]))
            except (ValueError, TypeError) as exc:
                raise ValueError("Field 'dst_port' must be an integer.") from exc
            if port < 0 or port > 65535:
                raise ValueError("Field 'dst_port' must be between 0 and 65535.")


@dataclass
class BatchAnalyzeRequest:
    flows: list[dict[str, Any]]
    dataset_version: str = "v0.1.0-phase1"
    create_alerts: bool = True

    def validate(self) -> None:
        if not isinstance(self.flows, list) or len(self.flows) == 0:
            raise ValueError("Batch request 'flows' must be a non-empty list of flow dicts.")
        for idx, item in enumerate(self.flows):
            if not isinstance(item, dict) or not item:
                raise ValueError(f"Batch flow at index {idx} must be a non-empty dictionary.")


@dataclass
class AlertStatusUpdateRequest:
    review_status: str

    def validate(self) -> None:
        if not isinstance(self.review_status, str) or not self.review_status.strip():
            raise ValueError("Field 'review_status' must be a non-empty string.")


@dataclass
class ApiResponse:
    status_code: int
    body: dict[str, Any] = field(default_factory=dict)