from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


@dataclass
class FlowAnalysisRecord:
    record_id: str
    analyzed_at: str
    flow_reference: str
    protocol: str
    dst_port: int | None
    predicted_class: str
    class_confidence: float
    anomaly_score: float
    anomaly_flag: bool
    severity: str
    model_version: str
    dataset_version: str
    alert_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "analyzed_at": self.analyzed_at,
            "flow_reference": self.flow_reference,
            "protocol": self.protocol,
            "dst_port": self.dst_port,
            "predicted_class": self.predicted_class,
            "class_confidence": self.class_confidence,
            "anomaly_score": self.anomaly_score,
            "anomaly_flag": self.anomaly_flag,
            "severity": self.severity,
            "model_version": self.model_version,
            "dataset_version": self.dataset_version,
            "alert_id": self.alert_id,
        }


class LocalAnalyticsStore:
    """File-backed analytical store for flow inference history and batch summaries."""

    def __init__(self, base_dir: str | Path = "data/analytics") -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.flows_file = self.base_dir / "flow_analyses.jsonl"
        self.batches_file = self.base_dir / "batch_summaries.jsonl"

    def append_flow_record(self, record: FlowAnalysisRecord) -> FlowAnalysisRecord:
        with self.flows_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record.to_dict(), default=str) + "\n")
        return record

    def record_batch_summary(
        self,
        batch_id: str,
        total_flows: int,
        alerts_generated: int,
        model_version: str,
        dataset_version: str,
    ) -> dict[str, Any]:
        entry = {
            "batch_id": batch_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "total_flows": total_flows,
            "alerts_generated": alerts_generated,
            "model_version": model_version,
            "dataset_version": dataset_version,
        }
        with self.batches_file.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, default=str) + "\n")
        return entry

    def list_flows(
        self,
        protocol: str | None = None,
        predicted_class: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not self.flows_file.exists():
            return []

        rows: list[dict[str, Any]] = []
        with self.flows_file.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                item = json.loads(line)
                if protocol and str(item.get("protocol", "")).upper() != protocol.strip().upper():
                    continue
                if predicted_class and str(item.get("predicted_class", "")).upper() != predicted_class.strip().upper():
                    continue
                rows.append(item)

        if limit > 0:
            return rows[-limit:]
        return rows

    def metrics_summary(self) -> dict[str, Any]:
        flows = self.list_flows(limit=0)
        class_dist = dict(Counter(str(f.get("predicted_class", "UNKNOWN")) for f in flows))
        anomaly_flags = sum(1 for f in flows if bool(f.get("anomaly_flag")))
        return {
            "total_analyzed_flows": len(flows),
            "anomaly_flagged_flows": anomaly_flags,
            "class_distribution": class_dist,
        }