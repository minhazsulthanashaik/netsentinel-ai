from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import math
from pathlib import Path
from typing import Any

from src.models.train_anomaly import AnomalyDetectorArtifact


def get_logger(name: str = "netsentinel", log_file: str | Path | None = None) -> logging.Logger:
    """Create or return a configured logger for NetSentinel AI."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

        if log_file is not None:
            path = Path(log_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(path, encoding="utf-8")
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
    return logger


def log_structured_event(
    logger: logging.Logger,
    event_type: str,
    payload: dict[str, Any],
    level: int = logging.INFO,
) -> str:
    """Emit a deterministic JSON-formatted log entry."""
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "payload": payload,
    }
    serialized = json.dumps(entry, default=str)
    logger.log(level, serialized)
    return serialized


@dataclass(frozen=True)
class FeatureDriftItem:
    feature: str
    baseline_mean: float
    observed_mean: float
    abs_z_shift: float
    drifted: bool


@dataclass
class DriftReport:
    sample_count: int
    z_shift_threshold: float
    drifted_features: list[str]
    feature_shifts: list[FeatureDriftItem]
    checked_at: str

    @property
    def has_drift(self) -> bool:
        return len(self.drifted_features) > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "z_shift_threshold": self.z_shift_threshold,
            "has_drift": self.has_drift,
            "drifted_features": list(self.drifted_features),
            "feature_shifts": [
                {
                    "feature": item.feature,
                    "baseline_mean": item.baseline_mean,
                    "observed_mean": item.observed_mean,
                    "abs_z_shift": item.abs_z_shift,
                    "drifted": item.drifted,
                }
                for item in self.feature_shifts
            ],
            "checked_at": self.checked_at,
        }


def check_feature_drift(
    rows: list[dict[str, Any]],
    reference_artifact: AnomalyDetectorArtifact,
    z_shift_threshold: float = 2.0,
) -> DriftReport:
    """Compare observed feature means against training baseline means/stds."""
    if not rows:
        raise ValueError("Cannot compute feature drift on empty rows.")

    shifts: list[FeatureDriftItem] = []
    drifted_names: list[str] = []

    for col in reference_artifact.numeric_features:
        base_mean = reference_artifact.scaler_means.get(col, 0.0)
        base_std = reference_artifact.scaler_stds.get(col, 1.0)
        safe_std = base_std if base_std > 1e-9 else 1.0

        valid_vals: list[float] = []
        for r in rows:
            raw_v = r.get(col)
            if raw_v is not None and raw_v != "":
                try:
                    num = float(raw_v)
                    if not (math.isnan(num) or math.isinf(num)):
                        valid_vals.append(num)
                except (ValueError, TypeError):
                    pass

        obs_mean = (sum(valid_vals) / len(valid_vals)) if valid_vals else base_mean
        z_shift = abs(obs_mean - base_mean) / safe_std
        is_drifted = z_shift >= z_shift_threshold

        if is_drifted:
            drifted_names.append(col)

        shifts.append(
            FeatureDriftItem(
                feature=col,
                baseline_mean=round(base_mean, 6),
                observed_mean=round(obs_mean, 6),
                abs_z_shift=round(z_shift, 4),
                drifted=is_drifted,
            )
        )

    return DriftReport(
        sample_count=len(rows),
        z_shift_threshold=z_shift_threshold,
        drifted_features=drifted_names,
        feature_shifts=shifts,
        checked_at=datetime.now(timezone.utc).isoformat(),
    )