from __future__ import annotations

from pathlib import Path
from typing import Any
import yaml


VALID_SEVERITIES = ("informational", "low", "medium", "high")


def load_thresholds_config(thresholds_path: str | Path = "configs/thresholds.yaml") -> dict[str, Any]:
    path = Path(thresholds_path)
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return data if isinstance(data, dict) else {}


def determine_severity(
    predicted_class: str,
    class_confidence: float,
    anomaly_score: float,
    anomaly_flag: bool,
    thresholds_cfg: dict[str, Any] | None = None,
    repeated_source_count: int = 1,
) -> str:
    """Apply a transparent, configurable severity rule for analyst triage."""
    cfg = thresholds_cfg or {}
    policy = cfg.get("severity_policy", {})
    rules = policy.get("rules", {})

    high_rule = rules.get("high", {})
    med_rule = rules.get("medium", {})
    low_rule = rules.get("low", {})

    high_conf = float(high_rule.get("min_class_confidence", 0.85))
    high_anom = float(high_rule.get("min_anomaly_score", 0.85))
    med_conf = float(med_rule.get("min_class_confidence", 0.70))
    med_anom = float(med_rule.get("min_anomaly_score", 0.65))
    low_conf = float(low_rule.get("min_class_confidence", 0.50))
    low_anom = float(low_rule.get("min_anomaly_score", 0.50))

    normalized_cls = str(predicted_class or "UNKNOWN").strip().upper()
    is_non_benign = normalized_cls not in {"BENIGN", "UNKNOWN"}
    effective_anom = max(float(anomaly_score), 0.70 if anomaly_flag else 0.0)
    repeated_boost = repeated_source_count >= 3

    if is_non_benign and (
        (class_confidence >= high_conf and anomaly_score >= high_anom)
        or (effective_anom >= high_anom and repeated_boost)
        or (anomaly_flag and anomaly_score >= high_anom)
    ):
        return "high"

    if (is_non_benign and class_confidence >= med_conf) or (
        anomaly_flag and effective_anom >= med_anom
    ):
        return "medium"

    if is_non_benign or anomaly_flag or anomaly_score >= low_anom or class_confidence >= low_conf:
        return "low"

    default_level = str(policy.get("default_level", "informational"))
    return default_level if default_level in VALID_SEVERITIES else "informational"