from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

from src.models.train_classifier import TrainedClassifierArtifact


@dataclass(frozen=True)
class FeatureContribution:
    feature: str
    raw_value: Any
    z_score: float
    contribution_score: float
    direction: str


@dataclass(frozen=True)
class FlowExplanation:
    top_features: list[FeatureContribution]
    summary: str
    disclaimer: str = (
        "Feature attributions reflect model input deviations and learned patterns, "
        "not causal proof that an attack occurred."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "top_features": [
                {
                    "feature": item.feature,
                    "raw_value": item.raw_value,
                    "z_score": item.z_score,
                    "contribution_score": item.contribution_score,
                    "direction": item.direction,
                }
                for item in self.top_features
            ],
            "summary": self.summary,
            "disclaimer": self.disclaimer,
        }


def explain_flow_row(
    row: dict[str, Any],
    artifact: TrainedClassifierArtifact,
    predicted_class: str,
    anomaly_score: float,
    top_k: int = 5,
) -> FlowExplanation:
    """Compute top feature attributions and a concise plain-language explanation."""
    contributions: list[FeatureContribution] = []

    for col in artifact.numeric_features:
        raw_val = row.get(col)
        if raw_val is None or raw_val == "":
            num_val = artifact.imputation_medians.get(col, 0.0)
        else:
            try:
                parsed = float(raw_val)
                num_val = (
                    artifact.imputation_medians.get(col, 0.0)
                    if (math.isnan(parsed) or math.isinf(parsed))
                    else parsed
                )
            except (ValueError, TypeError):
                num_val = artifact.imputation_medians.get(col, 0.0)

        mean = artifact.scaler_means.get(col, 0.0)
        std = artifact.scaler_stds.get(col, 1.0)
        safe_std = std if std > 1e-9 else 1.0

        z = (num_val - mean) / safe_std
        contrib = abs(z)
        direction = "elevated" if z > 0.15 else ("suppressed" if z < -0.15 else "near_baseline")

        contributions.append(
            FeatureContribution(
                feature=col,
                raw_value=raw_val,
                z_score=round(z, 4),
                contribution_score=round(contrib, 4),
                direction=direction,
            )
        )

    contributions.sort(key=lambda item: (-item.contribution_score, item.feature))
    selected = contributions[: max(1, min(top_k, len(contributions)))]

    if selected:
        highlights = ", ".join(
            f"{item.feature} ({item.direction}, z={item.z_score:+.2f})" for item in selected[:3]
        )
        summary = (
            f"Predicted '{predicted_class}' with anomaly score {anomaly_score:.4f}; "
            f"key drivers: {highlights}."
        )
    else:
        summary = f"Predicted '{predicted_class}' with anomaly score {anomaly_score:.4f}."

    return FlowExplanation(
        top_features=selected,
        summary=summary,
    )