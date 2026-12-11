from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Any

from src.models.train_classifier import TrainedClassifierArtifact, transform_row_features


@dataclass(frozen=True)
class ClassificationPrediction:
    predicted_class: str
    class_confidence: float
    class_probabilities: dict[str, float]
    model_version: str


def _rule_predict_label(row: dict[str, Any], artifact: TrainedClassifierArtifact) -> str | None:
    syn_val = row.get("syn_flag_count")
    pkt_rate = row.get("flow_packets_per_sec")
    dst_port = row.get("dst_port")

    try:
        syn = float(syn_val) if syn_val is not None and syn_val != "" else 0.0
    except (ValueError, TypeError):
        syn = 0.0

    try:
        rate = float(pkt_rate) if pkt_rate is not None and pkt_rate != "" else 0.0
    except (ValueError, TypeError):
        rate = 0.0

    try:
        port = int(float(dst_port)) if dst_port is not None and dst_port != "" else None
    except (ValueError, TypeError):
        port = None

    if syn >= 25.0 and rate >= 10000.0 and "DOS_DDOS" in artifact.classes:
        return "DOS_DDOS"
    if port in artifact.rule_port_map and artifact.rule_port_map[port] in artifact.classes:
        return artifact.rule_port_map[port]
    return None


def predict_flow_rows(
    rows: list[dict[str, Any]],
    artifact: TrainedClassifierArtifact,
    k_neighbors: int = 3,
) -> list[ClassificationPrediction]:
    """Predict traffic classes and probability-like confidence scores for flow rows."""
    if not rows:
        return []

    classes = artifact.classes if artifact.classes else ["UNKNOWN"]
    results: list[ClassificationPrediction] = []

    for row in rows:
        if artifact.model_type == "majority_class":
            # Highest weight or most frequent class in training
            top_cls = sorted(
                classes,
                key=lambda c: (-1.0 / max(artifact.class_weights.get(c, 1.0), 1e-6), c),
            )[0]
            probs = {c: (1.0 if c == top_cls else 0.0) for c in classes}
            results.append(
                ClassificationPrediction(
                    predicted_class=top_cls,
                    class_confidence=1.0,
                    class_probabilities=probs,
                    model_version=artifact.model_version,
                )
            )
            continue

        if artifact.model_type == "rule_baseline":
            rule_cls = _rule_predict_label(row, artifact)
            chosen = rule_cls if rule_cls else ("BENIGN" if "BENIGN" in classes else classes[0])
            probs = {c: (0.85 if c == chosen else 0.15 / max(len(classes) - 1, 1)) for c in classes}
            # Normalize cleanly
            total_p = sum(probs.values()) or 1.0
            probs = {c: round(v / total_p, 6) for c, v in probs.items()}
            results.append(
                ClassificationPrediction(
                    predicted_class=chosen,
                    class_confidence=round(probs[chosen], 6),
                    class_probabilities=probs,
                    model_version=artifact.model_version,
                )
            )
            continue

        # weighted_knn_baseline
        vec = transform_row_features(row, artifact)
        scored_neighbors: list[tuple[float, str]] = []
        for sample in artifact.training_samples:
            s_vec = sample["features"]
            s_lbl = str(sample["label"])
            dist_sq = sum((a - b) ** 2 for a, b in zip(vec, s_vec))
            dist = math.sqrt(dist_sq)
            weight = artifact.class_weights.get(s_lbl, 1.0) / (dist + 1e-3)
            scored_neighbors.append((weight, s_lbl))

        scored_neighbors.sort(key=lambda item: (-item[0], item[1]))
        top_k = scored_neighbors[: max(1, min(k_neighbors, len(scored_neighbors)))]

        raw_scores: dict[str, float] = {c: 0.0 for c in classes}
        for w, lbl in top_k:
            raw_scores[lbl] = raw_scores.get(lbl, 0.0) + w

        total_score = sum(raw_scores.values())
        if total_score <= 0.0:
            probs = {c: round(1.0 / len(classes), 6) for c in classes}
        else:
            probs = {c: round(raw_scores[c] / total_score, 6) for c in classes}

        best_cls = sorted(classes, key=lambda c: (-probs[c], c))[0]
        results.append(
            ClassificationPrediction(
                predicted_class=best_cls,
                class_confidence=round(probs[best_cls], 6),
                class_probabilities=probs,
                model_version=artifact.model_version,
            )
        )

    return results