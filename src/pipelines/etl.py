# from __future__ import annotations

# from dataclasses import dataclass
# from datetime import datetime, timezone
# import json
# from pathlib import Path
# from typing import Any
# import numpy as np
# import pandas as pd

# from src.features.schema_mapper import load_feature_schema, map_to_canonical_features
# from src.pipelines.validate import ValidationReport, validate_canonical_flows


# @dataclass
# class ETLResult:
#     train_path: Path
#     val_path: Path
#     test_path: Path
#     manifest_path: Path
#     validation_report: ValidationReport
#     counts: dict[str, int]


# def normalize_threat_label(raw_label: Any) -> str:
#     """Map raw dataset labels into the Phase 0 threat taxonomy."""
#     if raw_label is None or pd.isna(raw_label):
#         return "UNKNOWN"
#     text = str(raw_label).strip().lower()
#     if not text or text in {"unknown", "nan", "none"}:
#         return "UNKNOWN"
#     if "benign" in text or "normal" in text:
#         return "BENIGN"
#     if "portscan" in text or "scan" in text or "recon" in text:
#         return "RECON_SCAN"
#     if "brute" in text or "patator" in text or "ssh" in text or "ftp" in text:
#         return "BRUTE_FORCE"
#     if "ddos" in text or "dos" in text or "slowloris" in text or "hulk" in text or "goldeneye" in text:
#         return "DOS_DDOS"
#     if "bot" in text or "c2" in text:
#         return "BOTNET_C2"
#     if "heartbleed" in text or "infiltration" in text or "web attack" in text or "exploit" in text:
#         return "EXPLOIT_INTRUSION"
#     return "OTHER_MALICIOUS"


# def clean_canonical_flows(df: pd.DataFrame, schema: dict[str, Any]) -> pd.DataFrame:
#     """Replace infinite values with NaN, enforce numeric/protocol types, and drop duplicates."""
#     cleaned = df.copy()
#     numeric_cols = [
#         spec["name"]
#         for group in schema["canonical_features"].values()
#         for spec in group
#         if spec.get("dtype") in {"float64", "int64"} and spec["name"] in cleaned.columns
#     ]

#     for col in numeric_cols:
#         s = pd.to_numeric(cleaned[col], errors="coerce")
#         s = s.mask(np.isinf(s.to_numpy(dtype="float64", na_value=np.nan)), np.nan)
#         cleaned[col] = s

#     if "raw_label" in cleaned.columns:
#         cleaned["threat_label"] = cleaned["raw_label"].map(normalize_threat_label).astype("string")
#     elif "threat_label" not in cleaned.columns:
#         cleaned["threat_label"] = pd.Series(["UNKNOWN"] * len(cleaned), index=cleaned.index, dtype="string")

#     cleaned = cleaned.drop_duplicates().reset_index(drop=True)
#     return cleaned


# def split_train_val_test(
#     df: pd.DataFrame,
#     train_ratio: float = 0.70,
#     val_ratio: float = 0.15,
#     order_or_group_col: str | None = None,
#     seed: int = 42,
# ) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
#     """Split deterministically without random row shuffling when ordered/grouped; else stratified/seeded."""
#     if not (0.0 < train_ratio < 1.0) or not (0.0 <= val_ratio < 1.0):
#         raise ValueError("train_ratio and val_ratio must be valid proportions.")
#     if train_ratio + val_ratio >= 1.0:
#         raise ValueError("train_ratio + val_ratio must be strictly less than 1.0.")

#     if order_or_group_col and order_or_group_col in df.columns:
#         ordered = df.sort_values(by=order_or_group_col, kind="mergesort").reset_index(drop=True)
#     else:
#         # Deterministic permutation without external mutability
#         rng = np.random.default_rng(seed)
#         perm = rng.permutation(len(df))
#         ordered = df.iloc[perm].reset_index(drop=True)

#     n = len(ordered)
#     train_end = int(n * train_ratio)
#     val_end = train_end + int(n * val_ratio)

#     train_df = ordered.iloc[:train_end].reset_index(drop=True)
#     val_df = ordered.iloc[train_end:val_end].reset_index(drop=True)
#     test_df = ordered.iloc[val_end:].reset_index(drop=True)
#     return train_df, val_df, test_df


# def run_phase1_etl(
#     raw_df: pd.DataFrame,
#     schema_path: str | Path = "configs/feature_schema.yaml",
#     output_dir: str | Path = "data/processed",
#     dataset_name: str = "CIC-IDS2017",
#     dataset_version: str = "v0.1.0-phase1",
#     order_or_group_col: str | None = None,
#     strict_validation: bool = False,
# ) -> ETLResult:
#     """Execute Phase 1 ETL: map -> clean -> validate -> split -> persist versioned artifacts."""
#     schema = load_feature_schema(schema_path)
#     mapped = map_to_canonical_features(raw_df, schema, dataset_name=dataset_name)
#     cleaned = clean_canonical_flows(mapped, schema)
#     report = validate_canonical_flows(cleaned, schema, strict=strict_validation)

#     train_df, val_df, test_df = split_train_val_test(
#         cleaned,
#         order_or_group_col=order_or_group_col,
#     )

#     out_dir = Path(output_dir) / dataset_version
#     out_dir.mkdir(parents=True, exist_ok=True)

#     train_path = out_dir / "train.parquet"
#     val_path = out_dir / "val.parquet"
#     test_path = out_dir / "test.parquet"
#     manifest_path = out_dir / "manifest.json"

#     train_df.to_parquet(train_path, index=False)
#     val_df.to_parquet(val_path, index=False)
#     test_df.to_parquet(test_path, index=False)

#     manifest = {
#         "dataset_name": dataset_name,
#         "dataset_version": dataset_version,
#         "schema_version": schema.get("schema_version"),
#         "created_at": datetime.now(timezone.utc).isoformat(),
#         "order_or_group_col": order_or_group_col,
#         "split_policy": "non_random_ordered_or_seeded_no_test_resampling",
#         "counts": {
#             "total_clean": len(cleaned),
#             "train": len(train_df),
#             "validation": len(val_df),
#             "test": len(test_df),
#         },
#         "label_distribution_clean": cleaned["threat_label"].value_counts(dropna=False).to_dict(),
#         "validation_summary": {
#             "is_valid": report.is_valid,
#             "duplicate_rows_before_clean": report.duplicate_rows,
#             "issues": report.issues,
#             "warnings": report.warnings,
#         },
#     }
#     manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

#     return ETLResult(
#         train_path=train_path,
#         val_path=val_path,
#         test_path=test_path,
#         manifest_path=manifest_path,
#         validation_report=report,
#         counts=manifest["counts"],
#     )

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import random
from typing import Any

from src.features.schema_mapper import load_feature_schema, map_to_canonical_features
from src.pipelines.validate import ValidationReport, validate_canonical_flows


@dataclass
class ETLResult:
    train_path: Path
    val_path: Path
    test_path: Path
    manifest_path: Path
    validation_report: ValidationReport
    counts: dict[str, int]


def normalize_threat_label(raw_label: Any) -> str:
    """Map raw dataset labels into the Phase 0 threat taxonomy."""
    if raw_label is None:
        return "UNKNOWN"
    text = str(raw_label).strip().lower()
    if not text or text in {"unknown", "nan", "none"}:
        return "UNKNOWN"
    if "benign" in text or "normal" in text:
        return "BENIGN"
    if "portscan" in text or "scan" in text or "recon" in text:
        return "RECON_SCAN"
    if "brute" in text or "patator" in text or "ssh" in text or "ftp" in text:
        return "BRUTE_FORCE"
    if "ddos" in text or "dos" in text or "slowloris" in text or "hulk" in text or "goldeneye" in text:
        return "DOS_DDOS"
    if "bot" in text or "c2" in text:
        return "BOTNET_C2"
    if "heartbleed" in text or "infiltration" in text or "web attack" in text or "exploit" in text:
        return "EXPLOIT_INTRUSION"
    return "OTHER_MALICIOUS"


def clean_canonical_flows(rows: list[dict[str, Any]], schema: dict[str, Any]) -> list[dict[str, Any]]:
    """Replace infinite values with None, normalize labels, and deduplicate exact rows."""
    numeric_cols = {
        spec["name"]
        for group in schema["canonical_features"].values()
        for spec in group
        if spec.get("dtype") in {"float64", "int64"}
    }

    cleaned: list[dict[str, Any]] = []
    seen = set()

    for row in rows:
        item = dict(row)
        for col in numeric_cols:
            if col in item and isinstance(item[col], (int, float)):
                if math.isnan(float(item[col])) or math.isinf(float(item[col])):
                    item[col] = None

        if "raw_label" in item:
            item["threat_label"] = normalize_threat_label(item["raw_label"])
        elif "threat_label" not in item:
            item["threat_label"] = "UNKNOWN"

        sig = json.dumps(item, sort_keys=True, default=str)
        if sig not in seen:
            seen.add(sig)
            cleaned.append(item)

    return cleaned


def split_train_val_test(
    rows: list[dict[str, Any]],
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    order_or_group_col: str | None = None,
    seed: int = 42,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Split deterministically without random row shuffling when ordered/grouped; else seeded."""
    if not (0.0 < train_ratio < 1.0) or not (0.0 <= val_ratio < 1.0):
        raise ValueError("train_ratio and val_ratio must be valid proportions.")
    if train_ratio + val_ratio >= 1.0:
        raise ValueError("train_ratio + val_ratio must be strictly less than 1.0.")

    if order_or_group_col and all(order_or_group_col in r for r in rows):
        ordered = sorted(rows, key=lambda r: (r[order_or_group_col] is None, r[order_or_group_col]))
    else:
        ordered = list(rows)
        rng = random.Random(seed)
        rng.shuffle(ordered)

    n = len(ordered)
    train_end = int(n * train_ratio)
    val_end = train_end + int(n * val_ratio)

    return ordered[:train_end], ordered[train_end:val_end], ordered[val_end:]


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for r in rows:
            handle.write(json.dumps(r, default=str) + "\n")


def run_phase1_etl(
    raw_rows: list[dict[str, Any]],
    schema_path: str | Path = "configs/feature_schema.yaml",
    output_dir: str | Path = "data/processed",
    dataset_name: str = "CIC-IDS2017",
    dataset_version: str = "v0.1.0-phase1",
    order_or_group_col: str | None = None,
    strict_validation: bool = False,
) -> ETLResult:
    """Execute Phase 1 ETL: map -> clean -> validate -> split -> persist versioned artifacts."""
    schema = load_feature_schema(schema_path)
    mapped = map_to_canonical_features(raw_rows, schema, dataset_name=dataset_name)
    cleaned = clean_canonical_flows(mapped, schema)
    report = validate_canonical_flows(cleaned, schema, strict=strict_validation)

    train_rows, val_rows, test_rows = split_train_val_test(
        cleaned,
        order_or_group_col=order_or_group_col,
    )

    out_dir = Path(output_dir) / dataset_version
    out_dir.mkdir(parents=True, exist_ok=True)

    train_path = out_dir / "train.jsonl"
    val_path = out_dir / "val.jsonl"
    test_path = out_dir / "test.jsonl"
    manifest_path = out_dir / "manifest.json"

    _write_jsonl(train_path, train_rows)
    _write_jsonl(val_path, val_rows)
    _write_jsonl(test_path, test_rows)

    label_counts = dict(Counter(r.get("threat_label", "UNKNOWN") for r in cleaned))

    manifest = {
        "dataset_name": dataset_name,
        "dataset_version": dataset_version,
        "schema_version": schema.get("schema_version"),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "order_or_group_col": order_or_group_col,
        "split_policy": "non_random_ordered_or_seeded_no_test_resampling",
        "counts": {
            "total_clean": len(cleaned),
            "train": len(train_rows),
            "validation": len(val_rows),
            "test": len(test_rows),
        },
        "label_distribution_clean": label_counts,
        "validation_summary": {
            "is_valid": report.is_valid,
            "duplicate_rows_before_clean": report.duplicate_rows,
            "issues": report.issues,
            "warnings": report.warnings,
        },
    }
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return ETLResult(
        train_path=train_path,
        val_path=val_path,
        test_path=test_path,
        manifest_path=manifest_path,
        validation_report=report,
        counts=manifest["counts"],
    )