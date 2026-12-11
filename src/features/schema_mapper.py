# from __future__ import annotations

# from pathlib import Path
# from typing import Any
# import numpy as np
# import pandas as pd
# import yaml


# _PROTOCOL_MAP: dict[str, str] = {
#     "6": "TCP",
#     "6.0": "TCP",
#     "TCP": "TCP",
#     "17": "UDP",
#     "17.0": "UDP",
#     "UDP": "UDP",
#     "1": "ICMP",
#     "1.0": "ICMP",
#     "ICMP": "ICMP",
# }


# def load_feature_schema(schema_path: str | Path) -> dict[str, Any]:
#     path = Path(schema_path)
#     with path.open("r", encoding="utf-8") as handle:
#         schema = yaml.safe_load(handle)
#     if not isinstance(schema, dict) or "canonical_features" not in schema:
#         raise ValueError(f"Invalid feature schema structure in {path}")
#     return schema


# def get_canonical_feature_specs(schema: dict[str, Any]) -> list[dict[str, Any]]:
#     specs: list[dict[str, Any]] = []
#     for _, group_features in schema["canonical_features"].items():
#         for spec in group_features:
#             specs.append(spec)
#     return specs


# def _normalize_protocol_series(series: pd.Series) -> pd.Series:
#     def _map_val(val: Any) -> str:
#         if pd.isna(val):
#             return "OTHER"
#         key = str(val).strip().upper()
#         return _PROTOCOL_MAP.get(key, "OTHER")

#     return series.map(_map_val).astype("string")


# def map_to_canonical_features(
#     df: pd.DataFrame,
#     schema: dict[str, Any],
#     dataset_name: str = "CIC-IDS2017",
#     label_column_candidates: tuple[str, ...] = ("Label", "label", "attack_cat"),
#     strict_missing: bool = False,
# ) -> pd.DataFrame:
#     """Map raw flow columns into canonical features defined in feature_schema.yaml."""
#     source_key_map = {
#         "CIC-IDS2017": "cic_ids2017_source",
#         "UNSW-NB15": "unsw_nb15_source",
#         "TON_IoT": "ton_iot_source",
#     }
#     source_field = source_key_map.get(dataset_name, "cic_ids2017_source")

#     specs = get_canonical_feature_specs(schema)
#     mapped = pd.DataFrame(index=df.index)

#     for spec in specs:
#         feat_name = spec["name"]
#         dtype = spec.get("dtype", "float64")
#         raw_source = spec.get(source_field)

#         if feat_name == "total_flow_bytes":
#             if "fwd_bytes" in mapped.columns and "bwd_bytes" in mapped.columns:
#                 mapped[feat_name] = (
#                     pd.to_numeric(mapped["fwd_bytes"], errors="coerce")
#                     + pd.to_numeric(mapped["bwd_bytes"], errors="coerce")
#                 )
#             else:
#                 mapped[feat_name] = np.nan
#             continue

#         if not raw_source or str(raw_source).startswith("derived") or raw_source == "null_if_unavailable":
#             if strict_missing and not spec.get("nullable", True):
#                 raise ValueError(f"Non-nullable feature '{feat_name}' cannot be derived for {dataset_name}")
#             mapped[feat_name] = np.nan
#             continue

#         col_name = str(raw_source).strip()
#         if col_name not in df.columns:
#             if strict_missing and not spec.get("nullable", True):
#                 raise KeyError(f"Required source column '{col_name}' for '{feat_name}' not found")
#             mapped[feat_name] = np.nan
#             continue

#         series = df[col_name]
#         if feat_name == "protocol":
#             mapped[feat_name] = _normalize_protocol_series(series)
#         elif dtype == "float64":
#             mapped[feat_name] = pd.to_numeric(series, errors="coerce").astype("float64")
#         elif dtype == "int64":
#             numeric = pd.to_numeric(series, errors="coerce")
#             mapped[feat_name] = numeric.astype("Int64")
#         else:
#             mapped[feat_name] = series.astype("string")

#     for candidate in label_column_candidates:
#         if candidate in df.columns:
#             mapped["raw_label"] = df[candidate].astype("string").str.strip()
#             break

#     return mapped

from __future__ import annotations

import math
from pathlib import Path
from typing import Any
import yaml


_PROTOCOL_MAP: dict[str, str] = {
    "6": "TCP",
    "6.0": "TCP",
    "TCP": "TCP",
    "17": "UDP",
    "17.0": "UDP",
    "UDP": "UDP",
    "1": "ICMP",
    "1.0": "ICMP",
    "ICMP": "ICMP",
}


def load_feature_schema(schema_path: str | Path) -> dict[str, Any]:
    path = Path(schema_path)
    with path.open("r", encoding="utf-8") as handle:
        schema = yaml.safe_load(handle)
    if not isinstance(schema, dict) or "canonical_features" not in schema:
        raise ValueError(f"Invalid feature schema structure in {path}")
    return schema


def get_canonical_feature_specs(schema: dict[str, Any]) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for _, group_features in schema["canonical_features"].items():
        for spec in group_features:
            specs.append(spec)
    return specs


def _parse_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        num = float(val)
    except (ValueError, TypeError):
        return None
    if math.isnan(num):
        return None
    return num


def _parse_int(val: Any) -> int | None:
    num = _parse_float(val)
    if num is None or math.isinf(num):
        return None
    if not num.is_integer():
        return None
    return int(num)


def _normalize_protocol(val: Any) -> str:
    if val is None or val == "":
        return "OTHER"
    key = str(val).strip().upper()
    return _PROTOCOL_MAP.get(key, "OTHER")


def map_to_canonical_features(
    rows: list[dict[str, Any]],
    schema: dict[str, Any],
    dataset_name: str = "CIC-IDS2017",
    label_column_candidates: tuple[str, ...] = ("Label", "label", "attack_cat"),
    strict_missing: bool = False,
) -> list[dict[str, Any]]:
    """Map raw flow rows into canonical features defined in feature_schema.yaml."""
    source_key_map = {
        "CIC-IDS2017": "cic_ids2017_source",
        "UNSW-NB15": "unsw_nb15_source",
        "TON_IoT": "ton_iot_source",
    }
    source_field = source_key_map.get(dataset_name, "cic_ids2017_source")
    specs = get_canonical_feature_specs(schema)
    mapped_rows: list[dict[str, Any]] = []

    for row in rows:
        record: dict[str, Any] = {}

        for spec in specs:
            feat_name = spec["name"]
            dtype = spec.get("dtype", "float64")
            raw_source = spec.get(source_field)

            if feat_name == "total_flow_bytes":
                fwd = record.get("fwd_bytes")
                bwd = record.get("bwd_bytes")
                if isinstance(fwd, (int, float)) and isinstance(bwd, (int, float)):
                    if math.isinf(fwd) or math.isinf(bwd):
                        record[feat_name] = float("inf")
                    else:
                        record[feat_name] = float(fwd + bwd)
                else:
                    record[feat_name] = None
                continue

            if not raw_source or str(raw_source).startswith("derived") or raw_source == "null_if_unavailable":
                if strict_missing and not spec.get("nullable", True):
                    raise ValueError(f"Non-nullable feature '{feat_name}' cannot be derived for {dataset_name}")
                record[feat_name] = None
                continue

            col_name = str(raw_source).strip()
            if col_name not in row:
                if strict_missing and not spec.get("nullable", True):
                    raise KeyError(f"Required source column '{col_name}' for '{feat_name}' not found")
                record[feat_name] = None
                continue

            raw_val = row[col_name]
            if feat_name == "protocol":
                record[feat_name] = _normalize_protocol(raw_val)
            elif dtype == "float64":
                record[feat_name] = _parse_float(raw_val)
            elif dtype == "int64":
                record[feat_name] = _parse_int(raw_val)
            else:
                record[feat_name] = None if raw_val == "" else str(raw_val).strip()

        for candidate in label_column_candidates:
            if candidate in row:
                lbl = "" if row[candidate] is None else str(row[candidate]).strip()
                record["raw_label"] = lbl if lbl else None
                break

        mapped_rows.append(record)

    return mapped_rows