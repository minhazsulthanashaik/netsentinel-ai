# from __future__ import annotations

# from dataclasses import dataclass, field
# from typing import Any
# import numpy as np
# import pandas as pd

# from src.features.schema_mapper import get_canonical_feature_specs


# @dataclass
# class ValidationReport:
#     row_count: int
#     duplicate_rows: int
#     missing_rates: dict[str, float] = field(default_factory=dict)
#     issues: list[str] = field(default_factory=list)
#     warnings: list[str] = field(default_factory=list)

#     @property
#     def is_valid(self) -> bool:
#         return len(self.issues) == 0


# def validate_canonical_flows(
#     df: pd.DataFrame,
#     schema: dict[str, Any],
#     max_missing_rate_warning: float = 0.20,
#     strict: bool = False,
# ) -> ValidationReport:
#     """Validate a canonical flow DataFrame against feature_schema.yaml rules."""
#     row_count = len(df)
#     dup_count = int(df.duplicated().sum()) if row_count > 0 else 0
#     report = ValidationReport(row_count=row_count, duplicate_rows=dup_count)

#     if row_count == 0:
#         report.issues.append("Dataset contains 0 rows.")
#         if strict:
#             raise ValueError("Validation failed: dataset contains 0 rows.")
#         return report

#     specs = get_canonical_feature_specs(schema)
#     for spec in specs:
#         name = spec["name"]
#         if name not in df.columns:
#             report.issues.append(f"Missing canonical column: '{name}'")
#             continue

#         col = df[name]
#         dtype = spec.get("dtype", "float64")

#         # Replace +/-inf with NaN before measuring missingness on numeric columns
#         if dtype in {"float64", "int64"}:
#             numeric_col = pd.to_numeric(col, errors="coerce")
#             inf_mask = np.isinf(numeric_col.to_numpy(dtype="float64", na_value=np.nan))
#             inf_count = int(np.sum(inf_mask))
#             if inf_count > 0:
#                 report.warnings.append(f"Column '{name}' contains {inf_count} infinite value(s).")
#                 col = numeric_col.mask(inf_mask, np.nan)
#             else:
#                 col = numeric_col

#         null_rate = float(col.isna().mean())
#         report.missing_rates[name] = round(null_rate, 6)

#         if not spec.get("nullable", True) and null_rate > 0.0:
#             report.issues.append(
#                 f"Non-nullable column '{name}' has missing/invalid rate {null_rate:.2%}."
#             )
#         elif null_rate > max_missing_rate_warning:
#             report.warnings.append(
#                 f"Column '{name}' missing rate {null_rate:.2%} exceeds {max_missing_rate_warning:.0%}."
#             )

#         if "min_value" in spec and spec["min_value"] is not None and dtype in {"float64", "int64"}:
#             min_val = float(spec["min_value"])
#             below_min = int((pd.to_numeric(col, errors="coerce") < min_val).sum())
#             if below_min > 0:
#                 report.issues.append(
#                     f"Column '{name}' has {below_min} value(s) below min_value={min_val}."
#                 )

#         if "max_value" in spec and spec["max_value"] is not None and dtype in {"float64", "int64"}:
#             max_val = float(spec["max_value"])
#             above_max = int((pd.to_numeric(col, errors="coerce") > max_val).sum())
#             if above_max > 0:
#                 report.issues.append(
#                     f"Column '{name}' has {above_max} value(s) above max_value={max_val}."
#                 )

#         if "allowed_values" in spec and spec["allowed_values"]:
#             allowed = set(spec["allowed_values"])
#             non_null_vals = col.dropna().astype(str)
#             invalid_vals = set(non_null_vals.unique()) - allowed
#             if invalid_vals:
#                 report.issues.append(
#                     f"Column '{name}' contains disallowed values: {sorted(invalid_vals)}."
#                 )

#     if dup_count > 0:
#         report.warnings.append(f"Found {dup_count} duplicate row(s).")

#     if strict and not report.is_valid:
#         raise ValueError("Canonical flow validation failed:\n" + "\n".join(report.issues))

#     return report

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
from typing import Any

from src.features.schema_mapper import get_canonical_feature_specs


@dataclass
class ValidationReport:
    row_count: int
    duplicate_rows: int
    missing_rates: dict[str, float] = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return len(self.issues) == 0


def validate_canonical_flows(
    rows: list[dict[str, Any]],
    schema: dict[str, Any],
    max_missing_rate_warning: float = 0.20,
    strict: bool = False,
) -> ValidationReport:
    """Validate canonical flow records against feature_schema.yaml rules."""
    row_count = len(rows)
    seen_signatures = set()
    dup_count = 0
    for r in rows:
        sig = json.dumps(r, sort_keys=True, default=str)
        if sig in seen_signatures:
            dup_count += 1
        else:
            seen_signatures.add(sig)

    report = ValidationReport(row_count=row_count, duplicate_rows=dup_count)

    if row_count == 0:
        report.issues.append("Dataset contains 0 rows.")
        if strict:
            raise ValueError("Validation failed: dataset contains 0 rows.")
        return report

    specs = get_canonical_feature_specs(schema)
    for spec in specs:
        name = spec["name"]
        dtype = spec.get("dtype", "float64")

        if any(name not in r for r in rows):
            report.issues.append(f"Missing canonical column: '{name}'")
            continue

        values = [r[name] for r in rows]
        inf_count = 0
        missing_or_inf = 0
        non_null_vals: list[Any] = []

        for val in values:
            if val is None:
                missing_or_inf += 1
                continue
            if dtype in {"float64", "int64"} and isinstance(val, (int, float)):
                if math.isinf(float(val)):
                    inf_count += 1
                    missing_or_inf += 1
                    continue
                if math.isnan(float(val)):
                    missing_or_inf += 1
                    continue
            non_null_vals.append(val)

        if inf_count > 0:
            report.warnings.append(f"Column '{name}' contains {inf_count} infinite value(s).")

        null_rate = missing_or_inf / row_count
        report.missing_rates[name] = round(null_rate, 6)

        if not spec.get("nullable", True) and null_rate > 0.0:
            report.issues.append(
                f"Non-nullable column '{name}' has missing/invalid rate {null_rate:.2%}."
            )
        elif null_rate > max_missing_rate_warning:
            report.warnings.append(
                f"Column '{name}' missing rate {null_rate:.2%} exceeds {max_missing_rate_warning:.0%}."
            )

        if "min_value" in spec and spec["min_value"] is not None and dtype in {"float64", "int64"}:
            min_val = float(spec["min_value"])
            below_min = sum(
                1 for v in non_null_vals if isinstance(v, (int, float)) and float(v) < min_val
            )
            if below_min > 0:
                report.issues.append(
                    f"Column '{name}' has {below_min} value(s) below min_value={min_val}."
                )

        if "max_value" in spec and spec["max_value"] is not None and dtype in {"float64", "int64"}:
            max_val = float(spec["max_value"])
            above_max = sum(
                1 for v in non_null_vals if isinstance(v, (int, float)) and float(v) > max_val
            )
            if above_max > 0:
                report.issues.append(
                    f"Column '{name}' has {above_max} value(s) above max_value={max_val}."
                )

        if "allowed_values" in spec and spec["allowed_values"]:
            allowed = set(spec["allowed_values"])
            invalid_vals = sorted({str(v) for v in non_null_vals if str(v) not in allowed})
            if invalid_vals:
                report.issues.append(
                    f"Column '{name}' contains disallowed values: {invalid_vals}."
                )

    if dup_count > 0:
        report.warnings.append(f"Found {dup_count} duplicate row(s).")

    if strict and not report.is_valid:
        raise ValueError("Canonical flow validation failed:\n" + "\n".join(report.issues))

    return report