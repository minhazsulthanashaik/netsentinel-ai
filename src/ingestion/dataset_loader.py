# from __future__ import annotations

# from dataclasses import dataclass
# from pathlib import Path
# from typing import Iterable
# import pandas as pd


# @dataclass(frozen=True)
# class LoadedDataset:
#     data: pd.DataFrame
#     dataset_name: str
#     source_path: Path
#     row_count: int


# def load_csv_flows(
#     path: str | Path,
#     dataset_name: str = "CIC-IDS2017",
#     nrows: int | None = None,
#     usecols: Iterable[str] | None = None,
# ) -> LoadedDataset:
#     """Load network flow records from a CSV file with normalized column names."""
#     csv_path = Path(path)
#     if not csv_path.exists():
#         raise FileNotFoundError(f"Dataset file not found: {csv_path}")
#     if not csv_path.is_file():
#         raise ValueError(f"Expected a file path, got directory: {csv_path}")

#     df = pd.read_csv(csv_path, nrows=nrows, usecols=usecols, low_memory=False)
#     df.columns = [str(col).strip() for col in df.columns]

#     return LoadedDataset(
#         data=df,
#         dataset_name=dataset_name,
#         source_path=csv_path.resolve(),
#         row_count=len(df),
#     )

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class LoadedDataset:
    rows: list[dict[str, str]]
    dataset_name: str
    source_path: Path
    row_count: int


def load_csv_flows(
    path: str | Path,
    dataset_name: str = "CIC-IDS2017",
    nrows: int | None = None,
    usecols: Iterable[str] | None = None,
) -> LoadedDataset:
    """Load network flow records from a CSV file with trimmed column headers."""
    csv_path = Path(path)
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {csv_path}")
    if not csv_path.is_file():
        raise ValueError(f"Expected a file path, got directory: {csv_path}")

    selected_cols = {str(c).strip() for c in usecols} if usecols is not None else None
    rows: list[dict[str, str]] = []

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            return LoadedDataset(
                rows=[],
                dataset_name=dataset_name,
                source_path=csv_path.resolve(),
                row_count=0,
            )

        trimmed_fieldnames = [str(col).strip() for col in reader.fieldnames]
        for raw_row in reader:
            cleaned_row: dict[str, str] = {}
            for orig_key, trimmed_key in zip(reader.fieldnames, trimmed_fieldnames):
                if orig_key is None:
                    continue
                if selected_cols is not None and trimmed_key not in selected_cols:
                    continue
                val = raw_row.get(orig_key, "")
                cleaned_row[trimmed_key] = "" if val is None else str(val).strip()
            rows.append(cleaned_row)
            if nrows is not None and len(rows) >= nrows:
                break

    return LoadedDataset(
        rows=rows,
        dataset_name=dataset_name,
        source_path=csv_path.resolve(),
        row_count=len(rows),
    )