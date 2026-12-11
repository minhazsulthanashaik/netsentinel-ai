# from pathlib import Path
# import pandas as pd

# from src.features.schema_mapper import load_feature_schema, map_to_canonical_features
# from src.ingestion.dataset_loader import load_csv_flows
# from src.pipelines.etl import normalize_threat_label, run_phase1_etl, split_train_val_test
# from src.pipelines.validate import validate_canonical_flows

# REPO_ROOT = Path(__file__).resolve().parents[2]


# def _sample_cic_like_df() -> pd.DataFrame:
#     return pd.DataFrame(
#         {
#             " Total Fwd Packets ": [10, 2, 100, 10],
#             "Total Backward Packets": [8, 1, 0, 8],
#             "Total Length of Fwd Packets": [1200.0, 120.0, 6400.0, 1200.0],
#             "Total Length of Bwd Packets": [900.0, 60.0, 0.0, 900.0],
#             "Flow Duration": [50000.0, 1200.0, 100.0, 50000.0],
#             "Flow Packets/s": [360.0, 2500.0, float("inf"), 360.0],
#             "Flow Bytes/s": [42000.0, 150000.0, 64000000.0, 42000.0],
#             "Fwd IAT Mean": [5500.0, 1200.0, 1.0, 5500.0],
#             "Bwd IAT Mean": [6000.0, 0.0, 0.0, 6000.0],
#             "Packet Length Mean": [110.5, 60.0, 64.0, 110.5],
#             "Max Packet Length": [500.0, 60.0, 64.0, 500.0],
#             "Min Packet Length": [40.0, 60.0, 64.0, 40.0],
#             "Packet Length Std": [95.2, 0.0, 0.0, 95.2],
#             "SYN Flag Count": [1, 1, 50, 1],
#             "ACK Flag Count": [8, 1, 0, 8],
#             "RST Flag Count": [0, 0, 10, 0],
#             "Protocol": [6, 6, 6, 6],
#             "Destination Port": [443, 22, 80, 443],
#             "Label": ["BENIGN", "SSH-Patator", "DDoS", "BENIGN"],
#         }
#     )


# def test_load_csv_and_map_schema(tmp_path: Path):
#     csv_file = tmp_path / "sample_flows.csv"
#     raw = _sample_cic_like_df()
#     raw.to_csv(csv_file, index=False)

#     loaded = load_csv_flows(csv_file, dataset_name="CIC-IDS2017")
#     assert loaded.row_count == 4

#     schema = load_feature_schema(REPO_ROOT / "configs/feature_schema.yaml")
#     mapped = map_to_canonical_features(loaded.data, schema, dataset_name="CIC-IDS2017")

#     assert "fwd_packets" in mapped.columns
#     assert "total_flow_bytes" in mapped.columns
#     assert mapped.loc[0, "total_flow_bytes"] == 2100.0
#     assert mapped.loc[0, "protocol"] == "TCP"
#     assert normalize_threat_label(mapped.loc[1, "raw_label"]) == "BRUTE_FORCE"
#     assert normalize_threat_label(mapped.loc[2, "raw_label"]) == "DOS_DDOS"


# def test_validation_catches_negative_values():
#     schema = load_feature_schema(REPO_ROOT / "configs/feature_schema.yaml")
#     bad_df = pd.DataFrame(
#         {
#             "fwd_packets": [-5.0],
#             "bwd_packets": [1.0],
#             "fwd_bytes": [100.0],
#             "bwd_bytes": [50.0],
#             "total_flow_bytes": [150.0],
#             "flow_duration": [10.0],
#             "flow_packets_per_sec": [100.0],
#             "flow_bytes_per_sec": [1500.0],
#             "fwd_iat_mean": [5.0],
#             "bwd_iat_mean": [5.0],
#             "pkt_len_mean": [75.0],
#             "pkt_len_max": [100.0],
#             "pkt_len_min": [50.0],
#             "pkt_len_std": [25.0],
#             "syn_flag_count": [1.0],
#             "ack_flag_count": [1.0],
#             "rst_flag_count": [0.0],
#             "protocol": ["TCP"],
#             "dst_port": [80],
#         }
#     )
#     report = validate_canonical_flows(bad_df, schema)
#     assert not report.is_valid
#     assert any("below min_value=0.0" in issue for issue in report.issues)


# def test_split_and_phase1_etl_artifacts(tmp_path: Path):
#     df = pd.DataFrame({"seq": list(range(10)), "val": list(range(10))})
#     train, val, test = split_train_val_test(df, train_ratio=0.7, val_ratio=0.2, order_or_group_col="seq")
#     assert len(train) == 7
#     assert len(val) == 2
#     assert len(test) == 1
#     assert train["seq"].max() < val["seq"].min() < test["seq"].min()

#     etl_res = run_phase1_etl(
#         raw_df=_sample_cic_like_df(),
#         schema_path=REPO_ROOT / "configs/feature_schema.yaml",
#         output_dir=tmp_path / "processed",
#         dataset_name="CIC-IDS2017",
#         dataset_version="test-v1",
#     )
#     # 4 input rows minus 1 exact duplicate = 3 clean rows
#     assert etl_res.counts["total_clean"] == 3
#     assert etl_res.train_path.exists()
#     assert etl_res.val_path.exists()
#     assert etl_res.test_path.exists()
#     assert etl_res.manifest_path.exists()


import csv
from pathlib import Path

from src.features.schema_mapper import load_feature_schema, map_to_canonical_features
from src.ingestion.dataset_loader import load_csv_flows
from src.pipelines.etl import normalize_threat_label, run_phase1_etl, split_train_val_test
from src.pipelines.validate import validate_canonical_flows

REPO_ROOT = Path(__file__).resolve().parents[2]


def _sample_cic_like_rows() -> list[dict[str, object]]:
    return [
        {
            " Total Fwd Packets ": 10,
            "Total Backward Packets": 8,
            "Total Length of Fwd Packets": 1200.0,
            "Total Length of Bwd Packets": 900.0,
            "Flow Duration": 50000.0,
            "Flow Packets/s": 360.0,
            "Flow Bytes/s": 42000.0,
            "Fwd IAT Mean": 5500.0,
            "Bwd IAT Mean": 6000.0,
            "Packet Length Mean": 110.5,
            "Max Packet Length": 500.0,
            "Min Packet Length": 40.0,
            "Packet Length Std": 95.2,
            "SYN Flag Count": 1,
            "ACK Flag Count": 8,
            "RST Flag Count": 0,
            "Protocol": 6,
            "Destination Port": 443,
            "Label": "BENIGN",
        },
        {
            " Total Fwd Packets ": 2,
            "Total Backward Packets": 1,
            "Total Length of Fwd Packets": 120.0,
            "Total Length of Bwd Packets": 60.0,
            "Flow Duration": 1200.0,
            "Flow Packets/s": 2500.0,
            "Flow Bytes/s": 150000.0,
            "Fwd IAT Mean": 1200.0,
            "Bwd IAT Mean": 0.0,
            "Packet Length Mean": 60.0,
            "Max Packet Length": 60.0,
            "Min Packet Length": 60.0,
            "Packet Length Std": 0.0,
            "SYN Flag Count": 1,
            "ACK Flag Count": 1,
            "RST Flag Count": 0,
            "Protocol": 6,
            "Destination Port": 22,
            "Label": "SSH-Patator",
        },
        {
            " Total Fwd Packets ": 100,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 6400.0,
            "Total Length of Bwd Packets": 0.0,
            "Flow Duration": 100.0,
            "Flow Packets/s": float("inf"),
            "Flow Bytes/s": 64000000.0,
            "Fwd IAT Mean": 1.0,
            "Bwd IAT Mean": 0.0,
            "Packet Length Mean": 64.0,
            "Max Packet Length": 64.0,
            "Min Packet Length": 64.0,
            "Packet Length Std": 0.0,
            "SYN Flag Count": 50,
            "ACK Flag Count": 0,
            "RST Flag Count": 10,
            "Protocol": 6,
            "Destination Port": 80,
            "Label": "DDoS",
        },
        {
            " Total Fwd Packets ": 10,
            "Total Backward Packets": 8,
            "Total Length of Fwd Packets": 1200.0,
            "Total Length of Bwd Packets": 900.0,
            "Flow Duration": 50000.0,
            "Flow Packets/s": 360.0,
            "Flow Bytes/s": 42000.0,
            "Fwd IAT Mean": 5500.0,
            "Bwd IAT Mean": 6000.0,
            "Packet Length Mean": 110.5,
            "Max Packet Length": 500.0,
            "Min Packet Length": 40.0,
            "Packet Length Std": 95.2,
            "SYN Flag Count": 1,
            "ACK Flag Count": 8,
            "RST Flag Count": 0,
            "Protocol": 6,
            "Destination Port": 443,
            "Label": "BENIGN",
        },
    ]


def test_load_csv_and_map_schema(tmp_path: Path):
    csv_file = tmp_path / "sample_flows.csv"
    raw_rows = _sample_cic_like_rows()
    headers = list(raw_rows[0].keys())
    with csv_file.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers)
        writer.writeheader()
        writer.writerows(raw_rows)

    loaded = load_csv_flows(csv_file, dataset_name="CIC-IDS2017")
    assert loaded.row_count == 4

    schema = load_feature_schema(REPO_ROOT / "configs/feature_schema.yaml")
    mapped = map_to_canonical_features(loaded.rows, schema, dataset_name="CIC-IDS2017")

    assert "fwd_packets" in mapped[0]
    assert "total_flow_bytes" in mapped[0]
    assert mapped[0]["total_flow_bytes"] == 2100.0
    assert mapped[0]["protocol"] == "TCP"
    assert normalize_threat_label(mapped[1]["raw_label"]) == "BRUTE_FORCE"
    assert normalize_threat_label(mapped[2]["raw_label"]) == "DOS_DDOS"


def test_validation_catches_negative_values():
    schema = load_feature_schema(REPO_ROOT / "configs/feature_schema.yaml")
    bad_rows = [
        {
            "fwd_packets": -5.0,
            "bwd_packets": 1.0,
            "fwd_bytes": 100.0,
            "bwd_bytes": 50.0,
            "total_flow_bytes": 150.0,
            "flow_duration": 10.0,
            "flow_packets_per_sec": 100.0,
            "flow_bytes_per_sec": 1500.0,
            "fwd_iat_mean": 5.0,
            "bwd_iat_mean": 5.0,
            "pkt_len_mean": 75.0,
            "pkt_len_max": 100.0,
            "pkt_len_min": 50.0,
            "pkt_len_std": 25.0,
            "syn_flag_count": 1.0,
            "ack_flag_count": 1.0,
            "rst_flag_count": 0.0,
            "protocol": "TCP",
            "dst_port": 80,
        }
    ]
    report = validate_canonical_flows(bad_rows, schema)
    assert not report.is_valid
    assert any("below min_value=0.0" in issue for issue in report.issues)


def test_split_and_phase1_etl_artifacts(tmp_path: Path):
    rows = [{"seq": i, "val": i} for i in range(10)]
    train, val, test = split_train_val_test(rows, train_ratio=0.7, val_ratio=0.2, order_or_group_col="seq")
    assert len(train) == 7
    assert len(val) == 2
    assert len(test) == 1
    assert max(r["seq"] for r in train) < min(r["seq"] for r in val) < min(r["seq"] for r in test)

    etl_res = run_phase1_etl(
        raw_rows=_sample_cic_like_rows(),
        schema_path=REPO_ROOT / "configs/feature_schema.yaml",
        output_dir=tmp_path / "processed",
        dataset_name="CIC-IDS2017",
        dataset_version="test-v1",
    )
    assert etl_res.counts["total_clean"] == 3
    assert etl_res.train_path.exists()
    assert etl_res.val_path.exists()
    assert etl_res.test_path.exists()
    assert etl_res.manifest_path.exists()