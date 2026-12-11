from pathlib import Path
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_yaml(relative_path: str) -> dict:
    path = REPO_ROOT / relative_path
    assert path.exists(), f"Missing required Phase 0 file: {relative_path}"
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    assert isinstance(data, dict), f"Expected top-level mapping in {relative_path}"
    return data


def test_feature_schema_contract():
    schema = _load_yaml("configs/feature_schema.yaml")
    assert schema.get("primary_dataset") == "CIC-IDS2017"

    groups = schema.get("canonical_features", {})
    expected_groups = {
        "flow_volume",
        "timing",
        "packet_shape",
        "tcp_behavior",
        "protocol_context",
    }
    assert expected_groups.issubset(set(groups.keys()))

    seen_names = set()
    for group_name, features in groups.items():
        assert isinstance(features, list) and len(features) > 0, f"Empty group: {group_name}"
        for feat in features:
            name = feat.get("name")
            assert name, f"Feature missing 'name' in {group_name}"
            assert name not in seen_names, f"Duplicate feature name: {name}"
            seen_names.add(name)
            assert feat.get("dtype"), f"Feature '{name}' missing 'dtype'"
            assert "nullable" in feat, f"Feature '{name}' missing 'nullable'"


def test_thresholds_and_lifecycle_contract():
    thresholds = _load_yaml("configs/thresholds.yaml")
    policy = thresholds.get("severity_policy", {})
    assert policy.get("levels") == ["informational", "low", "medium", "high"]
    assert policy.get("default_level") in policy.get("levels", [])

    lifecycle = thresholds.get("alert_lifecycle", {})
    expected_statuses = {
        "new",
        "investigating",
        "benign/false positive",
        "confirmed",
        "closed",
    }
    assert set(lifecycle.get("allowed_review_statuses", [])) == expected_statuses
    assert lifecycle.get("initial_status") in expected_statuses


def test_model_config_contract():
    model_cfg = _load_yaml("configs/model_config.yaml")
    split_cfg = model_cfg.get("split_strategy", {})
    assert split_cfg.get("never_resample_test_set") is True
    assert split_cfg.get("fit_preprocessors_on_train_only") is True

    supervised = model_cfg.get("supervised_models", {})
    assert "random_forest" in supervised.get("baselines", [])
    assert supervised.get("primary_candidate") == "xgboost"

    unsupervised = model_cfg.get("unsupervised_models", {})
    assert unsupervised.get("baseline") == "isolation_forest"


def test_phase0_docs_exist():
    required_docs = [
        "README.md",
        "docs/threat_taxonomy.md",
        "docs/data_card.md",
        "docs/privacy_and_safety.md",
    ]
    for doc in required_docs:
        path = REPO_ROOT / doc
        assert path.exists(), f"Missing documentation file: {doc}"
        assert path.stat().st_size > 0, f"Documentation file is empty: {doc}"