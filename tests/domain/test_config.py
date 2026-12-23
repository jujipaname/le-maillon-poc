import json
import re
import uuid

import pytest
from pydantic import ValidationError

from le_maillon.config import (
    EconomyConfig,
    NetworkConfig,
    PruningConfig,
    SimulatorConfig,
)

EXPECTED_ECONOMY = {
    "monthly_injection_eurc": 20000,
    "exit_fee_pct": 3,
    "monthly_reconversion_quota_pct": 100,
    "lock_duration_days": 0,
    "b2b_bonus_pct": 0,
    "local_density_pct": 35,
    "simulation_months": 24,
}

EXPECTED_NETWORK = {
    "users": 15000,
    "merchant_rpi": 80,
    "citizen_rpi": 250,
    "availability_pct": 85,
    "malicious_pct": 12,
    "sybil_bond_pct": 70,
    "committee_size": 70,
}

ECONOMY_BOUNDS = [
    ("monthly_injection_eurc", 5000, 100000),
    ("exit_fee_pct", 0, 10),
    ("monthly_reconversion_quota_pct", 10, 100),
    ("lock_duration_days", 0, 90),
    ("b2b_bonus_pct", 0, 3),
    ("local_density_pct", 10, 80),
    ("simulation_months", 6, 36),
]

NETWORK_BOUNDS = [
    ("users", 500, 100000),
    ("merchant_rpi", 4, 1000),
    ("citizen_rpi", 0, 5000),
    ("availability_pct", 50, 99),
    ("malicious_pct", 0, 45),
    ("sybil_bond_pct", 0, 100),
    ("committee_size", 20, 300),
]

BOUNDED_FIELDS = [
    (EconomyConfig, field, minimum, maximum)
    for field, minimum, maximum in ECONOMY_BOUNDS
] + [
    (NetworkConfig, field, minimum, maximum)
    for field, minimum, maximum in NETWORK_BOUNDS
]

FLOAT_PERCENT_FIELDS = [
    (EconomyConfig, "exit_fee_pct", 0, 10),
    (EconomyConfig, "b2b_bonus_pct", 0, 3),
]

UUID4_HEX = re.compile(r"^[0-9a-f]{32}$")


def make_simulator_config(**overrides):
    return SimulatorConfig(
        economy=EconomyConfig(),
        network=NetworkConfig(),
        **overrides,
    )


def test_economy_defaults_match_html_json():
    config = EconomyConfig()
    assert config.model_dump() == EXPECTED_ECONOMY
    assert json.loads(config.model_dump_json()) == EXPECTED_ECONOMY


def test_network_defaults_match_html_json():
    config = NetworkConfig()
    assert config.model_dump() == EXPECTED_NETWORK
    assert json.loads(config.model_dump_json()) == EXPECTED_NETWORK


def test_pruning_defaults():
    config = PruningConfig()
    assert config.model_dump() == {
        "retention_blocks": 20,
        "checkpoint_interval": 5,
    }
    assert json.loads(config.model_dump_json()) == {
        "retention_blocks": 20,
        "checkpoint_interval": 5,
    }


def test_simulator_config_defaults_and_json():
    config = make_simulator_config()
    payload = json.loads(config.model_dump_json())

    assert payload["economy"] == EXPECTED_ECONOMY
    assert payload["network"] == EXPECTED_NETWORK
    assert payload["node_count"] == 4
    assert payload["pruning"] == {
        "retention_blocks": 20,
        "checkpoint_interval": 5,
    }
    assert payload["seed"] == 0
    assert payload["crypto_backend"] == "auto"
    assert payload["run_id"] == config.run_id
    assert UUID4_HEX.fullmatch(payload["run_id"])
    assert set(payload) == {
        "economy",
        "network",
        "node_count",
        "pruning",
        "seed",
        "crypto_backend",
        "run_id",
    }


def test_simulator_requires_economy_and_network():
    with pytest.raises(ValidationError):
        SimulatorConfig()

    with pytest.raises(ValidationError):
        SimulatorConfig(economy=EconomyConfig())

    with pytest.raises(ValidationError):
        SimulatorConfig(network=NetworkConfig())


@pytest.mark.parametrize("node_count", [4, 50])
def test_node_count_accepts_supported_bounds(node_count):
    config = make_simulator_config(node_count=node_count)
    assert config.node_count == node_count


@pytest.mark.parametrize("node_count", [3, 51, True, False])
def test_node_count_rejects_out_of_range_and_booleans(node_count):
    with pytest.raises(ValidationError):
        make_simulator_config(node_count=node_count)


@pytest.mark.parametrize(("model_cls", "field", "minimum", "maximum"), BOUNDED_FIELDS)
def test_bounded_fields_accept_min_and_max(model_cls, field, minimum, maximum):
    for value in (minimum, maximum):
        config = model_cls.model_validate({field: value})
        assert getattr(config, field) == value


@pytest.mark.parametrize(("model_cls", "field", "minimum", "maximum"), BOUNDED_FIELDS)
def test_bounded_fields_reject_below_min_and_above_max(
    model_cls, field, minimum, maximum
):
    for value in (minimum - 1, maximum + 1):
        with pytest.raises(ValidationError):
            model_cls.model_validate({field: value})


@pytest.mark.parametrize(("model_cls", "field", "minimum", "maximum"), BOUNDED_FIELDS)
@pytest.mark.parametrize("value", [True, False])
def test_bounded_fields_reject_booleans(model_cls, field, minimum, maximum, value):
    with pytest.raises(ValidationError):
        model_cls.model_validate({field: value})


@pytest.mark.parametrize(
    ("model_cls", "field", "minimum", "maximum"), FLOAT_PERCENT_FIELDS
)
def test_percentage_fields_accept_integers_and_floats_in_bounds(
    model_cls, field, minimum, maximum
):
    values = [
        minimum,
        maximum,
        float(minimum),
        float(maximum),
        minimum + 0.5,
        (minimum + maximum) / 2,
    ]
    for value in values:
        config = model_cls.model_validate({field: value})
        assert getattr(config, field) == value


@pytest.mark.parametrize(
    ("model_cls", "field", "minimum", "maximum"), FLOAT_PERCENT_FIELDS
)
def test_percentage_fields_reject_floats_out_of_bounds(
    model_cls, field, minimum, maximum
):
    for value in (minimum - 0.1, maximum + 0.1):
        with pytest.raises(ValidationError):
            model_cls.model_validate({field: value})


def test_committee_size_remains_requested_value():
    network = NetworkConfig(committee_size=70)
    assert network.committee_size == 70

    config = SimulatorConfig(
        economy=EconomyConfig(),
        network=NetworkConfig(committee_size=70),
        node_count=4,
    )
    assert config.network.committee_size == 70
    assert config.node_count == 4
    assert json.loads(config.model_dump_json())["network"]["committee_size"] == 70


@pytest.mark.parametrize("field", ["retention_blocks", "checkpoint_interval"])
@pytest.mark.parametrize("value", [1, 2, 5, 20, 1000, 10**12])
def test_pruning_accepts_strictly_positive_integers_without_upper_bound(
    field, value
):
    config = PruningConfig.model_validate({field: value})
    assert getattr(config, field) == value


@pytest.mark.parametrize("field", ["retention_blocks", "checkpoint_interval"])
@pytest.mark.parametrize("value", [0, -1, -100, True, False])
def test_pruning_rejects_non_positive_and_booleans(field, value):
    with pytest.raises(ValidationError):
        PruningConfig.model_validate({field: value})


@pytest.mark.parametrize("seed", [0, 1, 42, 10**9])
def test_seed_accepts_non_negative_integers(seed):
    config = make_simulator_config(seed=seed)
    assert config.seed == seed


@pytest.mark.parametrize("seed", [-1, -42, True, False])
def test_seed_rejects_negative_and_booleans(seed):
    with pytest.raises(ValidationError):
        make_simulator_config(seed=seed)


@pytest.mark.parametrize("backend", ["auto", "liboqs", "pqcrypto", "simulated"])
def test_crypto_backend_accepts_allowed_values(backend):
    config = make_simulator_config(crypto_backend=backend)
    assert config.crypto_backend == backend


@pytest.mark.parametrize(
    "backend",
    ["real", "fallback", "AUTO", "", "liboqs ", None],
)
def test_crypto_backend_rejects_unknown_values(backend):
    with pytest.raises(ValidationError):
        make_simulator_config(crypto_backend=backend)


def test_run_id_is_unique_uuid4_hex_for_each_default_instance():
    run_ids = [make_simulator_config().run_id for _ in range(100)]

    assert len(set(run_ids)) == len(run_ids)
    for run_id in run_ids:
        assert UUID4_HEX.fullmatch(run_id)
        parsed = uuid.UUID(hex=run_id)
        assert parsed.version == 4
        assert parsed.variant == uuid.RFC_4122
        assert parsed.hex == run_id


def test_explicit_valid_uuid4_hex_run_id_is_preserved():
    run_id = uuid.uuid4().hex
    config = make_simulator_config(run_id=run_id)
    assert config.run_id == run_id
    assert json.loads(config.model_dump_json())["run_id"] == run_id


def test_explicit_invalid_run_id_is_rejected():
    valid = uuid.uuid4().hex
    invalid_values = [
        "",
        "not-a-uuid",
        valid[:-1],
        valid + "0",
        valid.upper(),
        "g" * 32,
        str(uuid.uuid4()),
        uuid.uuid1().hex,
        None,
    ]
    for value in invalid_values:
        with pytest.raises(ValidationError):
            make_simulator_config(run_id=value)
