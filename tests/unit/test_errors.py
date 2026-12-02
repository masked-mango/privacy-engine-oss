from privacy_engine.core.errors import (
    ConfigurationError,
    PolicyError,
    PrivacyEngineError,
    ProhibitedFieldError,
    QuarantineRateExceededError,
    SinkSchemaError,
    SourceError,
    SystemicError,
    TaxonomyError,
    TransformResolutionError,
    ValueLevelError,
)


def test_systemic_branch_roots_at_privacy_engine_error() -> None:
    assert issubclass(SystemicError, PrivacyEngineError)
    assert issubclass(ConfigurationError, SystemicError)
    assert issubclass(TaxonomyError, SystemicError)
    assert issubclass(SourceError, SystemicError)
    assert issubclass(ProhibitedFieldError, SystemicError)
    assert issubclass(TransformResolutionError, SystemicError)
    assert issubclass(PolicyError, SystemicError)
    assert issubclass(SinkSchemaError, SystemicError)
    assert issubclass(QuarantineRateExceededError, SystemicError)


def test_value_level_branch_roots_at_privacy_engine_error() -> None:
    assert issubclass(ValueLevelError, PrivacyEngineError)


def test_configuration_error_names_the_offending_key() -> None:
    err = ConfigurationError(key="input_path", reason="does not exist")
    assert err.key == "input_path"
    assert err.reason == "does not exist"
    assert "input_path" in str(err)
    assert "does not exist" in str(err)


def test_taxonomy_error_carries_path_and_reason() -> None:
    err = TaxonomyError(taxonomy_path="domains/insurance/taxonomy.yaml", reason="duplicate rule id")
    assert err.taxonomy_path == "domains/insurance/taxonomy.yaml"
    assert "duplicate rule id" in str(err)


def test_source_error_carries_path_and_reason() -> None:
    err = SourceError(source_path="missing.csv", reason="file not found")
    assert err.source_path == "missing.csv"
    assert "file not found" in str(err)


def test_value_level_error_message_includes_field_when_given() -> None:
    with_field = ValueLevelError(reason_code="out_of_range", field_name="salary")
    assert with_field.reason_code == "out_of_range"
    assert with_field.field_name == "salary"
    assert "salary" in str(with_field)

    without_field = ValueLevelError(reason_code="out_of_range")
    assert without_field.field_name is None
    assert "salary" not in str(without_field)


def test_prohibited_field_error_names_fields() -> None:
    err = ProhibitedFieldError(fields=["cvv", "card_pin"])
    assert err.fields == ["cvv", "card_pin"]
    assert "cvv" in str(err)
    assert "card_pin" in str(err)


def test_transform_resolution_error_names_the_action() -> None:
    err = TransformResolutionError(action="does_not_exist")
    assert err.action == "does_not_exist"
    assert "does_not_exist" in str(err)


def test_policy_error_carries_reason_and_optional_path() -> None:
    without_path = PolicyError(reason="malformed YAML")
    assert without_path.path is None
    assert "malformed YAML" in str(without_path)

    with_path = PolicyError(reason="malformed YAML", path="domains/insurance/policy.yaml")
    assert with_path.path == "domains/insurance/policy.yaml"
    assert "domains/insurance/policy.yaml" in str(with_path)


def test_sink_schema_error_carries_expected_and_actual() -> None:
    err = SinkSchemaError(expected=["a", "b"], actual=["a"])
    assert err.expected == ["a", "b"]
    assert err.actual == ["a"]


def test_quarantine_rate_exceeded_error_reports_the_rate() -> None:
    err = QuarantineRateExceededError(field_name="salary", quarantined=60, total=100, threshold=0.5)
    assert err.field_name == "salary"
    assert "salary" in str(err)
    assert "60.0%" in str(err)
    assert "50.0%" in str(err)
