import polars as pl

from privacy_engine.core.models import CheckResult, CheckStatus, Classification, Field, FieldDType
from privacy_engine.core.types import Check, Classifier, Sink, Source, Transform


class _StubSource:
    def read_schema(self) -> list[Field]:
        return [Field(name="x", dtype=FieldDType.STRING, position=0)]

    def read(self) -> pl.LazyFrame:
        return pl.DataFrame({"x": ["a"]}).lazy()

    @property
    def source_id(self) -> str:
        return "stub"


class _StubSink:
    def write(self, data: pl.LazyFrame, *, run_id: str) -> None:
        return None

    @property
    def sink_id(self) -> str:
        return "stub"


class _StubTransform:
    def apply(
        self,
        data: pl.LazyFrame,
        *,
        classifications: list[Classification],
        config: dict[str, object],
    ) -> pl.LazyFrame:
        return data

    @property
    def name(self) -> str:
        return "stub"


class _StubClassifier:
    def classify(self, fields: list[Field]) -> list[Classification]:
        return []

    @property
    def domain_pack(self) -> str:
        return "stub"


class _StubCheck:
    def run(
        self, data: pl.LazyFrame, *, quasi_identifiers: list[str], config: dict[str, object]
    ) -> CheckResult:
        return CheckResult(name="stub", status=CheckStatus.OK, score=0.0)

    @property
    def name(self) -> str:
        return "stub"


def test_source_protocol_is_runtime_checkable_and_satisfied_by_conforming_class() -> None:
    assert isinstance(_StubSource(), Source)


def test_sink_protocol_is_runtime_checkable_and_satisfied_by_conforming_class() -> None:
    assert isinstance(_StubSink(), Sink)


def test_transform_protocol_is_runtime_checkable_and_satisfied_by_conforming_class() -> None:
    assert isinstance(_StubTransform(), Transform)


def test_classifier_protocol_is_runtime_checkable_and_satisfied_by_conforming_class() -> None:
    assert isinstance(_StubClassifier(), Classifier)


def test_non_conforming_object_does_not_satisfy_source_protocol() -> None:
    assert not isinstance(object(), Source)


def test_check_protocol_is_runtime_checkable_and_satisfied_by_conforming_class() -> None:
    assert isinstance(_StubCheck(), Check)
