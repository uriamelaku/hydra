"""Tests for hydra.llm.schema_validator."""

from __future__ import annotations

import pytest
from jsonschema.exceptions import SchemaError

from hydra.llm.schema_validator import validate


def _schema() -> dict[str, object]:
    return {
        "type": "object",
        "properties": {"age": {"type": "integer"}},
        "required": ["age"],
    }


def test_valid_data_returns_no_errors() -> None:
    assert validate({"age": 30}, _schema()) == []


def test_wrong_type_is_reported_by_json_path() -> None:
    errors = validate({"age": "30"}, _schema())

    assert len(errors) == 1
    assert "$.age" in errors[0]


def test_missing_required_field_is_reported() -> None:
    errors = validate({}, _schema())

    assert len(errors) == 1
    assert "age" in errors[0]


def test_null_where_array_expected_is_reported() -> None:
    schema = {"type": "object", "properties": {"findings": {"type": "array"}}}

    errors = validate({"findings": None}, schema)

    assert len(errors) == 1
    assert "findings" in errors[0]


def test_invalid_schema_itself_raises_schema_error() -> None:
    with pytest.raises(SchemaError):
        validate({"age": 30}, {"type": "not-a-real-type"})
