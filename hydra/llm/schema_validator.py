"""Validate a model's structured response against the schema it was given.

Golden rule #5 says the model's output is structured, never free text. Up to
now callers only coerced each field defensively (`str(item.get("title", ...))`)
without ever checking the response against the schema it was asked to follow.
This module closes that gap: `validate` reports every real violation, by JSON
path, so a head or the chainer can log what the model got wrong instead of
silently papering over it.
"""

from __future__ import annotations

from typing import Any

from jsonschema import Draft202012Validator


def validate(data: object, schema: dict[str, Any]) -> list[str]:
    """Return one message per schema violation in `data`, or [] if it is valid.

    `schema` must itself be a valid JSON Schema (Draft 2020-12); an invalid
    schema is a configuration error in our own code, so it raises immediately
    via `jsonschema.exceptions.SchemaError` rather than being swallowed.
    """

    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    return [f"{error.json_path}: {error.message}" for error in validator.iter_errors(data)]
