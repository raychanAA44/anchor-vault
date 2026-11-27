#!/usr/bin/env python3
"""Zero-dependency JSON Schema validator for V2.1 physical bus artifacts."""

from __future__ import annotations

import json
import pathlib
import re
from typing import Any

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMAS_DIR = WORKSPACE_ROOT / "config" / "schemas"


def load_schema(schema_name: str) -> dict[str, Any]:
    fname = schema_name if schema_name.endswith(".json") else f"{schema_name}.schema.json"
    path = SCHEMAS_DIR / fname
    if not path.is_file():
        raise FileNotFoundError(f"Schema not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _check_type(val: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(val, dict)
    if expected == "array":
        return isinstance(val, list)
    if expected == "string":
        return isinstance(val, str)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "null":
        return val is None
    return True


def _validate_node(val: Any, schema: dict[str, Any], path: str, errors: list[str]) -> None:
    if "const" in schema and val != schema["const"]:
        errors.append(f"{path}: expected constant {schema['const']!r}, got {val!r}")
        return
    if "enum" in schema and val not in schema["enum"]:
        errors.append(f"{path}: value {val!r} not in enum {schema['enum']!r}")
        return
    if "type" in schema and not _check_type(val, schema["type"]):
        errors.append(f"{path}: expected type {schema['type']}, got {type(val).__name__}")
        return

    if isinstance(val, str):
        if "minLength" in schema and len(val) < schema["minLength"]:
            errors.append(f"{path}: string length {len(val)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], val):
            errors.append(f"{path}: string {val!r} does not match pattern {schema['pattern']!r}")

    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if "minimum" in schema and val < schema["minimum"]:
            errors.append(f"{path}: value {val} < minimum {schema['minimum']}")

    if isinstance(val, list):
        if "minItems" in schema and len(val) < schema["minItems"]:
            errors.append(f"{path}: array length {len(val)} < minItems {schema['minItems']}")
        if "maxItems" in schema and len(val) > schema["maxItems"]:
            errors.append(f"{path}: array length {len(val)} > maxItems {schema['maxItems']}")
        if "items" in schema and isinstance(schema["items"], dict):
            for idx, item in enumerate(val):
                _validate_node(item, schema["items"], f"{path}[{idx}]", errors)

    if isinstance(val, dict):
        for req in schema.get("required", []):
            if req not in val:
                errors.append(f"{path}.{req}: missing required field")
        props = schema.get("properties", {})
        add_props = schema.get("additionalProperties", True)
        for k, v in val.items():
            if k in props:
                _validate_node(v, props[k], f"{path}.{k}", errors)
            elif add_props is False:
                errors.append(f"{path}.{k}: additional property not allowed")


def validate_data(data: Any, schema_name: str) -> tuple[bool, list[str]]:
    schema = load_schema(schema_name)
    try:
        import jsonschema  # type: ignore

        try:
            jsonschema.validate(instance=data, schema=schema)
            return True, []
        except jsonschema.ValidationError as exc:
            loc = ".".join(str(p) for p in exc.absolute_path)
            prefix = f"$.{loc}" if loc else "$"
            return False, [f"{prefix}: {exc.message}"]
    except ImportError:
        errors: list[str] = []
        _validate_node(data, schema, "$", errors)
        return len(errors) == 0, errors


def validate_file(file_path: str | pathlib.Path, schema_name: str) -> tuple[bool, Any, list[str]]:
    p = pathlib.Path(file_path)
    if not p.is_file():
        return False, None, [f"File not found: {p}"]
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, None, [f"Invalid JSON in {p}: {exc}"]
    ok, errs = validate_data(data, schema_name)
    return ok, data, errs
