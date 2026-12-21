#!/usr/bin/env python3
"""Сверка ответа консоли с docs/technical/console.schema.json (только стандартная
библиотека): console-schema.py КОМАНДА < ОТВЕТ. Неописанное поле — ошибка:
схема не должна отставать от ядра."""
import json
import pathlib
import sys

ROOT = json.loads((pathlib.Path(__file__).parent.parent / "docs/technical/console.schema.json").read_text("utf-8"))
TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
}


def check(value, schema, path):
    if "$ref" in schema:
        node = ROOT
        for part in schema["$ref"].removeprefix("#/").split("/"):
            node = node[part]
        return check(value, node, path)
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        raise ValueError(f"{path}: {value!r} вместо {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{path}: {value!r} нет в списке")
    types = schema.get("type", [])
    types = [types] if isinstance(types, str) else types
    if types and not any(TYPES[t](value) for t in types):
        raise ValueError(f"{path}: {value!r} — не {' или '.join(types)}")
    if "minimum" in schema and value < schema["minimum"]:
        raise ValueError(f"{path}: {value} меньше {schema['minimum']}")
    if isinstance(value, dict):
        known = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                raise ValueError(f"{path}: нет поля {name}")
        for name, item in value.items():
            rest = schema.get("additionalProperties")
            if name not in known and not rest:
                raise ValueError(f"{path}: поле {name} не описано")
            check(item, known.get(name, rest), f"{path}.{name}")
    if isinstance(value, list):
        for i, item in enumerate(value):
            check(item, schema.get("items", {}), f"{path}[{i}]")


try:
    check(json.load(sys.stdin), ROOT[sys.argv[1]], sys.argv[1])
except ValueError as e:
    sys.exit(f"ответ не по схеме: {e}")
