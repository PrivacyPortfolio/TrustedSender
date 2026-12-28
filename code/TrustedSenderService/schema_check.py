"""Checks a value against the part of JSON Schema that trustedsender-request-response.schema.json uses, so that the API
Lambda does not need a validation package. An unknown keyword raises instead of being ignored. A test compares the
answers with the jsonschema package's."""
import datetime
import re

_IGNORED = {"$schema", "$id", "$comment", "$defs", "title", "description"}
_TYPES = {"object": dict, "array": list, "string": str}


def _format_ok(name, value):
    if name == "email":
        return "@" in value
    if name == "date":
        try:
            datetime.date.fromisoformat(value)
            return bool(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value))
        except ValueError:
            return False
    raise ValueError(f"unsupported format '{name}'")


def errors(schema: dict, value, defs: dict, path: str = "") -> list[str]:
    """What is wrong, as 'path: problem'. The value itself is never repeated."""
    out, at = [], path or "the message"

    def fail(why):
        out.append(f"{at}: {why}")

    for key, rule in schema.items():
        if key in _IGNORED or key == "then":
            continue
        if key == "$ref":
            out += errors(defs[rule.rsplit("/", 1)[1]], value, defs, path)
        elif key == "type":
            if not (isinstance(value, bool) if rule == "boolean" else isinstance(value, _TYPES[rule])):
                return [f"{at}: must be of type {rule}"]
        elif key == "enum":
            if not any(value == v and type(value) is type(v) for v in rule):
                fail("is not one of the allowed values")
        elif key == "const":
            if value != rule or type(value) is not type(rule):
                fail("is not the allowed value")
        elif key in ("allOf",):
            for part in rule:
                out += errors(part, value, defs, path)
        elif key in ("anyOf", "oneOf"):
            good = sum(not errors(part, value, defs, path) for part in rule)
            if good == 0 or (key == "oneOf" and good > 1):
                fail("does not match any allowed form")
        elif key == "if":
            if not errors(rule, value, defs, path):
                out += errors(schema.get("then", {}), value, defs, path)
        elif key == "format":
            if isinstance(value, str) and not _format_ok(rule, value):
                fail(f"is not a valid {rule}")
        elif key in ("pattern", "minLength", "maxLength"):
            if isinstance(value, str) and not (re.search(rule, value) if key == "pattern" else
                                               len(value) >= rule if key == "minLength" else len(value) <= rule):
                fail("has the wrong form" if key == "pattern" else "is too short" if key == "minLength" else "is too long")
        elif key in ("items", "minItems", "maxItems", "uniqueItems"):
            if not isinstance(value, list):
                continue
            if key == "items":
                for i, item in enumerate(value):
                    out += errors(rule, item, defs, f"{path}[{i}]")
            elif key == "uniqueItems":
                if rule and any(a == b for i, a in enumerate(value) for b in value[:i]):
                    fail("has the same entry twice")
            elif len(value) < rule if key == "minItems" else len(value) > rule:
                fail("has too few entries" if key == "minItems" else "has too many entries")
        elif key in ("properties", "required", "additionalProperties", "minProperties"):
            if not isinstance(value, dict):
                continue
            if key == "properties":
                for name, part in rule.items():
                    if name in value:
                        out += errors(part, value[name], defs, f"{path}.{name}".lstrip("."))
            elif key == "required":
                out += [f"{at}: '{name}' is needed" for name in rule if name not in value]
            elif key == "minProperties":
                if len(value) < rule:
                    fail("says nothing")
            elif rule is False:
                extra = len(set(value) - set(schema.get("properties", {})))
                if extra:
                    fail(f"has {extra} field(s) that are not allowed here")
            else:
                raise ValueError("unsupported additionalProperties")
        else:
            raise ValueError(f"unsupported keyword '{key}'")
    return out
