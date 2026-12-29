"""Defensive OpenAPI contract checks powered by Hypothesis and JSON Schema."""

from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
import string
from typing import Any
from urllib.parse import quote

import httpx
from hypothesis import HealthCheck, given, settings as hyp_settings, strategies as st
from jsonschema import Draft202012Validator

from qa_runner.allowlist import validate_target_url
from qa_runner.spec_loader import EndpointSpec, LoadedSpec, ParameterSpec

SAFE_ALPHABET = string.ascii_letters + string.digits + " _-."
BOUNDARY_INTEGERS: tuple[int, ...] = (0, -1, 2147483647, -2147483648)


@dataclass(frozen=True)
class ContractCase:
    name: str
    category: str
    path_params: dict[str, Any] = field(default_factory=dict)
    query_params: dict[str, Any] = field(default_factory=dict)
    json_body: Any = None
    has_body: bool = False


@dataclass(frozen=True)
class ContractViolation:
    kind: str  # "unhandled_500" | "undocumented_status" | "schema_mismatch"
    method: str
    path: str
    case_name: str
    category: str
    status_code: int
    detail: str


@dataclass
class ContractReport:
    base_url: str
    spec_title: str
    total_endpoints: int
    total_requests: int
    passed_requests: int
    violations: list[ContractViolation] = field(default_factory=list)

    @property
    def has_violations(self) -> bool:
        return bool(self.violations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "spec_title": self.spec_title,
            "total_endpoints": self.total_endpoints,
            "total_requests": self.total_requests,
            "passed_requests": self.passed_requests,
            "violation_count": len(self.violations),
            "violations": [asdict(v) for v in self.violations],
        }


def _primary_schema_type(schema: dict[str, Any]) -> str:
    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        non_null = [t for t in schema_type if t != "null"]
        return non_null[0] if non_null else "string"
    if isinstance(schema_type, str):
        return schema_type

    for composite in ("anyOf", "oneOf"):
        variants = schema.get(composite)
        if isinstance(variants, list):
            for variant in variants:
                if isinstance(variant, dict) and variant.get("type") != "null":
                    return _primary_schema_type(variant)

    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    return "string"


def _strategy_for_schema(schema: dict[str, Any], depth: int = 0) -> st.SearchStrategy[Any]:
    """Build a strictly defensive Hypothesis strategy from a JSON Schema subset."""
    if not isinstance(schema, dict) or depth > 4:
        return st.text(alphabet=SAFE_ALPHABET, min_size=1, max_size=16)

    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return st.sampled_from(schema["enum"])

    for composite in ("anyOf", "oneOf"):
        variants = schema.get(composite)
        if isinstance(variants, list) and variants:
            non_null = [
                v for v in variants if isinstance(v, dict) and v.get("type") != "null"
            ]
            chosen = non_null[0] if non_null else variants[0]
            if isinstance(chosen, dict):
                return _strategy_for_schema(chosen, depth + 1)

    schema_type = _primary_schema_type(schema)

    if schema_type == "integer":
        min_val = int(schema.get("minimum", 1))
        max_val = int(schema.get("maximum", max(min_val + 100, 1000)))
        if max_val < min_val:
            max_val = min_val
        return st.integers(min_value=min_val, max_value=max_val)

    if schema_type == "number":
        min_val = float(schema.get("minimum", 0.0))
        max_val = float(schema.get("maximum", max(min_val + 100.0, 1000.0)))
        if max_val < min_val:
            max_val = min_val
        return st.floats(
            min_value=min_val,
            max_value=max_val,
            allow_nan=False,
            allow_infinity=False,
        )

    if schema_type == "boolean":
        return st.booleans()

    if schema_type == "array":
        item_schema = schema.get("items") if isinstance(schema.get("items"), dict) else {}
        min_items = int(schema.get("minItems", 0))
        max_items = min(int(schema.get("maxItems", max(min_items + 2, 3))), 5)
        return st.lists(
            _strategy_for_schema(item_schema, depth + 1),
            min_size=min_items,
            max_size=max_items,
        )

    if schema_type == "object":
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            return st.just({})
        required = set(schema.get("required", []))
        fixed: dict[str, st.SearchStrategy[Any]] = {}
        optional: dict[str, st.SearchStrategy[Any]] = {}
        for key, prop_schema in props.items():
            sub_strat = _strategy_for_schema(
                prop_schema if isinstance(prop_schema, dict) else {},
                depth + 1,
            )
            if key in required:
                fixed[key] = sub_strat
            else:
                optional[key] = sub_strat
        return st.fixed_dictionaries(fixed, optional=optional)

    # Default: safe ASCII string respecting minLength/maxLength
    min_len = max(int(schema.get("minLength", 1)), 1)
    max_len = min(int(schema.get("maxLength", max(min_len + 12, 24))), 64)
    if max_len < min_len:
        max_len = min_len
    return st.text(alphabet=SAFE_ALPHABET, min_size=min_len, max_size=max_len)


def _sample_with_hypothesis(
    strategy: st.SearchStrategy[Any],
    max_examples: int,
) -> list[Any]:
    samples: list[Any] = []

    @given(value=strategy)
    @hyp_settings(
        max_examples=max(1, max_examples),
        database=None,
        derandomize=True,
        deadline=None,
        suppress_health_check=list(HealthCheck),
    )
    def _collect(value: Any) -> None:
        samples.append(value)

    _collect()
    return samples[: max(1, max_examples)]


def _wrong_type_value(schema: dict[str, Any]) -> Any:
    schema_type = _primary_schema_type(schema)
    if schema_type == "string":
        return 12345
    if schema_type in {"integer", "number"}:
        return "not-a-number"
    if schema_type == "boolean":
        return "not-a-boolean"
    if schema_type == "array":
        return {"wrong": "type"}
    if schema_type == "object":
        return ["wrong-type"]
    return {"unexpected": True}


def _boundary_integers_for_schema(schema: dict[str, Any]) -> list[int]:
    values = list(BOUNDARY_INTEGERS)
    if isinstance(schema.get("minimum"), int):
        values.append(schema["minimum"] - 1)
    if isinstance(schema.get("maximum"), int):
        values.append(schema["maximum"] + 1)
    # Preserve order while deduplicating
    return list(dict.fromkeys(values))


def _default_param_values(params: list[ParameterSpec]) -> dict[str, Any]:
    defaults: dict[str, Any] = {}
    for param in params:
        if param.required or param.location == "path":
            samples = _sample_with_hypothesis(_strategy_for_schema(param.schema), 1)
            defaults[param.name] = samples[0]
    return defaults


def generate_contract_cases(
    endpoint: EndpointSpec,
    *,
    max_examples: int = 3,
) -> list[ContractCase]:
    """Generate defensive contract test cases for a single OpenAPI endpoint."""
    cases: list[ContractCase] = []
    base_path_params = _default_param_values(endpoint.path_params)
    base_query_params = _default_param_values(endpoint.query_params)

    has_body = endpoint.request_body_schema is not None
    baseline_bodies: list[Any] = [None]
    if has_body and endpoint.request_body_schema is not None:
        baseline_bodies = _sample_with_hypothesis(
            _strategy_for_schema(endpoint.request_body_schema),
            max_examples,
        )

    # 1. Hypothesis-generated baseline cases
    for idx, body in enumerate(baseline_bodies, start=1):
        cases.append(
            ContractCase(
                name=f"hypothesis_baseline_{idx}",
                category="baseline",
                path_params=dict(base_path_params),
                query_params=dict(base_query_params),
                json_body=body,
                has_body=has_body,
            )
        )

    primary_body = baseline_bodies[0]

    # 2. Unexpected query parameter check
    cases.append(
        ContractCase(
            name="unexpected_query_param",
            category="unexpected_query_param",
            path_params=dict(base_path_params),
            query_params={**base_query_params, "__qa_unexpected_param": "1"},
            json_body=primary_body,
            has_body=has_body,
        )
    )

    # 3. Path & query parameter boundary integers and empty strings
    for param in endpoint.path_params:
        p_type = _primary_schema_type(param.schema)
        if p_type == "integer":
            for boundary in _boundary_integers_for_schema(param.schema):
                cases.append(
                    ContractCase(
                        name=f"path_{param.name}_boundary_{boundary}",
                        category="boundary_integer",
                        path_params={**base_path_params, param.name: boundary},
                        query_params=dict(base_query_params),
                        json_body=primary_body,
                        has_body=has_body,
                    )
                )
        elif p_type == "string":
            cases.append(
                ContractCase(
                    name=f"path_{param.name}_empty_string",
                    category="empty_string",
                    path_params={**base_path_params, param.name: ""},
                    query_params=dict(base_query_params),
                    json_body=primary_body,
                    has_body=has_body,
                )
            )

    for param in endpoint.query_params:
        p_type = _primary_schema_type(param.schema)
        if p_type == "integer":
            for boundary in _boundary_integers_for_schema(param.schema):
                cases.append(
                    ContractCase(
                        name=f"query_{param.name}_boundary_{boundary}",
                        category="boundary_integer",
                        path_params=dict(base_path_params),
                        query_params={**base_query_params, param.name: boundary},
                        json_body=primary_body,
                        has_body=has_body,
                    )
                )
            cases.append(
                ContractCase(
                    name=f"query_{param.name}_wrong_type",
                    category="wrong_json_type",
                    path_params=dict(base_path_params),
                    query_params={**base_query_params, param.name: "not-an-int"},
                    json_body=primary_body,
                    has_body=has_body,
                )
            )
        elif p_type == "string":
            cases.append(
                ContractCase(
                    name=f"query_{param.name}_empty_string",
                    category="empty_string",
                    path_params=dict(base_path_params),
                    query_params={**base_query_params, param.name: ""},
                    json_body=primary_body,
                    has_body=has_body,
                )
            )

    # 4. Request body edge cases: missing required, wrong JSON types, boundary ints, empty strings
    if (
        has_body
        and isinstance(endpoint.request_body_schema, dict)
        and isinstance(primary_body, dict)
    ):
        props = endpoint.request_body_schema.get("properties", {})
        required_fields = endpoint.request_body_schema.get("required", [])

        for req_field in required_fields:
            mutated = {k: v for k, v in primary_body.items() if k != req_field}
            cases.append(
                ContractCase(
                    name=f"missing_required_{req_field}",
                    category="missing_required_field",
                    path_params=dict(base_path_params),
                    query_params=dict(base_query_params),
                    json_body=mutated,
                    has_body=True,
                )
            )

        if isinstance(props, dict):
            for prop_name, prop_schema in props.items():
                if not isinstance(prop_schema, dict):
                    continue
                p_type = _primary_schema_type(prop_schema)

                cases.append(
                    ContractCase(
                        name=f"wrong_type_{prop_name}",
                        category="wrong_json_type",
                        path_params=dict(base_path_params),
                        query_params=dict(base_query_params),
                        json_body={**primary_body, prop_name: _wrong_type_value(prop_schema)},
                        has_body=True,
                    )
                )

                if p_type == "string":
                    cases.append(
                        ContractCase(
                            name=f"empty_string_{prop_name}",
                            category="empty_string",
                            path_params=dict(base_path_params),
                            query_params=dict(base_query_params),
                            json_body={**primary_body, prop_name: ""},
                            has_body=True,
                        )
                    )
                elif p_type == "integer":
                    for boundary in _boundary_integers_for_schema(prop_schema):
                        cases.append(
                            ContractCase(
                                name=f"boundary_int_{prop_name}_{boundary}",
                                category="boundary_integer",
                                path_params=dict(base_path_params),
                                query_params=dict(base_query_params),
                                json_body={**primary_body, prop_name: boundary},
                                has_body=True,
                            )
                        )

        cases.append(
            ContractCase(
                name="wrong_top_level_body_type",
                category="wrong_json_type",
                path_params=dict(base_path_params),
                query_params=dict(base_query_params),
                json_body=["wrong-top-level-type"],
                has_body=True,
            )
        )

    return cases


def _render_path(path_template: str, path_params: dict[str, Any]) -> str:
    rendered = path_template
    for name, value in path_params.items():
        encoded = quote(str(value), safe="")
        rendered = rendered.replace(f"{{{name}}}", encoded)
    return rendered


def _lookup_response_schema(
    endpoint: EndpointSpec,
    status_code: int,
) -> tuple[bool, dict[str, Any] | None]:
    code_str = str(status_code)
    if code_str in endpoint.responses:
        return True, endpoint.responses[code_str]
    wildcard = f"{code_str[0]}XX"
    if wildcard in endpoint.responses:
        return True, endpoint.responses[wildcard]
    if "default" in endpoint.responses:
        return True, endpoint.responses["default"]
    return False, None


def _validate_response(
    endpoint: EndpointSpec,
    case: ContractCase,
    response: httpx.Response,
) -> list[ContractViolation]:
    violations: list[ContractViolation] = []
    status_code = response.status_code

    if status_code >= 500:
        violations.append(
            ContractViolation(
                kind="unhandled_500",
                method=endpoint.method,
                path=endpoint.path,
                case_name=case.name,
                category=case.category,
                status_code=status_code,
                detail=f"Server returned unhandled {status_code}: {response.text[:200]}",
            )
        )
        return violations

    is_documented, schema = _lookup_response_schema(endpoint, status_code)
    if not is_documented:
        violations.append(
            ContractViolation(
                kind="undocumented_status",
                method=endpoint.method,
                path=endpoint.path,
                case_name=case.name,
                category=case.category,
                status_code=status_code,
                detail=(
                    f"Status {status_code} is not documented in OpenAPI responses "
                    f"(documented: {sorted(endpoint.responses.keys())})"
                ),
            )
        )
        return violations

    if schema is not None and status_code != 204:
        try:
            payload = response.json()
        except ValueError as exc:
            violations.append(
                ContractViolation(
                    kind="schema_mismatch",
                    method=endpoint.method,
                    path=endpoint.path,
                    case_name=case.name,
                    category=case.category,
                    status_code=status_code,
                    detail=f"Expected valid JSON response body: {exc}",
                )
            )
            return violations

        validator = Draft202012Validator(schema)
        errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.path))
        if errors:
            first_error = errors[0]
            loc = ".".join(str(part) for part in first_error.path) or "<root>"
            violations.append(
                ContractViolation(
                    kind="schema_mismatch",
                    method=endpoint.method,
                    path=endpoint.path,
                    case_name=case.name,
                    category=case.category,
                    status_code=status_code,
                    detail=f"Response schema mismatch at {loc}: {first_error.message}",
                )
            )

    return violations


def run_contract_checks(
    spec: LoadedSpec,
    base_url: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
    headers: dict[str, str] | None = None,
    max_examples: int = 3,
    client: httpx.Client | None = None,
    timeout: float = 10.0,
) -> ContractReport:
    """Execute defensive contract checks across all endpoints in a LoadedSpec."""
    validate_target_url(base_url, extra_allowed_hosts=allowed_hosts)
    normalized_base = base_url.rstrip("/")

    total_requests = 0
    passed_requests = 0
    violations: list[ContractViolation] = []

    managed_client = client is None
    active_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        for endpoint in spec.endpoints:
            cases = generate_contract_cases(endpoint, max_examples=max_examples)
            for case in cases:
                total_requests += 1
                url = f"{normalized_base}{_render_path(endpoint.path, case.path_params)}"
                request_kwargs: dict[str, Any] = {
                    "params": case.query_params or None,
                    "headers": headers or None,
                }
                if case.has_body:
                    request_kwargs["json"] = case.json_body

                response = active_client.request(endpoint.method, url, **request_kwargs)
                case_violations = _validate_response(endpoint, case, response)
                if case_violations:
                    violations.extend(case_violations)
                else:
                    passed_requests += 1
    finally:
        if managed_client:
            active_client.close()

    return ContractReport(
        base_url=normalized_base,
        spec_title=spec.title,
        total_endpoints=len(spec.endpoints),
        total_requests=total_requests,
        passed_requests=passed_requests,
        violations=violations,
    )
