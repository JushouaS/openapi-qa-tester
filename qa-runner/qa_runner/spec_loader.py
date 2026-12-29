"""OpenAPI 3.x specification loader and structured endpoint extractor."""

from collections.abc import Iterable
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

import httpx
import yaml

from qa_runner.allowlist import validate_target_url

HTTP_METHODS: tuple[str, ...] = ("get", "post", "put", "patch", "delete", "options", "head")


class SpecLoadError(ValueError):
    """Raised when an OpenAPI 3.x spec cannot be loaded or parsed."""


@dataclass(frozen=True)
class SecuritySchemeSpec:
    name: str
    type: str
    scheme: str | None = None
    location: str | None = None
    param_name: str | None = None
    bearer_format: str | None = None


@dataclass(frozen=True)
class ParameterSpec:
    name: str
    location: str
    required: bool
    schema: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EndpointSpec:
    path: str
    method: str
    operation_id: str | None
    summary: str | None
    path_params: list[ParameterSpec] = field(default_factory=list)
    query_params: list[ParameterSpec] = field(default_factory=list)
    header_params: list[ParameterSpec] = field(default_factory=list)
    request_body_schema: dict[str, Any] | None = None
    request_body_required: bool = False
    responses: dict[str, dict[str, Any] | None] = field(default_factory=dict)
    security: list[dict[str, list[str]]] = field(default_factory=list)


@dataclass(frozen=True)
class LoadedSpec:
    title: str
    version: str
    openapi_version: str
    raw_spec: dict[str, Any]
    endpoints: list[EndpointSpec]
    security_schemes: dict[str, SecuritySchemeSpec]
    global_security: list[dict[str, list[str]]] = field(default_factory=list)


def _lookup_pointer(root: dict[str, Any], ref: str) -> Any:
    if not ref.startswith("#/"):
        raise SpecLoadError(f"Only local JSON pointer $refs are supported, got: {ref!r}")
    current: Any = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            raise SpecLoadError(f"Unresolvable $ref pointer: {ref!r}")
    return current


def _resolve_refs(
    node: Any,
    root: dict[str, Any],
    seen: frozenset[str] = frozenset(),
) -> Any:
    if isinstance(node, list):
        return [_resolve_refs(item, root, seen) for item in node]
    if not isinstance(node, dict):
        return node

    if "$ref" in node and isinstance(node["$ref"], str):
        ref = node["$ref"]
        if ref in seen:
            return {}
        target = _lookup_pointer(root, ref)
        resolved = _resolve_refs(target, root, seen | {ref})
        if isinstance(resolved, dict):
            siblings = {
                k: _resolve_refs(v, root, seen)
                for k, v in node.items()
                if k != "$ref"
            }
            return {**resolved, **siblings}
        return resolved

    resolved_dict = {k: _resolve_refs(v, root, seen) for k, v in node.items()}

    # Normalize OpenAPI 3.0 `nullable: true` into standard JSON Schema union type.
    if resolved_dict.get("nullable") is True:
        resolved_dict = dict(resolved_dict)
        resolved_dict.pop("nullable", None)
        if "type" in resolved_dict and isinstance(resolved_dict["type"], str):
            resolved_dict["type"] = [resolved_dict["type"], "null"]
        elif "anyOf" in resolved_dict and isinstance(resolved_dict["anyOf"], list):
            if {"type": "null"} not in resolved_dict["anyOf"]:
                resolved_dict["anyOf"] = [*resolved_dict["anyOf"], {"type": "null"}]

    return resolved_dict


def _parse_spec_text(text: str, source: str) -> dict[str, Any]:
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        try:
            parsed = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SpecLoadError(f"Failed to parse OpenAPI spec from {source!r}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise SpecLoadError(f"OpenAPI spec from {source!r} must be a JSON/YAML object")
    return parsed


def _extract_security_schemes(raw_spec: dict[str, Any]) -> dict[str, SecuritySchemeSpec]:
    components = raw_spec.get("components")
    if not isinstance(components, dict):
        return {}
    raw_schemes = components.get("securitySchemes")
    if not isinstance(raw_schemes, dict):
        return {}

    schemes: dict[str, SecuritySchemeSpec] = {}
    for name, raw_scheme in raw_schemes.items():
        resolved = _resolve_refs(raw_scheme, raw_spec)
        if not isinstance(resolved, dict):
            continue
        schemes[name] = SecuritySchemeSpec(
            name=name,
            type=str(resolved.get("type", "")),
            scheme=resolved.get("scheme"),
            location=resolved.get("in"),
            param_name=resolved.get("name"),
            bearer_format=resolved.get("bearerFormat"),
        )
    return schemes


def _extract_parameters(
    path_item: dict[str, Any],
    operation: dict[str, Any],
    raw_spec: dict[str, Any],
) -> tuple[list[ParameterSpec], list[ParameterSpec], list[ParameterSpec]]:
    merged: dict[tuple[str, str], ParameterSpec] = {}
    for source_list in (path_item.get("parameters", []), operation.get("parameters", [])):
        if not isinstance(source_list, list):
            continue
        for raw_param in source_list:
            param = _resolve_refs(raw_param, raw_spec)
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            location = param.get("in")
            if not isinstance(name, str) or not isinstance(location, str):
                continue
            schema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
            merged[(name, location)] = ParameterSpec(
                name=name,
                location=location,
                required=bool(param.get("required", location == "path")),
                schema=schema,
            )

    path_params = [p for p in merged.values() if p.location == "path"]
    query_params = [p for p in merged.values() if p.location == "query"]
    header_params = [p for p in merged.values() if p.location == "header"]
    return path_params, query_params, header_params


def _extract_request_body(
    operation: dict[str, Any],
    raw_spec: dict[str, Any],
) -> tuple[dict[str, Any] | None, bool]:
    raw_body = operation.get("requestBody")
    if not raw_body:
        return None, False
    body = _resolve_refs(raw_body, raw_spec)
    if not isinstance(body, dict):
        return None, False

    required = bool(body.get("required", False))
    content = body.get("content")
    if not isinstance(content, dict):
        return None, required

    json_media = content.get("application/json")
    if not isinstance(json_media, dict):
        for media_type, media_obj in content.items():
            if "json" in media_type.lower() and isinstance(media_obj, dict):
                json_media = media_obj
                break

    if not isinstance(json_media, dict):
        return None, required

    schema = json_media.get("schema")
    return (schema if isinstance(schema, dict) else None), required


def _extract_responses(
    operation: dict[str, Any],
    raw_spec: dict[str, Any],
) -> dict[str, dict[str, Any] | None]:
    raw_responses = operation.get("responses")
    if not isinstance(raw_responses, dict):
        return {}

    responses: dict[str, dict[str, Any] | None] = {}
    for status_code, raw_resp in raw_responses.items():
        resp = _resolve_refs(raw_resp, raw_spec)
        if not isinstance(resp, dict):
            responses[str(status_code)] = None
            continue
        content = resp.get("content")
        schema: dict[str, Any] | None = None
        if isinstance(content, dict):
            json_media = content.get("application/json")
            if not isinstance(json_media, dict):
                for media_type, media_obj in content.items():
                    if "json" in media_type.lower() and isinstance(media_obj, dict):
                        json_media = media_obj
                        break
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                schema = json_media["schema"]
        responses[str(status_code)] = schema
    return responses


def parse_openapi_dict(raw_spec: dict[str, Any]) -> LoadedSpec:
    openapi_version = str(raw_spec.get("openapi", ""))
    if not openapi_version.startswith("3."):
        raise SpecLoadError(
            f"Unsupported OpenAPI version {openapi_version!r}; expected OpenAPI 3.x"
        )

    paths = raw_spec.get("paths")
    if not isinstance(paths, dict):
        raise SpecLoadError("OpenAPI spec is missing a valid 'paths' object")

    info = raw_spec.get("info") if isinstance(raw_spec.get("info"), dict) else {}
    title = str(info.get("title", "Untitled API"))
    version = str(info.get("version", "0.0.0"))

    raw_global_security = raw_spec.get("security")
    global_security = (
        raw_global_security if isinstance(raw_global_security, list) else []
    )
    security_schemes = _extract_security_schemes(raw_spec)

    endpoints: list[EndpointSpec] = []
    for path, raw_path_item in paths.items():
        path_item = _resolve_refs(raw_path_item, raw_spec)
        if not isinstance(path_item, dict):
            continue
        for method in HTTP_METHODS:
            raw_op = path_item.get(method)
            if not isinstance(raw_op, dict):
                continue
            path_params, query_params, header_params = _extract_parameters(
                path_item, raw_op, raw_spec
            )
            req_schema, req_required = _extract_request_body(raw_op, raw_spec)
            responses = _extract_responses(raw_op, raw_spec)
            op_security = raw_op.get("security")
            effective_security = (
                op_security if isinstance(op_security, list) else list(global_security)
            )
            endpoints.append(
                EndpointSpec(
                    path=path,
                    method=method.upper(),
                    operation_id=raw_op.get("operationId"),
                    summary=raw_op.get("summary"),
                    path_params=path_params,
                    query_params=query_params,
                    header_params=header_params,
                    request_body_schema=req_schema,
                    request_body_required=req_required,
                    responses=responses,
                    security=effective_security,
                )
            )

    return LoadedSpec(
        title=title,
        version=version,
        openapi_version=openapi_version,
        raw_spec=raw_spec,
        endpoints=endpoints,
        security_schemes=security_schemes,
        global_security=global_security,
    )


def load_spec(
    source: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
    client: httpx.Client | None = None,
    timeout: float = 10.0,
) -> LoadedSpec:
    """Load an OpenAPI 3.x spec from a local JSON/YAML file or allowlisted URL."""
    if source.startswith(("http://", "https://")):
        validate_target_url(source, extra_allowed_hosts=allowed_hosts)
        if client is not None:
            response = client.get(source)
        else:
            with httpx.Client(timeout=timeout) as temp_client:
                response = temp_client.get(source)
        if response.status_code >= 400:
            raise SpecLoadError(
                f"Failed to fetch OpenAPI spec from {source!r}: HTTP {response.status_code}"
            )
        raw_spec = _parse_spec_text(response.text, source)
    else:
        path = Path(source)
        if not path.is_file():
            raise SpecLoadError(f"OpenAPI spec file not found: {path}")
        raw_spec = _parse_spec_text(path.read_text(encoding="utf-8"), str(path))

    return parse_openapi_dict(raw_spec)
