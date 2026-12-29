import json
from pathlib import Path

import httpx
import pytest
import yaml

from qa_runner.allowlist import (
    HostNotAllowedError,
    load_allowed_hosts_from_config,
    validate_target_url,
)
from qa_runner.spec_loader import SpecLoadError, load_spec

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_openapi.json"


def test_load_spec_from_json_and_extracts_metadata() -> None:
    spec = load_spec(str(FIXTURE_PATH))

    assert spec.title == "Sample Notes & Tasks API"
    assert spec.openapi_version == "3.1.0"
    assert "HTTPBearer" in spec.security_schemes
    assert spec.security_schemes["HTTPBearer"].type == "http"
    assert spec.security_schemes["HTTPBearer"].scheme == "bearer"

    endpoints_by_key = {(ep.method, ep.path): ep for ep in spec.endpoints}
    assert set(endpoints_by_key.keys()) == {
        ("GET", "/health"),
        ("GET", "/items"),
        ("POST", "/items"),
        ("GET", "/items/{item_id}"),
    }

    list_ep = endpoints_by_key[("GET", "/items")]
    assert [p.name for p in list_ep.query_params] == ["limit", "q"]
    assert list_ep.security == [{"HTTPBearer": []}]

    create_ep = endpoints_by_key[("POST", "/items")]
    assert create_ep.request_body_required is True
    assert create_ep.request_body_schema is not None
    assert "title" in create_ep.request_body_schema["properties"]
    assert "201" in create_ep.responses

    get_item_ep = endpoints_by_key[("GET", "/items/{item_id}")]
    assert [p.name for p in get_item_ep.path_params] == ["item_id"]
    assert get_item_ep.path_params[0].required is True


def test_load_spec_from_yaml_file(tmp_path: Path) -> None:
    raw = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    yaml_file = tmp_path / "openapi.yaml"
    yaml_file.write_text(yaml.safe_dump(raw), encoding="utf-8")

    spec = load_spec(str(yaml_file))
    assert len(spec.endpoints) == 4
    assert spec.title == "Sample Notes & Tasks API"


def test_load_spec_from_allowlisted_url() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, text=raw_text, request=request)
    )
    with httpx.Client(transport=transport) as client:
        spec = load_spec("http://localhost:8000/openapi.json", client=client)
        docker_spec = load_spec("http://sample-api:8000/openapi.json", client=client)

    assert len(spec.endpoints) == 4
    assert len(docker_spec.endpoints) == 4


def test_allowlist_rejects_external_hosts_unless_configured(tmp_path: Path) -> None:
    with pytest.raises(HostNotAllowedError):
        load_spec("https://example.com/openapi.json")

    with pytest.raises(HostNotAllowedError):
        validate_target_url("http://8.8.8.8:8000/openapi.json")

    config_file = tmp_path / "qa-config.yaml"
    config_file.write_text(
        yaml.safe_dump({"allowed_hosts": ["staging.internal.local"]}),
        encoding="utf-8",
    )
    extra_hosts = load_allowed_hosts_from_config(config_file)
    assert "staging.internal.local" in extra_hosts
    assert (
        validate_target_url(
            "https://staging.internal.local/openapi.json",
            extra_allowed_hosts=extra_hosts,
        )
        == "https://staging.internal.local/openapi.json"
    )


def test_load_spec_rejects_missing_file_and_non_v3(tmp_path: Path) -> None:
    with pytest.raises(SpecLoadError):
        load_spec(str(tmp_path / "does-not-exist.json"))

    swagger2 = tmp_path / "swagger2.json"
    swagger2.write_text(json.dumps({"swagger": "2.0", "paths": {}}), encoding="utf-8")
    with pytest.raises(SpecLoadError):
        load_spec(str(swagger2))
