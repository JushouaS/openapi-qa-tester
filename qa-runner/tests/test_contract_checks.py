import json
from pathlib import Path

import httpx
import pytest

from qa_runner.allowlist import HostNotAllowedError
from qa_runner.cli import main as cli_main
from qa_runner.contract_checks import generate_contract_cases, run_contract_checks
from qa_runner.spec_loader import load_spec

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_openapi.json"


def _clean_mock_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path

    if request.method == "GET" and path == "/health":
        return httpx.Response(200, json={"status": "ok"}, request=request)

    if request.method == "GET" and path == "/items":
        limit = request.url.params.get("limit")
        if limit is not None:
            try:
                limit_int = int(limit)
            except ValueError:
                return httpx.Response(422, json={"detail": "Invalid limit"}, request=request)
            if limit_int < 1 or limit_int > 100:
                return httpx.Response(422, json={"detail": "Limit out of range"}, request=request)
        return httpx.Response(
            200,
            json=[
                {
                    "id": 1,
                    "title": "Sample item",
                    "description": None,
                    "completed": False,
                    "owner_id": 1,
                }
            ],
            request=request,
        )

    if request.method == "POST" and path == "/items":
        try:
            body = json.loads(request.content.decode("utf-8"))
        except ValueError:
            return httpx.Response(422, json={"detail": "Invalid JSON"}, request=request)
        if not isinstance(body, dict):
            return httpx.Response(422, json={"detail": "Expected object"}, request=request)
        title = body.get("title")
        if not isinstance(title, str) or not title:
            return httpx.Response(422, json={"detail": "Invalid title"}, request=request)
        if "description" in body and body["description"] is not None and not isinstance(body["description"], str):
            return httpx.Response(422, json={"detail": "Invalid description"}, request=request)
        if "completed" in body and not isinstance(body["completed"], bool):
            return httpx.Response(422, json={"detail": "Invalid completed"}, request=request)
        if "priority" in body:
            prio = body["priority"]
            if isinstance(prio, bool) or not isinstance(prio, int) or prio < 1 or prio > 5:
                return httpx.Response(422, json={"detail": "Invalid priority"}, request=request)
        return httpx.Response(
            201,
            json={
                "id": 10,
                "title": title,
                "description": body.get("description"),
                "completed": body.get("completed", False),
                "owner_id": 1,
            },
            request=request,
        )

    if request.method == "GET" and path.startswith("/items/"):
        raw_id = path.removeprefix("/items/")
        try:
            item_id = int(raw_id)
        except ValueError:
            return httpx.Response(422, json={"detail": "Invalid item_id"}, request=request)
        if item_id < 1:
            return httpx.Response(422, json={"detail": "item_id must be >= 1"}, request=request)
        if item_id > 1000:
            return httpx.Response(404, json={"detail": "Item not found"}, request=request)
        return httpx.Response(
            200,
            json={
                "id": item_id,
                "title": "Existing item",
                "description": "Details",
                "completed": True,
                "owner_id": 1,
            },
            request=request,
        )

    return httpx.Response(404, json={"detail": "Not found"}, request=request)


def test_generate_contract_cases_covers_all_defensive_categories() -> None:
    spec = load_spec(str(FIXTURE_PATH))
    all_categories: set[str] = set()
    for endpoint in spec.endpoints:
        cases = generate_contract_cases(endpoint, max_examples=2)
        all_categories.update(case.category for case in cases)

    assert {
        "baseline",
        "missing_required_field",
        "wrong_json_type",
        "boundary_integer",
        "empty_string",
        "unexpected_query_param",
    }.issubset(all_categories)


def test_clean_mock_api_has_zero_violations() -> None:
    spec = load_spec(str(FIXTURE_PATH))
    transport = httpx.MockTransport(_clean_mock_handler)
    with httpx.Client(transport=transport) as client:
        report = run_contract_checks(
            spec,
            "http://localhost:8000",
            max_examples=2,
            client=client,
        )

    assert report.total_endpoints == 4
    assert report.total_requests > 0
    assert report.passed_requests == report.total_requests
    assert report.violations == []
    assert report.has_violations is False


def test_detects_mock_500_error() -> None:
    spec = load_spec(str(FIXTURE_PATH))

    def _handler_with_500(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/items/-1":
            return httpx.Response(500, text="Internal Server Error: unhandled negative ID", request=request)
        return _clean_mock_handler(request)

    transport = httpx.MockTransport(_handler_with_500)
    with httpx.Client(transport=transport) as client:
        report = run_contract_checks(
            spec,
            "http://127.0.0.1:8000",
            max_examples=2,
            client=client,
        )

    assert report.has_violations is True
    five_hundreds = [v for v in report.violations if v.kind == "unhandled_500"]
    assert len(five_hundreds) == 1
    assert five_hundreds[0].path == "/items/{item_id}"
    assert five_hundreds[0].status_code == 500


def test_detects_response_schema_mismatch() -> None:
    spec = load_spec(str(FIXTURE_PATH))

    def _handler_with_schema_mismatch(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/health":
            # 'status' should be a string, not an integer
            return httpx.Response(200, json={"status": 12345}, request=request)
        return _clean_mock_handler(request)

    transport = httpx.MockTransport(_handler_with_schema_mismatch)
    with httpx.Client(transport=transport) as client:
        report = run_contract_checks(
            spec,
            "http://localhost:8000",
            max_examples=2,
            client=client,
        )

    assert report.has_violations is True
    mismatches = [v for v in report.violations if v.kind == "schema_mismatch"]
    assert len(mismatches) >= 1
    assert all(v.path == "/health" for v in mismatches)
    assert "status" in mismatches[0].detail


def test_detects_undocumented_status_code() -> None:
    spec = load_spec(str(FIXTURE_PATH))

    def _handler_with_undocumented_status(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/health":
            return httpx.Response(418, json={"detail": "teapot"}, request=request)
        return _clean_mock_handler(request)

    transport = httpx.MockTransport(_handler_with_undocumented_status)
    with httpx.Client(transport=transport) as client:
        report = run_contract_checks(
            spec,
            "http://localhost:8000",
            max_examples=1,
            client=client,
        )

    undocumented = [v for v in report.violations if v.kind == "undocumented_status"]
    assert len(undocumented) >= 1
    assert undocumented[0].status_code == 418


def test_contract_checks_enforces_base_url_allowlist() -> None:
    spec = load_spec(str(FIXTURE_PATH))
    with pytest.raises(HostNotAllowedError):
        run_contract_checks(spec, "https://example.com")


def test_cli_rejects_disallowed_host_with_exit_code_2() -> None:
    exit_code = cli_main(
        [
            "--spec",
            str(FIXTURE_PATH),
            "--base-url",
            "https://example.com",
        ]
    )
    assert exit_code == 2
