from collections.abc import Generator
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from qa_runner.auth_checks import AuthCheckResult, AuthReport
from qa_runner.cli import build_parser, main as cli_main
from qa_runner.contract_checks import ContractReport, ContractViolation
from qa_runner.reporter import (
    UnifiedQAReport,
    render_html,
    render_markdown,
)
from tests.test_contract_checks import FIXTURE_PATH, _clean_mock_handler

POLICY_PATH = Path(__file__).parent / "auth_policy.yaml"
SAMPLE_API_DIR = Path(__file__).resolve().parents[2] / "sample-api"


@pytest.fixture()
def sample_api_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    if str(SAMPLE_API_DIR) not in sys.path:
        sys.path.insert(0, str(SAMPLE_API_DIR))

    from app.database import Base, get_db
    from app.main import app as sample_app
    from seed import seed_database

    db_file = tmp_path / "sample_api_cli_test.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
    )
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)

    db: Session = TestingSessionLocal()
    seed_database(db)

    def _override_get_db() -> Generator[Session, None, None]:
        yield db

    sample_app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(sample_app, base_url="http://localhost:8000") as client:
            yield client
    finally:
        sample_app.dependency_overrides.clear()
        db.close()
        engine.dispose()


def test_render_markdown_and_html_with_failures_and_escaping() -> None:
    contract = ContractReport(
        base_url="http://localhost:8000",
        spec_title="Demo <API>",
        total_endpoints=2,
        total_requests=10,
        passed_requests=9,
        violations=[
            ContractViolation(
                kind="unhandled_500",
                method="GET",
                path="/items/{item_id}",
                case_name="path_item_id_boundary_-1",
                category="boundary_integer",
                status_code=500,
                detail="Unhandled <error> in handler",
            )
        ],
    )
    auth = AuthReport(
        base_url="http://localhost:8000",
        policy_path="tests/auth_policy.yaml",
        results=[
            AuthCheckResult(
                endpoint="/items",
                method="GET",
                check_type="unauthenticated_access",
                case_name="no_auth_header",
                expected_status=[401, 403],
                actual_status=401,
                status="PASS",
                remediation="",
            ),
            AuthCheckResult(
                endpoint="/items/{id}",
                method="GET",
                check_type="cross_user_isolation",
                case_name="bob_accessing_alice_resource",
                expected_status=[403, 404],
                actual_status=200,
                status="FAIL",
                remediation="Verify `item.owner_id == current_user.id` before returning the record.",
            ),
        ],
    )

    unified = UnifiedQAReport(contract_report=contract, auth_report=auth)
    assert unified.total_checks == 12
    assert unified.passed_checks == 10
    assert unified.failed_checks == 2
    assert unified.overall_status == "FAIL"
    assert round(unified.pass_rate, 1) == 83.3

    md = render_markdown(unified)
    assert "## Contract Checks" in md
    assert "## Authorization Checks" in md
    assert "83.3%" in md
    assert "Verify `item.owner_id == current_user.id`" in md
    assert "`500`" in md

    html_doc = render_html(unified)
    assert "<!DOCTYPE html>" in html_doc
    assert "<style>" in html_doc
    assert "cdn." not in html_doc.lower()
    assert "<details class=\"failure-detail\"" in html_doc
    assert "Demo &lt;API&gt;" in html_doc
    assert "Unhandled &lt;error&gt; in handler" in html_doc
    assert "GATE: FAIL" in html_doc


def test_cli_defaults_max_examples_to_20() -> None:
    parser = build_parser()
    args = parser.parse_args(
        ["--spec", str(FIXTURE_PATH), "--base-url", "http://localhost:8000"]
    )
    assert args.max_examples == 20


def test_unified_cli_exits_0_when_all_checks_pass(tmp_path: Path) -> None:
    md_out = tmp_path / "pass.md"
    html_out = tmp_path / "pass.html"
    transport = httpx.MockTransport(_clean_mock_handler)
    with httpx.Client(transport=transport) as client:
        exit_code = cli_main(
            [
                "--spec",
                str(FIXTURE_PATH),
                "--base-url",
                "http://localhost:8000",
                "--max-examples",
                "2",
                "--md-out",
                str(md_out),
                "--html-out",
                str(html_out),
            ],
            client=client,
        )

    assert exit_code == 0
    assert md_out.is_file()
    assert html_out.is_file()
    assert "**PASS**" in md_out.read_text(encoding="utf-8")
    assert "GATE: PASS" in html_out.read_text(encoding="utf-8")


def test_unified_cli_exits_1_on_sample_api_demo_bugs(
    sample_api_client: TestClient, tmp_path: Path
) -> None:
    md_out = tmp_path / "sample-report.md"
    html_out = tmp_path / "sample-report.html"

    exit_code = cli_main(
        [
            "--spec",
            "http://localhost:8000/openapi.json",
            "--base-url",
            "http://localhost:8000",
            "--policy",
            str(POLICY_PATH),
            "--max-examples",
            "3",
            "--md-out",
            str(md_out),
            "--html-out",
            str(html_out),
        ],
        client=sample_api_client,
    )

    assert exit_code == 1
    md_text = md_out.read_text(encoding="utf-8")
    html_text = html_out.read_text(encoding="utf-8")

    assert "All OpenAPI contract checks passed with 0 violations." in md_text
    assert "## Authorization Checks" in md_text
    assert "item.owner_id == current_user.id" in md_text
    assert "current_user.role == 'admin'" in md_text
    assert "GATE: FAIL" in html_text
    assert "<details class=\"failure-detail\"" in html_text
