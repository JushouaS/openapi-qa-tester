from collections.abc import Generator
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from qa_runner.allowlist import HostNotAllowedError
from qa_runner.auth_checks import AuthPolicyError, load_auth_policy, run_auth_checks
from qa_runner.cli import main as cli_main

POLICY_PATH = Path(__file__).parent / "auth_policy.yaml"
SAMPLE_API_DIR = Path(__file__).resolve().parents[2] / "sample-api"


@pytest.fixture()
def sample_api_client(tmp_path: Path) -> Generator[TestClient, None, None]:
    if str(SAMPLE_API_DIR) not in sys.path:
        sys.path.insert(0, str(SAMPLE_API_DIR))

    from app.database import Base, get_db
    from app.main import app as sample_app
    from seed import seed_database

    db_file = tmp_path / "sample_api_auth_test.db"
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


def test_auth_checks_catches_both_sample_api_demo_bugs(
    sample_api_client: TestClient,
) -> None:
    report = run_auth_checks(
        POLICY_PATH,
        "http://localhost:8000",
        client=sample_api_client,
    )

    # 3 endpoints * 3 unauth variants (9) + 2 cross-user assertions + 1 role check = 12
    assert report.total_checks == 12
    assert report.has_failures is True
    assert report.failed_checks == 2
    assert report.passed_checks == 10

    # 1. All unauthenticated access checks PASS (401 for missing, malformed, expired dummy)
    unauth_results = [r for r in report.results if r.check_type == "unauthenticated_access"]
    assert len(unauth_results) == 9
    assert all(r.status == "PASS" and r.actual_status == 401 for r in unauth_results)

    # 2. Cross-user isolation: DELETE /items/{id} PASSES (403), GET /items/{id} FAILS (200)
    cross_results = {
        (r.method, r.endpoint): r
        for r in report.results
        if r.check_type == "cross_user_isolation"
    }
    delete_res = cross_results[("DELETE", "/items/{id}")]
    assert delete_res.status == "PASS"
    assert delete_res.actual_status == 403
    assert delete_res.expected_status == [403, 404]

    get_res = cross_results[("GET", "/items/{id}")]
    assert get_res.status == "FAIL"
    assert get_res.actual_status == 200
    assert get_res.expected_status == [403, 404]
    assert "item.owner_id == current_user.id" in get_res.remediation

    # 3. Role enforcement: GET /admin/stats FAILS (200 instead of 403)
    role_results = [r for r in report.results if r.check_type == "role_enforcement"]
    assert len(role_results) == 1
    admin_res = role_results[0]
    assert admin_res.endpoint == "/admin/stats"
    assert admin_res.method == "GET"
    assert admin_res.status == "FAIL"
    assert admin_res.actual_status == 200
    assert admin_res.expected_status == [403]
    assert "admin" in admin_res.remediation.lower()

    # Serializable report structure
    serialized = report.to_dict()
    assert serialized["failed_checks"] == 2
    assert serialized["passed_checks"] == 10
    assert len(serialized["results"]) == 12


def test_auth_checks_enforces_allowlist() -> None:
    with pytest.raises(HostNotAllowedError):
        run_auth_checks(POLICY_PATH, "https://example.com")


def test_load_auth_policy_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(AuthPolicyError):
        load_auth_policy(tmp_path / "missing_policy.yaml")


def test_cli_auth_rejects_disallowed_host_with_exit_code_2() -> None:
    exit_code = cli_main(
        [
            "--spec",
            str(Path(__file__).parent / "fixtures" / "sample_openapi.json"),
            "--policy",
            str(POLICY_PATH),
            "--base-url",
            "https://example.com",
        ]
    )
    assert exit_code == 2
