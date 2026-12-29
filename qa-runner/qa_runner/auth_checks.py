"""Declarative access-control regression checks driven by a YAML policy file."""

import base64
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml

from qa_runner.allowlist import validate_target_url


class AuthPolicyError(ValueError):
    """Raised when an auth policy file is invalid or test authentication fails."""


@dataclass(frozen=True)
class AuthCheckResult:
    endpoint: str
    method: str
    check_type: str  # "unauthenticated_access" | "cross_user_isolation" | "role_enforcement"
    case_name: str
    expected_status: list[int]
    actual_status: int
    status: Literal["PASS", "FAIL"]
    remediation: str


@dataclass
class AuthReport:
    base_url: str
    policy_path: str
    results: list[AuthCheckResult] = field(default_factory=list)

    @property
    def total_checks(self) -> int:
        return len(self.results)

    @property
    def passed_checks(self) -> int:
        return sum(1 for r in self.results if r.status == "PASS")

    @property
    def failed_checks(self) -> int:
        return sum(1 for r in self.results if r.status == "FAIL")

    @property
    def has_failures(self) -> bool:
        return self.failed_checks > 0

    @property
    def failures(self) -> list[AuthCheckResult]:
        return [r for r in self.results if r.status == "FAIL"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_url": self.base_url,
            "policy_path": self.policy_path,
            "total_checks": self.total_checks,
            "passed_checks": self.passed_checks,
            "failed_checks": self.failed_checks,
            "results": [asdict(r) for r in self.results],
        }


@dataclass(frozen=True)
class AuthUserConfig:
    name: str
    username: str
    password_env: str | None = None
    default_password: str | None = None
    role: str = "user"

    def resolve_password(self) -> str:
        if self.password_env:
            env_val = os.getenv(self.password_env)
            if env_val:
                return env_val
        if self.default_password is not None:
            return self.default_password
        raise AuthPolicyError(
            f"Password for user '{self.name}' not found in environment variable "
            f"'{self.password_env}' and no default_password was configured."
        )


@dataclass(frozen=True)
class AuthPolicy:
    login_path: str
    token_field: str
    users: dict[str, AuthUserConfig]
    unauthenticated_checks: list[dict[str, Any]]
    cross_user_checks: list[dict[str, Any]]
    role_checks: list[dict[str, Any]]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_expired_dummy_token() -> str:
    """Return a structurally JWT-like expired dummy token for negative auth checks."""
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps({"sub": "expired-qa-user", "exp": 1}).encode("utf-8"))
    signature = _b64url(b"dummy-invalid-signature")
    return f"{header}.{payload}.{signature}"


def load_auth_policy(policy_path: str | Path) -> AuthPolicy:
    """Load and validate a YAML/JSON declarative access-control policy."""
    path = Path(policy_path)
    if not path.is_file():
        raise AuthPolicyError(f"Auth policy file not found: {path}")

    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise AuthPolicyError(f"Failed to parse auth policy {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise AuthPolicyError("Auth policy must be a YAML/JSON mapping")

    auth_cfg = raw.get("auth")
    if not isinstance(auth_cfg, dict):
        raise AuthPolicyError("Auth policy is missing required 'auth' section")

    login_path = str(auth_cfg.get("login_path", "/auth/login"))
    token_field = str(auth_cfg.get("token_field", "access_token"))
    raw_users = auth_cfg.get("users")
    if not isinstance(raw_users, dict) or not raw_users:
        raise AuthPolicyError("Auth policy 'auth.users' must define at least one user")

    users: dict[str, AuthUserConfig] = {}
    for name, cfg in raw_users.items():
        if not isinstance(cfg, dict) or not cfg.get("username"):
            raise AuthPolicyError(f"Invalid user entry '{name}' in auth policy")
        users[str(name)] = AuthUserConfig(
            name=str(name),
            username=str(cfg["username"]),
            password_env=cfg.get("password_env"),
            default_password=cfg.get("default_password"),
            role=str(cfg.get("role", "user")),
        )

    unauth = raw.get("unauthenticated_checks", [])
    cross_user = raw.get("cross_user_checks", [])
    role_checks = raw.get("role_checks", [])
    if not all(isinstance(section, list) for section in (unauth, cross_user, role_checks)):
        raise AuthPolicyError(
            "Policy check sections (unauthenticated_checks, cross_user_checks, role_checks) "
            "must be lists"
        )

    return AuthPolicy(
        login_path=login_path,
        token_field=token_field,
        users=users,
        unauthenticated_checks=unauth,
        cross_user_checks=cross_user,
        role_checks=role_checks,
    )


def _normalize_expected_statuses(value: Any, default: list[int]) -> list[int]:
    if value is None:
        return list(default)
    if isinstance(value, int):
        return [value]
    if isinstance(value, list) and all(isinstance(v, int) for v in value):
        return list(value)
    raise AuthPolicyError(f"Invalid expected_status value: {value!r}")


def _authenticate_user(
    client: httpx.Client,
    base_url: str,
    policy: AuthPolicy,
    user_key: str,
    token_cache: dict[str, str],
) -> str:
    if user_key in token_cache:
        return token_cache[user_key]

    user = policy.users.get(user_key)
    if user is None:
        raise AuthPolicyError(f"Unknown user '{user_key}' referenced in auth policy")

    password = user.resolve_password()
    url = f"{base_url}{policy.login_path}"
    response = client.post(
        url,
        json={"username": user.username, "password": password},
    )
    if response.status_code != 200:
        raise AuthPolicyError(
            f"Failed to authenticate test user '{user.username}' at {policy.login_path}: "
            f"HTTP {response.status_code} ({response.text[:150]})"
        )

    try:
        payload = response.json()
    except ValueError as exc:
        raise AuthPolicyError(f"Login endpoint did not return valid JSON: {exc}") from exc

    token = payload.get(policy.token_field)
    if not isinstance(token, str) or not token:
        raise AuthPolicyError(
            f"Login response for '{user.username}' missing token field '{policy.token_field}'"
        )

    token_cache[user_key] = token
    return token


def _run_unauthenticated_checks(
    client: httpx.Client,
    base_url: str,
    policy: AuthPolicy,
) -> list[AuthCheckResult]:
    results: list[AuthCheckResult] = []
    expired_dummy = _make_expired_dummy_token()
    token_variants: list[tuple[str, dict[str, str]]] = [
        ("no_auth_header", {}),
        ("malformed_bearer_token", {"Authorization": "Bearer malformed.token.value"}),
        ("expired_dummy_token", {"Authorization": f"Bearer {expired_dummy}"}),
    ]

    for check in policy.unauthenticated_checks:
        method = str(check.get("method", "GET")).upper()
        path = str(check["path"])
        body = check.get("body")
        expected = _normalize_expected_statuses(check.get("expected_status"), [401, 403])
        remediation = str(
            check.get(
                "remediation",
                f"Require valid authentication on {method} {path} and return 401/403.",
            )
        )

        for case_name, headers in token_variants:
            kwargs: dict[str, Any] = {"headers": headers or None}
            if body is not None:
                kwargs["json"] = body
            response = client.request(method, f"{base_url}{path}", **kwargs)
            passed = response.status_code in expected
            results.append(
                AuthCheckResult(
                    endpoint=path,
                    method=method,
                    check_type="unauthenticated_access",
                    case_name=case_name,
                    expected_status=expected,
                    actual_status=response.status_code,
                    status="PASS" if passed else "FAIL",
                    remediation="" if passed else remediation,
                )
            )

    return results


def _run_cross_user_checks(
    client: httpx.Client,
    base_url: str,
    policy: AuthPolicy,
    token_cache: dict[str, str],
) -> list[AuthCheckResult]:
    results: list[AuthCheckResult] = []

    for check in policy.cross_user_checks:
        owner_key = str(check["owner"])
        other_key = str(check["other_user"])
        setup = check.get("setup")
        assertions = check.get("assertions", [])
        if not isinstance(setup, dict) or not isinstance(assertions, list):
            raise AuthPolicyError("Each cross_user_checks entry must define 'setup' and 'assertions'")

        owner_token = _authenticate_user(client, base_url, policy, owner_key, token_cache)
        other_token = _authenticate_user(client, base_url, policy, other_key, token_cache)

        setup_method = str(setup.get("method", "POST")).upper()
        setup_path = str(setup["path"])
        setup_body = setup.get("body")
        id_field = str(setup.get("id_field", "id"))

        setup_kwargs: dict[str, Any] = {
            "headers": {"Authorization": f"Bearer {owner_token}"},
        }
        if setup_body is not None:
            setup_kwargs["json"] = setup_body

        setup_resp = client.request(setup_method, f"{base_url}{setup_path}", **setup_kwargs)
        if setup_resp.status_code not in {200, 201}:
            raise AuthPolicyError(
                f"Setup step {setup_method} {setup_path} for owner '{owner_key}' failed: "
                f"HTTP {setup_resp.status_code} ({setup_resp.text[:150]})"
            )

        resource_id = setup_resp.json().get(id_field)
        if resource_id is None:
            raise AuthPolicyError(
                f"Setup response from {setup_method} {setup_path} missing '{id_field}'"
            )

        for assertion in assertions:
            method = str(assertion.get("method", "GET")).upper()
            path_template = str(assertion["path"])
            rendered_path = path_template.replace(f"{{{id_field}}}", str(resource_id)).replace(
                "{id}", str(resource_id)
            )
            expected = _normalize_expected_statuses(
                assertion.get("expected_status"), [403, 404]
            )
            remediation = str(
                assertion.get(
                    "remediation",
                    "Verify `item.owner_id == current_user.id` before returning or modifying the record.",
                )
            )

            resp = client.request(
                method,
                f"{base_url}{rendered_path}",
                headers={"Authorization": f"Bearer {other_token}"},
            )
            passed = resp.status_code in expected
            results.append(
                AuthCheckResult(
                    endpoint=path_template,
                    method=method,
                    check_type="cross_user_isolation",
                    case_name=f"{other_key}_accessing_{owner_key}_resource",
                    expected_status=expected,
                    actual_status=resp.status_code,
                    status="PASS" if passed else "FAIL",
                    remediation="" if passed else remediation,
                )
            )

    return results


def _run_role_checks(
    client: httpx.Client,
    base_url: str,
    policy: AuthPolicy,
    token_cache: dict[str, str],
) -> list[AuthCheckResult]:
    results: list[AuthCheckResult] = []

    for check in policy.role_checks:
        actor_key = str(check["actor"])
        required_role = str(check.get("required_role", "admin"))
        method = str(check.get("method", "GET")).upper()
        path = str(check["path"])
        expected = _normalize_expected_statuses(check.get("expected_status"), [403])
        remediation = str(
            check.get(
                "remediation",
                f"Verify `current_user.role == '{required_role}'` and return 403 Forbidden.",
            )
        )

        actor_token = _authenticate_user(client, base_url, policy, actor_key, token_cache)
        resp = client.request(
            method,
            f"{base_url}{path}",
            headers={"Authorization": f"Bearer {actor_token}"},
        )
        passed = resp.status_code in expected
        results.append(
            AuthCheckResult(
                endpoint=path,
                method=method,
                check_type="role_enforcement",
                case_name=f"{actor_key}_requires_{required_role}",
                expected_status=expected,
                actual_status=resp.status_code,
                status="PASS" if passed else "FAIL",
                remediation="" if passed else remediation,
            )
        )

    return results


def run_auth_checks(
    policy_path: str | Path,
    base_url: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
    client: httpx.Client | None = None,
    timeout: float = 10.0,
) -> AuthReport:
    """Run declarative access-control regression checks against an allowlisted API."""
    validate_target_url(base_url, extra_allowed_hosts=allowed_hosts)
    normalized_base = base_url.rstrip("/")
    policy = load_auth_policy(policy_path)

    results: list[AuthCheckResult] = []
    token_cache: dict[str, str] = {}

    managed_client = client is None
    active_client = client if client is not None else httpx.Client(timeout=timeout)
    try:
        results.extend(_run_unauthenticated_checks(active_client, normalized_base, policy))
        results.extend(
            _run_cross_user_checks(active_client, normalized_base, policy, token_cache)
        )
        results.extend(_run_role_checks(active_client, normalized_base, policy, token_cache))
    finally:
        if managed_client:
            active_client.close()

    return AuthReport(
        base_url=normalized_base,
        policy_path=str(policy_path),
        results=results,
    )
