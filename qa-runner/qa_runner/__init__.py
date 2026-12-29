"""Defensive OpenAPI contract and authorization regression QA runner."""

from qa_runner.allowlist import HostNotAllowedError, validate_target_url
from qa_runner.auth_checks import (
    AuthCheckResult,
    AuthPolicy,
    AuthPolicyError,
    AuthReport,
    load_auth_policy,
    run_auth_checks,
)
from qa_runner.contract_checks import ContractReport, ContractViolation, run_contract_checks
from qa_runner.reporter import (
    UnifiedQAReport,
    render_html,
    render_markdown,
    write_html_report,
    write_markdown_report,
)
from qa_runner.spec_loader import EndpointSpec, LoadedSpec, SpecLoadError, load_spec

__all__ = [
    "AuthCheckResult",
    "AuthPolicy",
    "AuthPolicyError",
    "AuthReport",
    "ContractReport",
    "ContractViolation",
    "EndpointSpec",
    "HostNotAllowedError",
    "LoadedSpec",
    "SpecLoadError",
    "UnifiedQAReport",
    "load_auth_policy",
    "load_spec",
    "render_html",
    "render_markdown",
    "run_auth_checks",
    "run_contract_checks",
    "validate_target_url",
    "write_html_report",
    "write_markdown_report",
]
__version__ = "0.1.0"
