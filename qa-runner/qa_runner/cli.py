"""Unified CLI entrypoint for openapi-qa-tester qa-runner."""

import argparse
import sys

import httpx

from qa_runner.allowlist import HostNotAllowedError, load_allowed_hosts_from_config
from qa_runner.auth_checks import AuthPolicyError, run_auth_checks
from qa_runner.contract_checks import run_contract_checks
from qa_runner.reporter import (
    UnifiedQAReport,
    write_html_report,
    write_markdown_report,
)
from qa_runner.spec_loader import SpecLoadError, load_spec


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qa-runner",
        description=(
            "Defensive OpenAPI contract and authorization regression QA CLI "
            "for local/owned test services."
        ),
    )
    parser.add_argument(
        "--spec",
        required=True,
        help="Path to local OpenAPI 3.x JSON/YAML file or allowlisted spec URL.",
    )
    parser.add_argument(
        "--base-url",
        required=True,
        help="Allowlisted target API base URL (e.g., http://localhost:8000).",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Optional YAML/JSON authorization regression policy file.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional YAML/JSON config file containing an 'allowed_hosts' list.",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Optional Bearer JWT token to attach during contract checks.",
    )
    parser.add_argument(
        "--max-examples",
        type=int,
        default=20,
        help="Number of Hypothesis baseline examples per endpoint (default: 20).",
    )
    parser.add_argument(
        "--md-out",
        default=None,
        help="Optional output path for the Markdown QA report.",
    )
    parser.add_argument(
        "--html-out",
        default=None,
        help="Optional output path for the self-contained HTML QA report.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    client: httpx.Client | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        extra_hosts = (
            load_allowed_hosts_from_config(args.config) if args.config else None
        )
        spec = load_spec(args.spec, allowed_hosts=extra_hosts, client=client)
        headers = {"Authorization": f"Bearer {args.token}"} if args.token else None
        contract_report = run_contract_checks(
            spec,
            args.base_url,
            allowed_hosts=extra_hosts,
            headers=headers,
            max_examples=args.max_examples,
            client=client,
        )
        auth_report = (
            run_auth_checks(
                args.policy,
                args.base_url,
                allowed_hosts=extra_hosts,
                client=client,
            )
            if args.policy
            else None
        )
    except (
        HostNotAllowedError,
        SpecLoadError,
        AuthPolicyError,
        FileNotFoundError,
        ValueError,
    ) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    unified = UnifiedQAReport(
        contract_report=contract_report,
        auth_report=auth_report,
    )

    if args.md_out:
        md_path = write_markdown_report(unified, args.md_out)
        print(f"Markdown report written to: {md_path}")

    if args.html_out:
        html_path = write_html_report(unified, args.html_out)
        print(f"HTML report written to: {html_path}")

    print(
        f"QA Gate [{unified.overall_status}] for '{contract_report.spec_title}' "
        f"({contract_report.base_url}): {unified.passed_checks}/{unified.total_checks} "
        f"checks passed ({unified.pass_rate:.1f}%), {unified.failed_checks} failed."
    )

    for v in contract_report.violations:
        print(
            f"  [CONTRACT FAIL] {v.method} {v.path} ({v.case_name}) -> "
            f"HTTP {v.status_code}: {v.detail}"
        )

    if auth_report is not None:
        for res in auth_report.failures:
            print(
                f"  [AUTH FAIL] ({res.check_type}) {res.method} {res.endpoint} "
                f"[{res.case_name}] expected {res.expected_status}, got {res.actual_status} "
                f"— {res.remediation}"
            )

    return 1 if unified.has_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
