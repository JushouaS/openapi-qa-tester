"""Markdown and self-contained HTML QA report generator."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import html
from pathlib import Path

from qa_runner.auth_checks import AuthReport
from qa_runner.contract_checks import ContractReport, ContractViolation


def _default_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _contract_expected_label(violation: ContractViolation) -> str:
    if violation.kind == "unhandled_500":
        return "2xx / 4xx (no 5xx)"
    if violation.kind == "undocumented_status":
        return "Documented OpenAPI status"
    if violation.kind == "schema_mismatch":
        return "Response matching OpenAPI schema"
    return "OpenAPI compliant response"


def _contract_remediation(violation: ContractViolation) -> str:
    if violation.kind == "unhandled_500":
        return "Handle edge-case input safely and return a 4xx validation error instead of 500."
    if violation.kind == "undocumented_status":
        return "Document this status code in the OpenAPI spec or return a documented status."
    if violation.kind == "schema_mismatch":
        return "Align the response JSON payload with the declared OpenAPI response schema."
    return "Inspect handler validation and OpenAPI contract definition."


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


@dataclass
class UnifiedQAReport:
    contract_report: ContractReport
    auth_report: AuthReport | None = None
    generated_at: str = field(default_factory=_default_timestamp)

    @property
    def total_checks(self) -> int:
        auth_total = self.auth_report.total_checks if self.auth_report else 0
        return self.contract_report.total_requests + auth_total

    @property
    def passed_checks(self) -> int:
        auth_passed = self.auth_report.passed_checks if self.auth_report else 0
        return self.contract_report.passed_requests + auth_passed

    @property
    def failed_checks(self) -> int:
        auth_failed = self.auth_report.failed_checks if self.auth_report else 0
        return len(self.contract_report.violations) + auth_failed

    @property
    def pass_rate(self) -> float:
        if self.total_checks == 0:
            return 100.0
        return (self.passed_checks / self.total_checks) * 100.0

    @property
    def has_failures(self) -> bool:
        return self.failed_checks > 0

    @property
    def overall_status(self) -> str:
        return "FAIL" if self.has_failures else "PASS"


def render_markdown(report: UnifiedQAReport) -> str:
    """Render a clean Markdown QA report grouped by Contract and Authorization Checks."""
    lines: list[str] = [
        f"# OpenAPI QA Report: {report.contract_report.spec_title}",
        "",
        f"- **Target Base URL:** `{report.contract_report.base_url}`",
        f"- **Generated At:** {report.generated_at}",
        f"- **Overall Gate Status:** **{report.overall_status}**",
        f"- **Pass Rate:** **{report.pass_rate:.1f}%** ({report.passed_checks}/{report.total_checks} passed, {report.failed_checks} failed)",
        "",
        "## Contract Checks",
        "",
        (
            f"- **Endpoints Tested:** {report.contract_report.total_endpoints} | "
            f"**Requests:** {report.contract_report.total_requests} | "
            f"**Passed:** {report.contract_report.passed_requests} | "
            f"**Violations:** {len(report.contract_report.violations)}"
        ),
        "",
    ]

    if not report.contract_report.violations:
        lines.append("All OpenAPI contract checks passed with 0 violations.")
        lines.append("")
    else:
        lines.extend(
            [
                "| Method | Endpoint | Case | Expected | Actual | Status | Recommended Fix |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for v in report.contract_report.violations:
            lines.append(
                f"| `{v.method}` | `{_md_escape(v.path)}` | `{_md_escape(v.case_name)}` "
                f"| {_md_escape(_contract_expected_label(v))} | `{v.status_code}` | **FAIL** "
                f"| {_md_escape(_contract_remediation(v))} ({_md_escape(v.detail)}) |"
            )
        lines.append("")

    lines.append("## Authorization Checks")
    lines.append("")
    if report.auth_report is None:
        lines.append("No authorization policy was provided (`--policy` omitted).")
        lines.append("")
    else:
        auth = report.auth_report
        lines.append(
            f"- **Policy:** `{auth.policy_path}` | "
            f"**Checks:** {auth.total_checks} | "
            f"**Passed:** {auth.passed_checks} | "
            f"**Failed:** {auth.failed_checks}"
        )
        lines.append("")
        lines.extend(
            [
                "| Method | Endpoint | Check Type | Case | Expected | Actual | Status | Recommended Fix |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for r in auth.results:
            expected_str = ", ".join(str(code) for code in r.expected_status)
            fix = _md_escape(r.remediation) if r.status == "FAIL" and r.remediation else "-"
            status_badge = "**PASS**" if r.status == "PASS" else "**FAIL**"
            lines.append(
                f"| `{r.method}` | `{_md_escape(r.endpoint)}` | `{r.check_type}` "
                f"| `{_md_escape(r.case_name)}` | `{expected_str}` | `{r.actual_status}` "
                f"| {status_badge} | {fix} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_html(report: UnifiedQAReport) -> str:
    """Render a self-contained styled HTML QA report with KPI badges and expandable failure details."""
    esc = html.escape
    gate_class = "badge-fail" if report.has_failures else "badge-pass"

    contract = report.contract_report
    auth = report.auth_report

    # Contract section rows & expandable failure details
    if not contract.violations:
        contract_html = (
            '<p class="empty-ok">All OpenAPI contract checks passed with 0 violations.</p>'
        )
    else:
        rows = []
        details = []
        for idx, v in enumerate(contract.violations, start=1):
            expected = _contract_expected_label(v)
            fix = _contract_remediation(v)
            rows.append(
                "<tr>"
                f"<td><code>{esc(v.method)}</code></td>"
                f"<td><code>{esc(v.path)}</code></td>"
                f"<td><code>{esc(v.case_name)}</code></td>"
                f"<td>{esc(expected)}</td>"
                f"<td><code>{v.status_code}</code></td>"
                '<td><span class="pill pill-fail">FAIL</span></td>'
                f"<td>{esc(fix)}</td>"
                "</tr>"
            )
            details.append(
                "<details class=\"failure-detail\" open>"
                f"<summary>#{idx} [{esc(v.kind)}] {esc(v.method)} {esc(v.path)} "
                f"({esc(v.case_name)}) &mdash; HTTP {v.status_code}</summary>"
                "<div class=\"detail-body\">"
                f"<p><strong>Category:</strong> <code>{esc(v.category)}</code></p>"
                f"<p><strong>Expected:</strong> {esc(expected)} | "
                f"<strong>Actual:</strong> <code>{v.status_code}</code></p>"
                f"<p><strong>Detail:</strong> {esc(v.detail)}</p>"
                f"<p><strong>Recommended Fix:</strong> {esc(fix)}</p>"
                "</div></details>"
            )
        contract_html = (
            "<table><thead><tr>"
            "<th>Method</th><th>Endpoint</th><th>Case</th><th>Expected</th>"
            "<th>Actual</th><th>Status</th><th>Recommended Fix</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
            + '<div class="failures-list"><h3>Contract Failure Details</h3>'
            + "".join(details)
            + "</div>"
        )

    # Authorization section rows & expandable failure details
    if auth is None:
        auth_summary = "Not configured (--policy omitted)"
        auth_html = '<p class="muted">No authorization policy was provided.</p>'
    else:
        auth_summary = (
            f"{auth.passed_checks}/{auth.total_checks} passed ({auth.failed_checks} failed)"
        )
        auth_rows = []
        auth_details = []
        for idx, r in enumerate(auth.results, start=1):
            expected_str = ", ".join(str(code) for code in r.expected_status)
            pill = (
                '<span class="pill pill-pass">PASS</span>'
                if r.status == "PASS"
                else '<span class="pill pill-fail">FAIL</span>'
            )
            fix_cell = esc(r.remediation) if r.status == "FAIL" and r.remediation else "&mdash;"
            auth_rows.append(
                "<tr>"
                f"<td><code>{esc(r.method)}</code></td>"
                f"<td><code>{esc(r.endpoint)}</code></td>"
                f"<td><code>{esc(r.check_type)}</code></td>"
                f"<td><code>{esc(r.case_name)}</code></td>"
                f"<td><code>{esc(expected_str)}</code></td>"
                f"<td><code>{r.actual_status}</code></td>"
                f"<td>{pill}</td>"
                f"<td>{fix_cell}</td>"
                "</tr>"
            )
            if r.status == "FAIL":
                auth_details.append(
                    "<details class=\"failure-detail\" open>"
                    f"<summary>#{idx} [{esc(r.check_type)}] {esc(r.method)} {esc(r.endpoint)} "
                    f"&mdash; Expected {esc(expected_str)}, got {r.actual_status}</summary>"
                    "<div class=\"detail-body\">"
                    f"<p><strong>Case:</strong> <code>{esc(r.case_name)}</code></p>"
                    f"<p><strong>Expected Status:</strong> <code>{esc(expected_str)}</code> | "
                    f"<strong>Actual Status:</strong> <code>{r.actual_status}</code></p>"
                    f"<p><strong>Recommended Fix:</strong> {esc(r.remediation)}</p>"
                    "</div></details>"
                )
        failure_block = (
            '<div class="failures-list"><h3>Authorization Failure Details</h3>'
            + "".join(auth_details)
            + "</div>"
            if auth_details
            else ""
        )
        auth_html = (
            "<table><thead><tr>"
            "<th>Method</th><th>Endpoint</th><th>Check Type</th><th>Case</th>"
            "<th>Expected</th><th>Actual</th><th>Status</th><th>Recommended Fix</th>"
            "</tr></thead><tbody>"
            + "".join(auth_rows)
            + "</tbody></table>"
            + failure_block
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>OpenAPI QA Report - {esc(contract.spec_title)}</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-alt: #162033;
      --border: #334155;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --pass: #22c55e;
      --pass-bg: rgba(34, 197, 94, 0.14);
      --fail: #ef4444;
      --fail-bg: rgba(239, 68, 68, 0.16);
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      margin-bottom: 1.5rem;
      padding-bottom: 1rem;
      border-bottom: 1px solid var(--border);
    }}
    h1 {{ margin: 0 0 0.25rem 0; font-size: 1.6rem; }}
    h2 {{ margin: 0 0 0.75rem 0; font-size: 1.2rem; }}
    h3 {{ margin: 1.25rem 0 0.75rem 0; font-size: 1rem; color: var(--muted); }}
    .meta {{ color: var(--muted); font-size: 0.9rem; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}
    .kpi-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .kpi-value {{ font-size: 1.55rem; font-weight: 700; margin-top: 0.25rem; }}
    .badge-pass {{ color: var(--pass); }}
    .badge-fail {{ color: var(--fail); }}
    section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.25rem;
      margin-bottom: 1.5rem;
    }}
    .section-meta {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 1rem; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{
      text-align: left;
      padding: 0.65rem 0.75rem;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 600; background: var(--surface-alt); }}
    code {{
      background: rgba(148, 163, 184, 0.14);
      padding: 0.1rem 0.35rem;
      border-radius: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85em;
    }}
    .pill {{
      display: inline-block;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .pill-pass {{ background: var(--pass-bg); color: var(--pass); }}
    .pill-fail {{ background: var(--fail-bg); color: var(--fail); }}
    .empty-ok {{ color: var(--pass); font-weight: 500; }}
    .muted {{ color: var(--muted); }}
    details.failure-detail {{
      background: var(--surface-alt);
      border: 1px solid rgba(239, 68, 68, 0.45);
      border-radius: 8px;
      margin-bottom: 0.75rem;
      padding: 0.75rem 1rem;
    }}
    details.failure-detail summary {{
      cursor: pointer;
      font-weight: 600;
      color: #fca5a5;
    }}
    .detail-body {{ margin-top: 0.6rem; font-size: 0.9rem; }}
    .detail-body p {{ margin: 0.3rem 0; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>OpenAPI QA Report: {esc(contract.spec_title)}</h1>
        <div class="meta">Target: <code>{esc(contract.base_url)}</code> &middot; Generated: {esc(report.generated_at)}</div>
      </div>
      <div>
        <span class="pill {'pill-fail' if report.has_failures else 'pill-pass'}">GATE: {report.overall_status}</span>
      </div>
    </header>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Overall Status</div>
        <div class="kpi-value {gate_class}">{report.overall_status}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Pass Rate</div>
        <div class="kpi-value">{report.pass_rate:.1f}%</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Total Checks</div>
        <div class="kpi-value">{report.total_checks}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Passed</div>
        <div class="kpi-value badge-pass">{report.passed_checks}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Failed</div>
        <div class="kpi-value {gate_class}">{report.failed_checks}</div>
      </div>
    </div>

    <section>
      <h2>Contract Checks</h2>
      <div class="section-meta">
        Endpoints: {contract.total_endpoints} &middot;
        Requests: {contract.total_requests} &middot;
        Passed: {contract.passed_requests} &middot;
        Violations: {len(contract.violations)}
      </div>
      {contract_html}
    </section>

    <section>
      <h2>Authorization Checks</h2>
      <div class="section-meta">{esc(auth_summary)}</div>
      {auth_html}
    </section>
  </div>
</body>
</html>
"""


def write_markdown_report(report: UnifiedQAReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report), encoding="utf-8")
    return path


def write_html_report(report: UnifiedQAReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return path
