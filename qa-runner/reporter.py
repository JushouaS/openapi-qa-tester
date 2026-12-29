"""Top-level reporter wrapper re-exporting qa_runner.reporter."""

from pathlib import Path
import sys

_RUNNER_DIR = str(Path(__file__).resolve().parent)
if _RUNNER_DIR not in sys.path:
    sys.path.insert(0, _RUNNER_DIR)

from qa_runner.reporter import (  # noqa: E402
    UnifiedQAReport,
    render_html,
    render_markdown,
    write_html_report,
    write_markdown_report,
)

__all__ = [
    "UnifiedQAReport",
    "render_html",
    "render_markdown",
    "write_html_report",
    "write_markdown_report",
]
