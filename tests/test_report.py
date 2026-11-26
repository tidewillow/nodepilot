"""Report counts, ranking, escaping, and empty/dead result handling."""

from dataclasses import replace

from nodepilot.models import NodeResult, ParseIssue
from nodepilot.report import render_report


def test_counts_fastest_and_per_node_rows(sample_nodes):
    results = [
        NodeResult(sample_nodes[0], True, 40, 10, server_ip="203.0.113.1", geo="Example Country"),
        NodeResult(sample_nodes[2], True, 10, 5),
        NodeResult(sample_nodes[3], False, error="TCP timed out"),
    ]
    report = render_report(results)
    assert "Total nodes: **3**" in report
    assert "Working: **2**" in report and "Dead: **1**" in report
    assert "Fastest node: **Sample Trojan** (15.00 ms)" in report
    assert "| Sample Trojan | trojan | 15.00 ms | 10.00 ms | 5.00 ms | working |" in report
    assert "| Sample Shadowsocks | ss | — | — | — | dead |" in report
    assert "TCP timed out" in report and "203.0.113.1" in report and "Example Country" in report
    assert "sample-password" not in report
    assert report.index("| Sample Trojan") < report.index("| Sample VLESS")


def test_empty_and_all_dead_reports(sample_nodes):
    for results in ([], [NodeResult(node, False) for node in sample_nodes]):
        report = render_report(results)
        assert "Fastest node: **none**" in report
        assert "Working: **0**" in report


def test_notes_and_invalid_lines(sample_nodes):
    result = NodeResult(sample_nodes[4], True, 10, notes=("TCP heuristic only",))
    report = render_report([result], [ParseIssue(8, "unsupported protocol")])
    assert "TCP heuristic only" in report
    assert "## Skipped lines (1)" in report and "Line 8: unsupported protocol" in report
    assert "Exit IP: unknown" in report


def test_names_cannot_break_markdown_table(sample_nodes):
    node = replace(sample_nodes[0], name="<script>|bad\n[link](x)*")
    report = render_report([NodeResult(node, True, 1)])
    row = next(line for line in report.splitlines() if line.startswith("| &lt;script"))
    assert row.count("|") == 10
    assert "&#124;" in row and "\\[link\\]" in row and "<script>" not in report
