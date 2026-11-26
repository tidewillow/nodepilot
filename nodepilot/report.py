"""Render a credential-free Markdown summary of endpoint measurements."""

import html

from .models import NodeResult, ParseIssue, result_sort_key


def _escape(value: str) -> str:
    text = " ".join(str(value).split())
    text = html.escape(text, quote=False)
    for character in ("\\", "`", "*", "_", "[", "]"):
        text = text.replace(character, "\\" + character)
    return text.replace("|", "&#124;")


def _latency(value: float | None) -> str:
    return f"{value:.2f} ms" if value is not None else "—"


def render_report(results: list[NodeResult], issues: list[ParseIssue] | None = None) -> str:
    """Produce counts, fastest node, and a table with separate TCP/TLS timings."""
    ordered = sorted(results, key=result_sort_key)
    working = [result for result in ordered if result.working]
    lines = [
        "# nodepilot report", "",
        f"- Total nodes: **{len(results)}**",
        f"- Working: **{len(working)}**",
        f"- Dead: **{len(results) - len(working)}**",
    ]
    if working:
        fastest = working[0]
        lines.append(f"- Fastest node: **{_escape(fastest.node.name)}** ({_latency(fastest.latency_ms)})")
    else:
        lines.append("- Fastest node: **none**")
    lines.extend([
        "", "Working/dead describes endpoint reachability, not authenticated proxy service.",
        "Latency is TCP connect (including DNS) plus TLS handshake when applicable; "
        "— means unavailable or not applicable. A dead node may retain a partial TCP timing.",
        "Server IP/geo describes the connected server, not an exit IP. Exit IP: unknown (not measured).",
        "Hysteria2 uses a TCP-only heuristic; QUIC/TLS is not tested. "
        "REALITY uses ordinary TLS, without authentication.",
        "", "| Name | Protocol | Latency | TCP | TLS | Status | Server IP | Server geo | Details |",
        "| --- | --- | ---: | ---: | ---: | --- | --- | --- | --- |",
    ])
    for result in ordered:
        details = [result.error] if result.error else []
        details.extend(result.notes)
        cells = [
            _escape(result.node.name), result.node.protocol, _latency(result.latency_ms),
            _latency(result.tcp_latency_ms), _latency(result.tls_latency_ms),
            "working" if result.working else "dead", _escape(result.server_ip),
            _escape(result.geo), _escape("; ".join(details)) or "—",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    if issues:
        lines.extend(["", f"## Skipped lines ({len(issues)})", "", "Invalid lines are excluded from node counts.", ""])
        for issue in issues:
            lines.append(f"- Line {issue.line_number}: {_escape(issue.reason)}")
    return "\n".join(lines) + "\n"
