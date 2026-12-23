"""Minimal review dashboard for manual transaction inspection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from html import escape
from typing import Optional
from urllib.parse import parse_qs, urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from gaep.app.auth import authenticate_token, resolve_actor_id
from gaep.app.errors import AuthenticationError, AuthorizationError, GAEPError, status_code_for_error
from gaep.app.models.api import TransactionResponse
from gaep.app.models.auth import AuthenticatedActor
from gaep.app.models.safety import BypassAlert
from gaep.app.models.transaction import TransactionStatus

router = APIRouter(prefix="/review", tags=["review"])
REVIEW_SESSION_COOKIE = "gaep_review_session"


@dataclass(frozen=True)
class ReviewSession:
    """Signed review session stored in an HttpOnly cookie."""

    actor_id: str
    roles: tuple[str, ...]
    auth_strength: str
    csrf_token: str
    issued_at: int
    expires_at: int


@dataclass(frozen=True)
class ChangePreview:
    """Human-readable summary of one proposed file change."""

    path: str
    change_type: str
    summary: str
    detail: str
    preview_lines: tuple[str, ...]
    tone: str = "default"


def _page(title: str, body: str) -> HTMLResponse:
    html = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{escape(title)}</title>
    <style>
      :root {{
        color-scheme: light;
        --bg: #f3efe6;
        --panel: #fffaf2;
        --ink: #17212b;
        --muted: #5c6670;
        --line: #d8cfc0;
        --accent: #0f766e;
        --danger: #b42318;
      }}
      body {{
        margin: 0;
        font-family: "Iowan Old Style", "Palatino Linotype", serif;
        background:
          radial-gradient(circle at top left, rgba(15, 118, 110, 0.12), transparent 28rem),
          linear-gradient(180deg, #f7f4ec 0%, var(--bg) 100%);
        color: var(--ink);
      }}
      main {{ max-width: 72rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }}
      h1, h2, h3 {{ margin-bottom: 0.6rem; }}
      .muted {{ color: var(--muted); }}
      .grid {{ display: grid; gap: 1rem; grid-template-columns: repeat(auto-fit, minmax(18rem, 1fr)); }}
      .panel {{
        background: var(--panel);
        border: 1px solid var(--line);
        border-radius: 1rem;
        padding: 1rem 1.1rem;
        box-shadow: 0 16px 40px rgba(23, 33, 43, 0.06);
      }}
      .hero {{
        position: relative;
        overflow: hidden;
        padding: 1.35rem 1.4rem;
        background:
          linear-gradient(140deg, rgba(15, 118, 110, 0.12), rgba(255, 250, 242, 0.96)),
          var(--panel);
      }}
      .hero::after {{
        content: "";
        position: absolute;
        inset: auto -2rem -2rem auto;
        width: 10rem;
        height: 10rem;
        border-radius: 999px;
        background: radial-gradient(circle, rgba(15, 118, 110, 0.18), transparent 70%);
        pointer-events: none;
      }}
      .lede {{
        font-size: 1.08rem;
        max-width: 52rem;
      }}
      .badge {{
        display: inline-block;
        padding: 0.16rem 0.55rem;
        border-radius: 999px;
        background: rgba(15, 118, 110, 0.12);
        color: var(--accent);
        font-size: 0.85rem;
      }}
      .badge.rejected {{ background: rgba(180, 35, 24, 0.12); color: var(--danger); }}
      pre {{
        white-space: pre-wrap;
        word-break: break-word;
        background: #f7f2e9;
        border: 1px solid var(--line);
        border-radius: 0.75rem;
        padding: 0.9rem;
        overflow-x: auto;
      }}
      a {{ color: var(--accent); text-decoration: none; }}
      a:hover {{ text-decoration: underline; }}
      form {{ display: grid; gap: 0.6rem; margin-top: 0.75rem; }}
      input, textarea, button {{
        font: inherit;
        padding: 0.7rem 0.8rem;
        border-radius: 0.75rem;
        border: 1px solid var(--line);
        background: white;
      }}
      button {{
        width: fit-content;
        cursor: pointer;
        background: var(--accent);
        color: white;
        border-color: transparent;
      }}
      button.secondary {{ background: #374151; }}
      button.danger {{ background: var(--danger); }}
      .stack > * + * {{ margin-top: 0.9rem; }}
      .summary-grid {{
        display: grid;
        gap: 1rem;
        grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr));
      }}
      .metric-strip {{
        display: flex;
        flex-wrap: wrap;
        gap: 0.65rem;
      }}
      .metric {{
        min-width: 8rem;
        padding: 0.75rem 0.85rem;
        border-radius: 0.9rem;
        border: 1px solid rgba(23, 33, 43, 0.08);
        background: rgba(255, 255, 255, 0.62);
      }}
      .metric-danger {{
        border-color: rgba(180, 35, 24, 0.2);
        background: rgba(180, 35, 24, 0.08);
      }}
      .metric-label {{
        display: block;
        font-size: 0.8rem;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--muted);
      }}
      .metric-value {{
        display: block;
        margin-top: 0.25rem;
        font-size: 1.15rem;
      }}
      .signal-list {{
        display: grid;
        gap: 0.75rem;
      }}
      .signal {{
        padding: 0.85rem 0.9rem;
        border-left: 4px solid rgba(15, 118, 110, 0.45);
        background: rgba(15, 118, 110, 0.08);
        border-radius: 0.75rem;
      }}
      .signal-danger {{
        border-left-color: rgba(180, 35, 24, 0.6);
        background: rgba(180, 35, 24, 0.08);
      }}
      .file-list {{
        list-style: none;
        padding: 0;
        margin: 0;
        display: grid;
        gap: 0.55rem;
      }}
      .file-list li {{
        display: flex;
        align-items: baseline;
        justify-content: space-between;
        gap: 1rem;
        padding: 0.7rem 0.8rem;
        border-radius: 0.8rem;
        background: rgba(255, 255, 255, 0.72);
        border: 1px solid rgba(23, 33, 43, 0.06);
      }}
      .kicker {{
        margin: 0 0 0.35rem;
        color: var(--muted);
        text-transform: uppercase;
        letter-spacing: 0.08em;
        font-size: 0.78rem;
      }}
      .change-grid {{
        display: grid;
        gap: 0.9rem;
      }}
      .change-card {{
        padding: 1rem;
        border-radius: 0.9rem;
        border: 1px solid rgba(23, 33, 43, 0.08);
        background: rgba(255, 255, 255, 0.76);
      }}
      .change-card.danger {{
        border-color: rgba(180, 35, 24, 0.18);
        background: rgba(180, 35, 24, 0.06);
      }}
      .change-head {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.8rem;
        margin-bottom: 0.6rem;
      }}
      .change-head code {{
        font-size: 0.96rem;
      }}
      .tag {{
        display: inline-flex;
        align-items: center;
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        background: rgba(15, 118, 110, 0.12);
        color: var(--accent);
        font-size: 0.82rem;
        white-space: nowrap;
      }}
      .tag.danger {{
        background: rgba(180, 35, 24, 0.12);
        color: var(--danger);
      }}
      .diff-preview {{
        margin-top: 0.75rem;
        border-radius: 0.85rem;
        border: 1px solid rgba(23, 33, 43, 0.08);
        background: #f8f4ed;
        overflow: hidden;
        font-family: "SFMono-Regular", "Menlo", monospace;
        font-size: 0.86rem;
      }}
      .diff-line {{
        padding: 0.5rem 0.7rem;
        white-space: pre-wrap;
        word-break: break-word;
      }}
      .diff-line + .diff-line {{
        border-top: 1px solid rgba(23, 33, 43, 0.06);
      }}
      .diff-line-added {{
        background: rgba(15, 118, 110, 0.08);
      }}
      .diff-line-removed {{
        background: rgba(180, 35, 24, 0.08);
      }}
      .diff-line-meta {{
        color: var(--muted);
        background: rgba(23, 33, 43, 0.03);
      }}
    </style>
  </head>
  <body>
    <main>{body}</main>
  </body>
</html>"""
    return HTMLResponse(content=html)


def _badge(status: str) -> str:
    class_name = "badge rejected" if status == "rejected" else "badge"
    return f'<span class="{class_name}">{escape(status)}</span>'


def _transaction_link(response: object) -> str:
    assert hasattr(response, "transaction_id")
    assert hasattr(response, "status")
    assert hasattr(response, "message")
    return (
        f'<div class="panel"><a href="/review/{escape(response.transaction_id)}">'
        f"<strong>{escape(response.transaction_id)}</strong></a><br>"
        f"{_badge(response.status.value)}"
        f'<p class="muted">{escape(response.message)}</p></div>'
    )


def _bypass_alert_card(
    alert: BypassAlert,
    *,
    actor: AuthenticatedActor | None,
    session: ReviewSession | None,
) -> str:
    csrf_input = (
        f'<input type="hidden" name="csrf_token" value="{escape(session.csrf_token)}">'
        if session is not None
        else ""
    )
    actor_input = (
        ""
        if actor is not None
        else '<input type="text" name="actor_id" placeholder="reviewer identity" required>'
    )
    acknowledge_form = (
        f'<form method="post" action="/review/bypass-alerts/{escape(alert.alert_id)}/acknowledge">'
        f"{csrf_input}{actor_input}"
        '<input type="text" name="reason" placeholder="acknowledgement note">'
        '<button type="submit" class="secondary">Acknowledge</button>'
        "</form>"
        if alert.status == "open"
        else ""
    )
    resolve_form = (
        f'<form method="post" action="/review/bypass-alerts/{escape(alert.alert_id)}/resolve">'
        f"{csrf_input}{actor_input}"
        '<input type="text" name="reason" placeholder="resolution note">'
        '<button type="submit">Resolve</button>'
        "</form>"
        if alert.status in {"open", "acknowledged"}
        else ""
    )
    return (
        '<div class="panel">'
        '<span class="badge rejected">Bypass Alert</span> '
        f'<span class="badge">{escape(alert.severity)}</span> '
        f'<span class="badge">{escape(alert.status)}</span>'
        f"<h3>{escape(alert.resource_id)}</h3>"
        f'<p><strong>{escape(alert.query_class)}</strong> by '
        f"<strong>{escape(alert.role)}</strong>"
        + (f" from {escape(alert.source)}" if alert.source else "")
        + "</p>"
        f'<p class="muted">{escape(alert.detected_at.isoformat())}</p>'
        f"<pre>{escape(alert.query)}</pre>"
        + acknowledge_form
        + resolve_form
        + "</div>"
    )


def _json_block(value: object) -> str:
    return "<pre>{}</pre>".format(escape(json.dumps(value, indent=2, default=str)))


def _inline_metric(label: str, value: str, *, tone: str = "default") -> str:
    tone_class = "metric metric-danger" if tone == "danger" else "metric"
    return (
        f'<div class="{tone_class}">'
        f'<span class="metric-label">{escape(label)}</span>'
        f'<strong class="metric-value">{escape(value)}</strong>'
        "</div>"
    )


def _review_signal(summary: str, detail: str, *, tone: str = "default") -> str:
    tone_class = "signal signal-danger" if tone == "danger" else "signal"
    return (
        f'<div class="{tone_class}">'
        f"<strong>{escape(summary)}</strong>"
        f'<p class="muted">{escape(detail)}</p>'
        "</div>"
    )


def _risk_tone(risk_score: object) -> str:
    if isinstance(risk_score, (int, float)) and risk_score >= 0.7:
        return "danger"
    return "default"


def _format_risk_score(risk_score: object) -> str:
    if isinstance(risk_score, (int, float)):
        return "{:.2f}".format(risk_score)
    return "n/a"


def _paths_touched(response: TransactionResponse) -> list[str]:
    if response.simulation_report is None:
        return []
    raw_paths = response.simulation_report.impact_metrics.get("paths_touched", [])
    if not isinstance(raw_paths, list):
        return []
    return [path for path in raw_paths if isinstance(path, str)]


def _review_action_brief(response: TransactionResponse) -> tuple[str, str, str]:
    if response.status == TransactionStatus.AWAITING_APPROVAL:
        reason = response.transaction.approval_reason or "policy requested human review"
        return (
            "Human review is required before GAEP will execute this transaction.",
            reason,
            "danger",
        )
    if response.status == TransactionStatus.EXECUTED:
        return (
            "The transaction has already executed. Review the evidence before compensating.",
            "Execution completed and a compensation path is available if the outcome should be reversed.",
            "default",
        )
    if response.status == TransactionStatus.REJECTED:
        reason = response.transaction.rejection_reason or "transaction was rejected"
        return ("This transaction will not execute in its current form.", reason, "danger")
    return (
        "This transaction is in a terminal or transitional state.",
        response.message,
        "default",
    )


def _render_paths_summary(paths: list[str]) -> str:
    if not paths:
        return '<p class="muted">No touched paths were recorded in the simulation report.</p>'
    rows = []
    for path in paths[:8]:
        rows.append(
            "<li><code>{path}</code><span class=\"muted\">simulated</span></li>".format(
                path=escape(path)
            )
        )
    overflow = ""
    if len(paths) > 8:
        overflow = '<p class="muted">And {count} more paths in the supporting evidence below.</p>'.format(
            count=len(paths) - 8
        )
    return '<ul class="file-list">{rows}</ul>{overflow}'.format(
        rows="".join(rows),
        overflow=overflow,
    )


def _normalize_diff_path(raw_path: str) -> str:
    if raw_path.startswith(("a/", "b/")):
        return raw_path[2:]
    return raw_path


def _parse_git_change_previews(diff_text: str) -> list[ChangePreview]:
    previews: list[ChangePreview] = []
    old_path: str | None = None
    new_path: str | None = None
    preview_lines: list[str] = []
    insertions = 0
    deletions = 0
    max_preview_lines = 6

    def finalize_current() -> None:
        nonlocal old_path, new_path, preview_lines, insertions, deletions
        if old_path is None and new_path is None:
            return
        old_value = old_path or "/dev/null"
        new_value = new_path or "/dev/null"
        if old_value == "/dev/null":
            path = new_value
            change_type = "added"
            summary = "Adds a new file to the governed repo."
            tone = "default"
        elif new_value == "/dev/null":
            path = old_value
            change_type = "deleted"
            summary = "Deletes an existing file from the governed repo."
            tone = "danger"
        else:
            path = new_value
            change_type = "modified"
            summary = "Modifies an existing file in the governed repo."
            tone = "default"
        detail = "{insertions} insertions / {deletions} deletions".format(
            insertions=insertions,
            deletions=deletions,
        )
        previews.append(
            ChangePreview(
                path=path,
                change_type=change_type,
                summary=summary,
                detail=detail,
                preview_lines=tuple(preview_lines),
                tone=tone,
            )
        )
        old_path = None
        new_path = None
        preview_lines = []
        insertions = 0
        deletions = 0

    for line in diff_text.splitlines():
        if line.startswith("--- "):
            finalize_current()
            old_path = _normalize_diff_path(line[4:].strip())
            continue
        if line.startswith("+++ "):
            new_path = _normalize_diff_path(line[4:].strip())
            continue
        if line.startswith("@@"):
            if len(preview_lines) < max_preview_lines:
                preview_lines.append(line)
            continue
        if line.startswith("+") and not line.startswith("+++ "):
            insertions += 1
            if len(preview_lines) < max_preview_lines:
                preview_lines.append(line)
            continue
        if line.startswith("-") and not line.startswith("--- "):
            deletions += 1
            if len(preview_lines) < max_preview_lines:
                preview_lines.append(line)
    finalize_current()
    return previews


def _filesystem_change_previews(response: TransactionResponse) -> list[ChangePreview]:
    detail_by_action_id = {
        result.action_id: result.details
        for result in (response.simulation_report.action_results if response.simulation_report else [])
    }
    previews: list[ChangePreview] = []
    for action in response.transaction.actions:
        raw_path = action.payload.get("path")
        raw_content = action.payload.get("content")
        if not isinstance(raw_path, str) or not isinstance(raw_content, str):
            continue
        details = detail_by_action_id.get(action.action_id, {})
        existed_before = bool(details.get("exists_before"))
        change_type = "updated" if existed_before else "created"
        summary = (
            "Updates an existing governed file."
            if existed_before
            else "Creates a new governed file."
        )
        detail = "{bytes_written} bytes written".format(
            bytes_written=details.get("bytes_written", len(raw_content.encode("utf-8")))
        )
        content_lines = raw_content.splitlines()
        preview_lines = tuple(
            "+ " + line
            for line in content_lines[:6]
        ) or ("+ ",)
        previews.append(
            ChangePreview(
                path=raw_path,
                change_type=change_type,
                summary=summary,
                detail=detail,
                preview_lines=preview_lines,
            )
        )
    return previews


def _change_previews(response: TransactionResponse) -> list[ChangePreview]:
    if response.transaction.adapter_type == "git":
        previews: list[ChangePreview] = []
        for action in response.transaction.actions:
            diff_text = action.payload.get("diff")
            if isinstance(diff_text, str):
                previews.extend(_parse_git_change_previews(diff_text))
        return previews
    if response.transaction.adapter_type == "filesystem":
        return _filesystem_change_previews(response)
    return []


def _render_change_preview_lines(lines: tuple[str, ...]) -> str:
    if not lines:
        return '<div class="diff-line diff-line-meta">No preview lines were captured.</div>'
    rendered = []
    for line in lines:
        line_class = "diff-line"
        if line.startswith("+"):
            line_class += " diff-line-added"
        elif line.startswith("-"):
            line_class += " diff-line-removed"
        elif line.startswith("@@"):
            line_class += " diff-line-meta"
        rendered.append(f'<div class="{line_class}">{escape(line)}</div>')
    return "".join(rendered)


def _render_change_brief(response: TransactionResponse) -> str:
    previews = _change_previews(response)
    if not previews:
        return ""
    cards = []
    for preview in previews[:10]:
        tag_class = "tag danger" if preview.tone == "danger" else "tag"
        card_class = "change-card danger" if preview.tone == "danger" else "change-card"
        cards.append(
            '<article class="{card_class}">'
            '<div class="change-head">'
            "<code>{path}</code>"
            '<span class="{tag_class}">{change_type}</span>'
            "</div>"
            "<strong>{summary}</strong>"
            '<p class="muted">{detail}</p>'
            '<div class="diff-preview">{preview_lines}</div>'
            "</article>".format(
                card_class=card_class,
                path=escape(preview.path),
                tag_class=tag_class,
                change_type=escape(preview.change_type),
                summary=escape(preview.summary),
                detail=escape(preview.detail),
                preview_lines=_render_change_preview_lines(preview.preview_lines),
            )
        )
    overflow = ""
    if len(previews) > 10:
        overflow = (
            '<p class="muted">Only the first 10 file-level previews are shown here. '
            "Inspect the structured records below for the full action payload.</p>"
        )
    return (
        '<section class="panel stack">'
        '<p class="kicker">Change Brief</p>'
        '<h2>Proposed Changes</h2>'
        '<p class="muted">A file-level preview of the side effects GAEP is evaluating.</p>'
        '<div class="change-grid">{cards}</div>'
        "{overflow}"
        "</section>"
    ).format(cards="".join(cards), overflow=overflow)


def _render_reviewer_summary(
    response: TransactionResponse,
    *,
    actor: AuthenticatedActor | None,
) -> str:
    metrics = response.simulation_report.impact_metrics if response.simulation_report else {}
    risk_score = metrics.get("risk_score")
    paths = _paths_touched(response)
    files_changed = metrics.get("files_changed", "n/a")
    insertions = metrics.get("insertions")
    deletions = metrics.get("deletions")
    bytes_written = metrics.get("bytes_written")
    policy_reason = (
        response.policy_decision.reason
        if response.policy_decision is not None
        else "No policy decision has been recorded yet."
    )
    policy_version = (
        response.policy_decision.policy_version
        if response.policy_decision is not None
        else response.transaction.protocol_version
    )
    headline, action_detail, tone = _review_action_brief(response)
    adapter_target = json.dumps(
        response.transaction.actions[0].target if response.transaction.actions else {},
        sort_keys=True,
    )
    impact_secondary = (
        "{insertions} insertions / {deletions} deletions".format(
            insertions=insertions,
            deletions=deletions,
        )
        if insertions is not None and deletions is not None
        else (
            "{bytes_written} bytes written".format(bytes_written=bytes_written)
            if bytes_written is not None
            else "impact metrics are limited"
        )
    )
    return (
        '<section class="panel hero stack">'
        '<p class="kicker">Reviewer Brief</p>'
        f"<h2>{escape(headline)}</h2>"
        f'<p class="lede muted">{escape(action_detail)}</p>'
        '<div class="metric-strip">'
        + _inline_metric("Status", response.status.value)
        + _inline_metric("Files Changed", str(files_changed))
        + _inline_metric("Risk Signal", _format_risk_score(risk_score), tone=_risk_tone(risk_score))
        + _inline_metric("Adapter", response.transaction.adapter_type)
        + "</div>"
        + "</section>"
        + '<section class="summary-grid">'
        + '<section class="panel stack">'
        + '<p class="kicker">Policy Rationale</p>'
        + f"<h3>{escape(response.policy_decision.decision.value if response.policy_decision else 'pending')}</h3>"
        + f'<p class="muted">{escape(policy_reason)}</p>'
        + '<div class="signal-list">'
        + _review_signal("Policy version", policy_version)
        + _review_signal("Submitted by", response.transaction.submitted_by or "unknown")
        + (
            _review_signal("Active reviewer", actor.actor_id)
            if actor is not None
            else ""
        )
        + "</div>"
        + "</section>"
        + '<section class="panel stack">'
        + '<p class="kicker">Impact Snapshot</p>'
        + f"<h3>{escape(str(files_changed))} touched artifacts</h3>"
        + f'<p class="muted">{escape(impact_secondary)}</p>'
        + '<div class="signal-list">'
        + _review_signal("Execution target", adapter_target)
        + _review_signal(
            "Created",
            response.transaction.created_at.isoformat(),
        )
        + "</div>"
        + "</section>"
        + '<section class="panel stack">'
        + '<p class="kicker">Touched Files</p>'
        + f"<h3>{escape(str(len(paths)))} recorded paths</h3>"
        + _render_paths_summary(paths)
        + "</section>"
        + '<section class="panel stack">'
        + '<p class="kicker">Review Signals</p>'
        + '<div class="signal-list">'
        + _review_signal(
            "Next Action",
            action_detail,
            tone=tone,
        )
        + (
            _review_signal(
                "Approval reason",
                response.transaction.approval_reason,
                tone="danger",
            )
            if response.transaction.approval_reason
            else ""
        )
        + (
            _review_signal(
                "Rejection reason",
                response.transaction.rejection_reason,
                tone="danger",
            )
            if response.transaction.rejection_reason
            else ""
        )
        + "</div>"
        + "</section>"
        + "</section>"
    )


def _error_page(error: GAEPError) -> HTMLResponse:
    return _page(
        "GAEP Review Error",
        "<section class=\"panel stack\">"
        "<h1>Review action failed</h1>"
        f"<p class=\"muted\">HTTP {status_code_for_error(error)}</p>"
        f"{_json_block(error.to_dict())}"
        '<p><a href="/review">Back to dashboard</a></p>'
        "</section>",
    )


async def _parse_form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8")
    return {key: values[0] for key, values in parse_qs(body).items() if values}


def _urlsafe_b64encode(raw_bytes: bytes) -> str:
    return base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")


def _urlsafe_b64decode(raw_value: str) -> bytes:
    padding = "=" * (-len(raw_value) % 4)
    return base64.urlsafe_b64decode(raw_value + padding)


def _review_session_secret(request: Request) -> bytes:
    return request.app.state.settings.review_session_secret.encode("utf-8")


def _sign_review_session(request: Request, payload_json: str) -> str:
    return _urlsafe_b64encode(
        hmac.new(
            _review_session_secret(request),
            payload_json.encode("utf-8"),
            hashlib.sha256,
        ).digest()
    )


def _encode_review_session(request: Request, actor: AuthenticatedActor) -> str:
    now = int(time.time())
    ttl = request.app.state.settings.review_session_ttl_seconds
    payload = {
        "actor_id": actor.actor_id,
        "roles": list(actor.roles),
        "auth_strength": actor.auth_strength,
        "csrf_token": secrets.token_urlsafe(24),
        "issued_at": now,
        "expires_at": now + ttl,
    }
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return _urlsafe_b64encode(payload_json.encode("utf-8")) + "." + _sign_review_session(
        request, payload_json
    )


def _decode_review_session(request: Request, cookie_value: str) -> ReviewSession:
    try:
        encoded_payload, encoded_signature = cookie_value.split(".", 1)
        payload_json = _urlsafe_b64decode(encoded_payload).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as error:
        raise AuthenticationError("review session token is malformed") from error
    expected_signature = _sign_review_session(request, payload_json)
    if not hmac.compare_digest(encoded_signature, expected_signature):
        raise AuthenticationError("review session token is invalid")
    try:
        payload = json.loads(payload_json)
    except ValueError as error:
        raise AuthenticationError("review session token is malformed") from error
    if int(payload.get("expires_at", 0)) <= int(time.time()):
        raise AuthenticationError("review session has expired")
    roles = payload.get("roles")
    if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
        raise AuthenticationError("review session token is malformed")
    csrf_token = payload.get("csrf_token")
    actor_id = payload.get("actor_id")
    if not isinstance(actor_id, str) or not isinstance(csrf_token, str):
        raise AuthenticationError("review session token is malformed")
    auth_strength = payload.get("auth_strength")
    if not isinstance(auth_strength, str):
        auth_strength = "api_token"
    return ReviewSession(
        actor_id=actor_id,
        roles=tuple(roles),
        auth_strength=auth_strength,
        csrf_token=csrf_token,
        issued_at=int(payload.get("issued_at", 0)),
        expires_at=int(payload["expires_at"]),
    )


def _safe_next_path(raw_next: str | None) -> str:
    if not raw_next:
        return "/review"
    if "\\" in raw_next or "\r" in raw_next or "\n" in raw_next:
        return "/review"
    if raw_next.startswith("//"):
        return "/review"
    parsed = urlsplit(raw_next)
    if parsed.scheme or parsed.netloc:
        return "/review"
    if parsed.path != "/review" and not parsed.path.startswith("/review/"):
        return "/review"
    return raw_next


def _review_cookie_secure(request: Request) -> bool:
    settings = request.app.state.settings
    return (
        settings.environment.strip().lower() == "production"
        or request.url.scheme.lower() == "https"
    )


def _review_login_page(
    *,
    next_path: str = "/review",
    error_message: str | None = None,
) -> HTMLResponse:
    safe_next = _safe_next_path(next_path)
    error_html = (
        f'<p class="muted" style="color: var(--danger)">{escape(error_message)}</p>'
        if error_message
        else ""
    )
    body = """
<section class="stack">
  <h1>GAEP Reviewer Sign In</h1>
  <p class="muted">Use a reviewer API token to unlock the browser-based approval flow.</p>
  {error_html}
  <form method="post" action="/review/login" class="panel">
    <input type="hidden" name="next" value="{next_path}">
    <label for="review_token"><strong>Reviewer token</strong></label>
    <input id="review_token" type="password" name="token" placeholder="Paste reviewer token" required>
    <button type="submit">Open Review Dashboard</button>
  </form>
</section>
""".format(error_html=error_html, next_path=escape(safe_next))
    return _page("GAEP Reviewer Sign In", body)


def _review_actor_from_cookie(
    request: Request, *, required_roles: tuple[str, ...] = ("reviewer",)
) -> tuple[AuthenticatedActor | None, ReviewSession | None]:
    settings = request.app.state.settings
    if not settings.auth_enabled:
        return None, None
    cookie_value = request.cookies.get(REVIEW_SESSION_COOKIE)
    if not cookie_value:
        raise AuthenticationError("review session is not authenticated")
    session = _decode_review_session(request, cookie_value)
    actor = AuthenticatedActor(
        actor_id=session.actor_id,
        roles=session.roles,
        auth_strength=session.auth_strength,
    )
    if required_roles and not actor.has_any_role(*required_roles):
        raise AuthorizationError(
            "review session actor is not authorized for this operation",
            details={
                "required_roles": list(required_roles),
                "actor_roles": list(actor.roles),
            },
        )
    return actor, session


def _validate_csrf_token(session: ReviewSession | None, form: dict[str, str]) -> None:
    if session is None:
        return
    csrf_token = (form.get("csrf_token") or "").strip()
    if not csrf_token or not hmac.compare_digest(csrf_token, session.csrf_token):
        raise AuthorizationError("review form failed CSRF validation")


def _login_redirect(next_path: str) -> RedirectResponse:
    safe_next = _safe_next_path(next_path)
    return RedirectResponse(
        url="/review/login?" + urlencode({"next": safe_next}),
        status_code=303,
    )


def _clear_review_cookie(
    response: RedirectResponse, request: Request
) -> RedirectResponse:
    response.delete_cookie(
        REVIEW_SESSION_COOKIE,
        path="/review",
        httponly=True,
        samesite="lax",
        secure=_review_cookie_secure(request),
    )
    return response


@router.get("/login", response_class=HTMLResponse)
def review_login(request: Request) -> HTMLResponse:
    next_path = _safe_next_path(request.query_params.get("next"))
    settings = request.app.state.settings
    if not settings.auth_enabled:
        return RedirectResponse(url="/review", status_code=303)
    try:
        _review_actor_from_cookie(request)
    except GAEPError:
        return _review_login_page(next_path=next_path)
    return RedirectResponse(url=next_path, status_code=303)


@router.post("/login")
async def review_login_submit(request: Request):
    settings = request.app.state.settings
    if not settings.auth_enabled:
        return RedirectResponse(url="/review", status_code=303)
    form = await _parse_form(request)
    next_path = _safe_next_path(form.get("next"))
    token = (form.get("token") or "").strip()
    actor = authenticate_token(settings, token)
    if actor is None:
        return _review_login_page(
            next_path=next_path,
            error_message="Token was not recognized.",
        )
    if not actor.has_any_role("reviewer"):
        return _review_login_page(
            next_path=next_path,
            error_message="Token is valid, but it does not have reviewer access.",
        )
    response = RedirectResponse(url=next_path, status_code=303)
    response.set_cookie(
        REVIEW_SESSION_COOKIE,
        _encode_review_session(request, actor),
        httponly=True,
        samesite="lax",
        path="/review",
        secure=_review_cookie_secure(request),
        max_age=settings.review_session_ttl_seconds,
    )
    return response


@router.post("/logout")
async def review_logout(request: Request):
    settings = request.app.state.settings
    if not settings.auth_enabled:
        return _clear_review_cookie(
            RedirectResponse(url="/review", status_code=303), request
        )
    try:
        _, session = _review_actor_from_cookie(request)
        form = await _parse_form(request)
        _validate_csrf_token(session, form)
    except AuthenticationError:
        return _clear_review_cookie(
            RedirectResponse(url="/review/login", status_code=303), request
        )
    except GAEPError as error:
        return _error_page(error)
    return _clear_review_cookie(
        RedirectResponse(url="/review/login", status_code=303), request
    )


@router.get("", response_class=HTMLResponse)
def review_dashboard(request: Request) -> HTMLResponse:
    service = request.app.state.transaction_service
    settings = request.app.state.settings
    actor: Optional[AuthenticatedActor] = None
    session: Optional[ReviewSession] = None
    if settings.auth_enabled:
        try:
            actor, session = _review_actor_from_cookie(request)
        except AuthenticationError:
            return _login_redirect("/review")
        except GAEPError as error:
            return _error_page(error)
    awaiting = service.list_transactions(
        status=TransactionStatus.AWAITING_APPROVAL,
        limit=50,
    )
    recent = service.list_transactions(limit=20)
    bypass_alerts = service.list_bypass_alerts(limit=5, status="open")
    awaiting_html = "".join(_transaction_link(item) for item in awaiting) or (
        '<div class="panel"><p class="muted">No transactions are waiting for approval.</p></div>'
    )
    recent_html = "".join(_transaction_link(item) for item in recent)
    bypass_html = "".join(
        _bypass_alert_card(alert, actor=actor, session=session)
        for alert in bypass_alerts
    ) or '<div class="panel"><p class="muted">No open bypass alerts.</p></div>'
    body = (
        "<section class=\"stack\">"
        + "<h1>GAEP Review Dashboard</h1>"
        + "<p class=\"muted\">Inspect simulation results, policy decisions, and execution state before approving side effects.</p>"
        + '<div class="panel"><strong>Auth mode:</strong> '
        + (
            (
                "Signed in as <strong>{actor}</strong>. Reviewer UI actions are enabled."
            ).format(actor=escape(actor.actor_id))
            if actor is not None
            else "Demo mode; review forms are enabled."
        )
        + "</div>"
        + (
            '<form method="post" action="/review/logout">'
            f'<input type="hidden" name="csrf_token" value="{escape(session.csrf_token if session else "")}">'
            '<button type="submit" class="secondary">Sign Out</button></form>'
            if actor is not None
            else ""
        )
        + "<h2>Awaiting Approval</h2>"
        + f'<div class="grid">{awaiting_html}</div>'
        + "<h2>Bypass Alerts</h2>"
        + f'<div class="grid">{bypass_html}</div>'
        + "<h2>Recent Transactions</h2>"
        + f'<div class="grid">{recent_html}</div>'
        + "</section>"
    )
    return _page("GAEP Review Dashboard", body)


@router.post("/bypass-alerts/{alert_id}/acknowledge")
async def review_acknowledge_bypass_alert(alert_id: str, request: Request):
    service = request.app.state.transaction_service
    try:
        actor, session = _review_actor_from_cookie(request)
        form = await _parse_form(request)
        _validate_csrf_token(session, form)
        actor_id = resolve_actor_id(
            actor,
            form.get("actor_id"),
            field_name="actor_id",
            required_when_unauthenticated=True,
        )
        service.update_bypass_alert_status(
            alert_id,
            status="acknowledged",
            actor_id=actor_id or "",
            reason=form.get("reason", "").strip() or None,
        )
        return RedirectResponse(url="/review", status_code=303)
    except AuthenticationError:
        return _login_redirect("/review")
    except GAEPError as error:
        return _error_page(error)


@router.post("/bypass-alerts/{alert_id}/resolve")
async def review_resolve_bypass_alert(alert_id: str, request: Request):
    service = request.app.state.transaction_service
    try:
        actor, session = _review_actor_from_cookie(request)
        form = await _parse_form(request)
        _validate_csrf_token(session, form)
        actor_id = resolve_actor_id(
            actor,
            form.get("actor_id"),
            field_name="actor_id",
            required_when_unauthenticated=True,
        )
        service.update_bypass_alert_status(
            alert_id,
            status="resolved",
            actor_id=actor_id or "",
            reason=form.get("reason", "").strip() or None,
        )
        return RedirectResponse(url="/review", status_code=303)
    except AuthenticationError:
        return _login_redirect("/review")
    except GAEPError as error:
        return _error_page(error)


@router.get("/{transaction_id}", response_class=HTMLResponse)
def review_transaction(
    transaction_id: str,
    request: Request,
) -> HTMLResponse:
    service = request.app.state.transaction_service
    settings = request.app.state.settings
    actor: Optional[AuthenticatedActor] = None
    session: Optional[ReviewSession] = None
    if settings.auth_enabled:
        try:
            actor, session = _review_actor_from_cookie(request)
        except AuthenticationError:
            return _login_redirect(f"/review/{transaction_id}")
        except GAEPError as error:
            return _error_page(error)
    response = service.get_transaction(transaction_id)
    action_panels = []
    for action in response.transaction.actions:
        payload = action.payload.get("diff") or json.dumps(action.payload, indent=2)
        action_panels.append(
            '<section class="panel stack">'
            f"<h3>{escape(action.action_type)}</h3>"
            f'<p class="muted">Target: {escape(json.dumps(action.target, sort_keys=True))}</p>'
            f"<pre>{escape(str(payload))}</pre>"
            "</section>"
        )
    forms_html = ""
    if response.status == TransactionStatus.AWAITING_APPROVAL:
        forms_html = """
<section class="grid">
  <form method="post" action="/review/{transaction_id}/approve" class="panel">
    <h3>Approve</h3>
    {approved_by_input}
    <button type="submit">Approve And Execute</button>
  </form>
  <form method="post" action="/review/{transaction_id}/reject" class="panel">
    <h3>Reject</h3>
    {rejected_by_input}
    <textarea name="reason" placeholder="Reason for rejection" rows="4" required></textarea>
    <button type="submit" class="danger">Reject</button>
  </form>
</section>
""".format(
            transaction_id=escape(transaction_id),
            approved_by_input=(
                '<input type="hidden" name="csrf_token" value="{csrf_token}">'.format(
                    csrf_token=escape(session.csrf_token)
                )
                if actor is not None
                else '<input type="text" name="approved_by" placeholder="reviewer identity" required>'
            ),
            rejected_by_input=(
                '<input type="hidden" name="csrf_token" value="{csrf_token}">'.format(
                    csrf_token=escape(session.csrf_token)
                )
                if actor is not None
                else '<input type="text" name="rejected_by" placeholder="reviewer identity" required>'
            ),
        )
    elif response.status == TransactionStatus.EXECUTED:
        forms_html = """
<section class="panel stack">
  <h3>Compensate</h3>
  <form method="post" action="/review/{transaction_id}/compensate">
    {csrf_input}
    <button type="submit" class="secondary">Compensate Transaction</button>
  </form>
</section>
""".format(
            transaction_id=escape(transaction_id),
            csrf_input=(
                '<input type="hidden" name="csrf_token" value="{csrf_token}">'.format(
                    csrf_token=escape(session.csrf_token)
                )
                if session is not None
                else ""
            ),
        )
    body = (
        "<section class=\"stack\">"
        f'<p><a href="/review">Back to dashboard</a></p>'
        + _render_reviewer_summary(response, actor=actor)
        + _render_change_brief(response)
        + '<section class="panel stack">'
        + '<p class="kicker">Transaction Identity</p>'
        + f"<h1>{escape(transaction_id)}</h1>"
        + f"{_badge(response.status.value)}"
        + f'<p class="muted">{escape(response.message)}</p>'
        + (
            f'<div class="panel"><strong>Reviewer session:</strong> {escape(actor.actor_id)}</div>'
            if actor is not None
            else ""
        )
        + "</section>"
        + f"{forms_html}"
        + '<section class="panel stack"><p class="kicker">Supporting Evidence</p><h2>Structured Records</h2><p class="muted">The summary above is optimized for human review. The raw protocol records remain below for auditability and debugging.</p></section>'
        + "<section class=\"grid\">"
        + f'<div class="panel stack"><h2>Transaction</h2>{_json_block(response.transaction.model_dump(mode="json"))}</div>'
        + f'<div class="panel stack"><h2>Policy Decision</h2>{_json_block(response.policy_decision.model_dump(mode="json") if response.policy_decision else {})}</div>'
        + "</section>"
        + '<section class="panel stack"><h2>Simulation Report</h2>'
        + f"{_json_block(response.simulation_report.model_dump(mode='json') if response.simulation_report else {})}"
        + "</section>"
        + "".join(action_panels)
        + (
            '<section class="panel stack"><h2>Execution Record</h2>'
            f"{_json_block(response.execution_record.model_dump(mode='json') if response.execution_record else {})}"
            "</section>"
            if response.execution_record
            else ""
        )
        + (
            '<section class="panel stack"><h2>Compensation Record</h2>'
            f"{_json_block(response.compensation_record.model_dump(mode='json') if response.compensation_record else {})}"
            "</section>"
            if response.compensation_record
            else ""
        )
        + "</section>"
    )
    return _page(f"GAEP Review {transaction_id}", body)


@router.post("/{transaction_id}/approve")
async def review_approve_transaction(
    transaction_id: str,
    request: Request,
):
    service = request.app.state.transaction_service
    try:
        actor, session = _review_actor_from_cookie(request)
        form = await _parse_form(request)
        _validate_csrf_token(session, form)
        approved_by = resolve_actor_id(
            actor,
            form.get("approved_by"),
            field_name="approved_by",
            required_when_unauthenticated=True,
        )
        service.approve(
            transaction_id,
            approved_by or "",
            auth_strength=actor.auth_strength if actor is not None else "api_token",
        )
        return RedirectResponse(url=f"/review/{transaction_id}", status_code=303)
    except AuthenticationError:
        return _login_redirect(f"/review/{transaction_id}")
    except GAEPError as error:
        return _error_page(error)


@router.post("/{transaction_id}/reject")
async def review_reject_transaction(
    transaction_id: str,
    request: Request,
):
    service = request.app.state.transaction_service
    try:
        actor, session = _review_actor_from_cookie(request)
        form = await _parse_form(request)
        _validate_csrf_token(session, form)
        rejected_by = resolve_actor_id(
            actor,
            form.get("rejected_by"),
            field_name="rejected_by",
            required_when_unauthenticated=True,
        )
        service.reject(transaction_id, rejected_by or "", form.get("reason", "").strip())
        return RedirectResponse(url=f"/review/{transaction_id}", status_code=303)
    except AuthenticationError:
        return _login_redirect(f"/review/{transaction_id}")
    except GAEPError as error:
        return _error_page(error)


@router.post("/{transaction_id}/compensate")
async def review_compensate_transaction(
    transaction_id: str,
    request: Request,
):
    service = request.app.state.transaction_service
    try:
        _, session = _review_actor_from_cookie(request)
        form = await _parse_form(request)
        _validate_csrf_token(session, form)
        service.compensate(transaction_id)
        return RedirectResponse(url=f"/review/{transaction_id}", status_code=303)
    except AuthenticationError:
        return _login_redirect(f"/review/{transaction_id}")
    except GAEPError as error:
        return _error_page(error)
