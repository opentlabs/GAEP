"""Ledger integrity verification tests."""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from gaep.app.config import Settings
from gaep.app.errors import LedgerIntegrityError
from gaep.app.services.anchor_store import LedgerAnchorRecord, build_anchor_record
from gaep.app.services.transaction_service import TransactionService
from tests.helpers import (
    TEST_ALLOWLIST,
    build_transaction_payload,
    unified_diff_for_file,
)


def _signed_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("GAEP_DB_PATH", str(tmp_path / "gaep-signed.db"))
    monkeypatch.setenv("GAEP_LEDGER_SIGNING_ENABLED", "1")
    monkeypatch.setenv("GAEP_LEDGER_SIGNING_SECRET", "ledger-signing-test-secret")
    return replace(Settings.from_env(), repo_allowlist=TEST_ALLOWLIST)


def _anchored_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("GAEP_DB_PATH", str(tmp_path / "gaep-anchored.db"))
    monkeypatch.setenv(
        "GAEP_LEDGER_ANCHOR_PATH",
        str(tmp_path / "ledger-anchor.jsonl"),
    )
    return replace(Settings.from_env(), repo_allowlist=TEST_ALLOWLIST)


def _remote_anchored_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("GAEP_DB_PATH", str(tmp_path / "gaep-remote-anchored.db"))
    monkeypatch.setenv("GAEP_LEDGER_ANCHOR_URL", "https://anchor.example.test/ledger")
    monkeypatch.setenv("GAEP_LEDGER_ANCHOR_TIMEOUT_SECONDS", "2.5")
    return replace(Settings.from_env(), repo_allowlist=TEST_ALLOWLIST)


def _remote_anchored_auth_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Settings:
    monkeypatch.setenv("GAEP_DB_PATH", str(tmp_path / "gaep-remote-anchored-auth.db"))
    monkeypatch.setenv("GAEP_LEDGER_ANCHOR_URL", "https://anchor.example.test/ledger")
    monkeypatch.setenv("GAEP_LEDGER_ANCHOR_TIMEOUT_SECONDS", "2.5")
    monkeypatch.setenv("GAEP_LEDGER_ANCHOR_TOKEN", "anchor-service-token")
    return replace(Settings.from_env(), repo_allowlist=TEST_ALLOWLIST)


def test_legacy_unsigned_ledger_mode_still_verifies(
    service, demo_repo
) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nunsigned\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    result = service.propose(payload)

    assert result.transaction_id
    service.ledger.verify_ledger_integrity()


def test_ledger_integrity_detects_tampering(service, demo_repo) -> None:
    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nledger\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    result = service.propose(payload)
    transaction_id = result.transaction_id

    with service.database.connect() as connection:
        connection.execute(
            """
            UPDATE ledger_entries
            SET event_payload_json = '{"tampered": true}'
            WHERE transaction_id = ?
            """,
            (transaction_id,),
        )

    try:
        service.ledger.verify_ledger_integrity()
    except LedgerIntegrityError:
        return
    raise AssertionError("expected ledger tampering to be detected")


def test_concurrent_ledger_appends_preserve_one_hash_chain(service) -> None:
    def append_entry(index: int) -> None:
        service.ledger.append(
            f"concurrent-transaction-{index}",
            "concurrent_event",
            {"index": index},
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(append_entry, range(32)))

    service.ledger.verify_ledger_integrity()
    assert len(service.ledger.list_entries(limit=100)) == 32


def test_concurrent_ledger_appends_preserve_anchor_order(service) -> None:
    class DelayedFakeAnchorStore:
        def __init__(self) -> None:
            self.records: list[LedgerAnchorRecord] = []

        def append(self, entry) -> LedgerAnchorRecord:
            index = int(entry.event_payload["index"])
            time.sleep(0.004 if index % 2 == 0 else 0.001)
            record = build_anchor_record(entry)
            self.records.append(record)
            return record

        def latest(self) -> LedgerAnchorRecord | None:
            return self.records[-1] if self.records else None

    fake_store = DelayedFakeAnchorStore()
    service.ledger.anchor_store = fake_store

    def append_entry(index: int) -> None:
        service.ledger.append(
            f"concurrent-anchor-transaction-{index}",
            "concurrent_event",
            {"index": index},
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(append_entry, range(24)))

    with service.database.connect() as connection:
        rows = connection.execute(
            "SELECT ledger_entry_id, hash FROM ledger_entries ORDER BY seq ASC"
        ).fetchall()

    assert len(fake_store.records) == len(rows) == 24
    assert [
        (record.ledger_entry_id, record.ledger_hash) for record in fake_store.records
    ] == [(row["ledger_entry_id"], row["hash"]) for row in rows]
    service.ledger.verify_ledger_integrity()


def test_signed_ledger_entries_persist_a_signature_field(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _signed_settings(tmp_path, monkeypatch)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nsigned\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    result = service.propose(payload)

    with service.database.connect() as connection:
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(ledger_entries)").fetchall()
        }
        assert "signature" in columns

        row = connection.execute(
            """
            SELECT signature
            FROM ledger_entries
            WHERE transaction_id = ?
            ORDER BY seq DESC
            LIMIT 1
            """,
            (result.transaction_id,),
        ).fetchone()

    assert row is not None
    assert isinstance(row["signature"], str)
    assert row["signature"].strip()
    service.ledger.verify_ledger_integrity()


def test_signed_ledger_integrity_rejects_tampered_signature(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _signed_settings(tmp_path, monkeypatch)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nsigned-tamper\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    result = service.propose(payload)

    with service.database.connect() as connection:
        connection.execute(
            """
            UPDATE ledger_entries
            SET signature = 'tampered-signature'
            WHERE transaction_id = ?
            """,
            (result.transaction_id,),
        )

    with pytest.raises(LedgerIntegrityError):
        service.ledger.verify_ledger_integrity()


def test_anchored_ledger_persists_head_hash_outside_sqlite(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _anchored_settings(tmp_path, monkeypatch)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nanchored\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    result = service.propose(payload)

    anchor_path = tmp_path / "ledger-anchor.jsonl"
    assert anchor_path.exists()

    lines = [line for line in anchor_path.read_text(encoding="utf-8").splitlines() if line]
    assert lines
    anchor = json.loads(lines[-1])
    assert anchor["ledger_hash"]
    assert anchor["transaction_id"] == result.transaction_id

    with service.database.connect() as connection:
        row = connection.execute(
            """
            SELECT ledger_entry_id, hash
            FROM ledger_entries
            WHERE transaction_id = ?
            ORDER BY seq DESC
            LIMIT 1
            """,
            (result.transaction_id,),
        ).fetchone()

    assert row is not None
    assert anchor["ledger_hash"] == row["hash"]
    assert anchor["ledger_entry_id"] == row["ledger_entry_id"]

    service.ledger.verify_ledger_integrity()


def test_anchored_ledger_detects_head_hash_mismatch_on_startup(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _anchored_settings(tmp_path, monkeypatch)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nanchored-mismatch\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    service.propose(payload)

    anchor_path = tmp_path / "ledger-anchor.jsonl"
    lines = [line for line in anchor_path.read_text(encoding="utf-8").splitlines() if line]
    assert lines
    anchor = json.loads(lines[-1])
    anchor["ledger_hash"] = "tampered-anchor-head"
    lines[-1] = json.dumps(anchor)
    anchor_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(LedgerIntegrityError):
        TransactionService(settings)


def test_remote_http_anchoring_posts_head_record(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _remote_anchored_settings(tmp_path, monkeypatch)
    calls: list[dict[str, object]] = []

    def fake_get(
        url: str,
        *,
        timeout: float,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        request = httpx.Request("GET", url)
        return httpx.Response(404, request=request)

    def fake_post(
        url: str,
        *,
        json: dict,
        timeout: float,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        calls.append({"url": url, "json": json, "timeout": timeout})
        request = httpx.Request("POST", url)
        return httpx.Response(
            200,
            request=request,
            json={
                "anchor_id": "anchor-123",
                "ledger_entry_id": json["ledger_entry_id"],
                "transaction_id": json["transaction_id"],
                "ledger_hash": json["ledger_hash"],
                "ledger_prev_hash": json["ledger_prev_hash"],
                "anchored_at": "2026-03-25T00:00:00Z",
            },
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nremote-anchor\n")
    payload = build_transaction_payload(demo_repo, diff_text)

    result = service.propose(payload)

    assert calls
    assert calls[-1]["url"] == "https://anchor.example.test/ledger"
    assert calls[-1]["timeout"] == 2.5
    anchor_payload = calls[-1]["json"]
    assert isinstance(anchor_payload, dict)
    assert anchor_payload["transaction_id"] == result.transaction_id
    assert anchor_payload["ledger_hash"]
    assert anchor_payload["ledger_entry_id"]


def test_remote_http_anchor_mismatch_fails_startup(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _remote_anchored_settings(tmp_path, monkeypatch)
    posted_anchors: list[dict[str, object]] = []

    def initial_get(
        url: str,
        *,
        timeout: float,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        request = httpx.Request("GET", url)
        return httpx.Response(404, request=request)

    def fake_post(
        url: str,
        *,
        json: dict,
        timeout: float,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        posted_anchors.append(dict(json))
        request = httpx.Request("POST", url)
        return httpx.Response(200, request=request, json=json)

    monkeypatch.setattr(httpx, "get", initial_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nremote-mismatch\n")
    payload = build_transaction_payload(demo_repo, diff_text)
    service.propose(payload)
    assert posted_anchors

    def fake_get(
        url: str,
        *,
        timeout: float,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        request = httpx.Request("GET", url)
        return httpx.Response(
            200,
            request=request,
            json={
                **posted_anchors[-1],
                "ledger_hash": "tampered-head-hash",
            },
        )

    monkeypatch.setattr(httpx, "get", fake_get)

    with pytest.raises(LedgerIntegrityError):
        TransactionService(settings)


def test_remote_http_anchor_uses_bearer_token_when_configured(
    tmp_path: Path, demo_repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _remote_anchored_auth_settings(tmp_path, monkeypatch)
    recorded_headers: list[dict[str, str] | None] = []

    def fake_get(url: str, *, timeout: float, headers: dict[str, str] | None = None) -> httpx.Response:
        recorded_headers.append(headers)
        request = httpx.Request("GET", url)
        return httpx.Response(404, request=request)

    def fake_post(
        url: str,
        *,
        json: dict,
        timeout: float,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        recorded_headers.append(headers)
        request = httpx.Request("POST", url)
        return httpx.Response(200, request=request, json=json)

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)
    service = TransactionService(settings)

    before = (demo_repo / "hello.txt").read_text(encoding="utf-8")
    diff_text = unified_diff_for_file("hello.txt", before, "hello\nremote-auth\n")
    payload = build_transaction_payload(demo_repo, diff_text)
    service.propose(payload)

    assert recorded_headers
    assert all(headers == {"Authorization": "Bearer anchor-service-token"} for headers in recorded_headers)


class _FlakyAnchorStore:
    def __init__(self) -> None:
        self.records: list[LedgerAnchorRecord] = []
        self.fail_next = False

    def append(self, entry) -> LedgerAnchorRecord:
        if self.fail_next:
            self.fail_next = False
            raise OSError("anchor service unavailable")
        record = build_anchor_record(entry)
        self.records.append(record)
        return record

    def latest(self) -> LedgerAnchorRecord | None:
        return self.records[-1] if self.records else None


def _event_types(service, transaction_id: str) -> list[str]:
    with service.database.connect() as connection:
        return [
            row["event_type"]
            for row in connection.execute(
                "SELECT event_type FROM ledger_entries "
                "WHERE transaction_id = ? ORDER BY seq ASC",
                (transaction_id,),
            ).fetchall()
        ]


def test_failed_anchor_append_keeps_the_entry_and_next_append_reanchors(
    service,
) -> None:
    store = _FlakyAnchorStore()
    service.ledger.anchor_store = store
    service.ledger.append("anchor-gap", "first_event", {"index": 1})
    store.fail_next = True
    with pytest.raises(LedgerIntegrityError, match="failed to persist ledger anchor"):
        service.ledger.append("anchor-gap", "second_event", {"index": 2})

    # The entry stays: the state change it records has already happened.
    assert _event_types(service, "anchor-gap") == ["first_event", "second_event"]
    # Without signing, the anchor is the only protection for unanchored
    # entries, so a lagging anchor still fails verification.
    with pytest.raises(LedgerIntegrityError, match="ledger anchor mismatch"):
        service.ledger.verify_ledger_integrity()

    service.ledger.append("anchor-gap", "third_event", {"index": 3})
    service.ledger.verify_ledger_integrity()


def test_signed_ledger_accepts_an_anchor_that_lags_the_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = TransactionService(_signed_settings(tmp_path, monkeypatch))
    store = _FlakyAnchorStore()
    service.ledger.anchor_store = store
    service.ledger.append("signed-anchor-gap", "first_event", {"index": 1})
    store.fail_next = True
    with pytest.raises(LedgerIntegrityError, match="failed to persist ledger anchor"):
        service.ledger.append("signed-anchor-gap", "second_event", {"index": 2})

    # Startup verification before the next append must pass, so a restart
    # during an anchor outage does not leave production unable to start.
    service.ledger.verify_ledger_integrity()

    # A truncated ledger, where the anchor names an entry that is gone, fails.
    service.ledger.append("signed-anchor-gap", "third_event", {"index": 3})
    with service.database.connect() as connection:
        connection.execute(
            "DELETE FROM ledger_entries WHERE event_type = 'third_event'"
        )
    with pytest.raises(LedgerIntegrityError, match="ledger anchor mismatch"):
        service.ledger.verify_ledger_integrity()


def test_signed_ledger_rejects_an_anchor_outside_the_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = TransactionService(_signed_settings(tmp_path, monkeypatch))
    store = _FlakyAnchorStore()
    service.ledger.anchor_store = store
    first = service.ledger.append("signed-anchor-forged", "first_event", {"index": 1})
    service.ledger.append("signed-anchor-forged", "second_event", {"index": 2})
    forged = build_anchor_record(first)
    store.records.append(replace(forged, ledger_hash="0" * 64))

    with pytest.raises(LedgerIntegrityError, match="ledger anchor mismatch"):
        service.ledger.verify_ledger_integrity()


@pytest.mark.parametrize("column", ["timestamp", "ledger_entry_id"])
def test_unsigned_ledger_detects_tampered_metadata(service, column: str) -> None:
    service.ledger.append("metadata-tamper", "first_event", {"index": 1})
    service.ledger.append("metadata-tamper", "second_event", {"index": 2})
    service.ledger.verify_ledger_integrity()

    replacement = (
        "2000-01-01T00:00:00+00:00" if column == "timestamp" else "forged-entry-id"
    )
    with service.database.connect() as connection:
        connection.execute(
            f"UPDATE ledger_entries SET {column} = ? WHERE event_type = 'first_event'",
            (replacement,),
        )

    with pytest.raises(LedgerIntegrityError, match="ledger hash mismatch"):
        service.ledger.verify_ledger_integrity()

