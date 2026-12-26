"""Unit tests for Hermetic MockGateway, FIFO queues, zero-network proof, stubs, and cassette API."""

from __future__ import annotations

import socket
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from tracevault.api.app import create_app
from tracevault.config.settings import MockGatewayMode, TraceVaultSettings
from tracevault.gateway.cassette import InMemoryCassetteStore
from tracevault.gateway.fingerprint import EntryType, canonicalize_tool_request
from tracevault.gateway.mock_gateway import (
    MockGateway,
    MockGatewayMissError,
    MockGatewayPassthroughDisabledError,
    TraceVaultHttpTransport,
    create_mock_gateway_app,
)
from tracevault.gateway.stubs import (
    CodeExecutionResult,
    CodeToolStubAdapter,
    SearchResponse,
    SearchResultItem,
    WebSearchAdapter,
    WikipediaAdapter,
    WikipediaSummary,
)


async def test_http_record_fifo_polling_redaction_and_zero_live_network_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    poll_states = ["PENDING", "PENDING", "READY"]
    call_idx = {"n": 0}

    def _live_backend(request: httpx.Request) -> httpx.Response:
        state = poll_states[call_idx["n"]]
        call_idx["n"] += 1
        return httpx.Response(
            200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": "session=secret-cookie-value",
            },
            json={
                "status": state,
                "leaked_key": "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            },
        )

    # 1. Record 3 identical polling calls through TraceVaultHttpTransport.
    async with httpx.AsyncClient(transport=httpx.MockTransport(_live_backend)) as live_client:
        record_gw = MockGateway(
            mode=MockGatewayMode.RECORD_ALL,
            allowlist_hosts=("api.example.com",),
            resolver=lambda _h, _p: ["93.184.216.34"],
            live_http_client=live_client,
        )
        async with httpx.AsyncClient(transport=TraceVaultHttpTransport(record_gw)) as client:
            recorded_statuses = []
            for attempt in range(3):
                resp = await client.get(
                    f"https://api.example.com/jobs/42?timestamp={attempt}",
                    headers={"Authorization": f"Bearer token-{attempt}"},
                )
                assert resp.headers["x-tracevault-cache"] == "RECORDED"
                assert "set-cookie" not in resp.headers
                assert "sk-proj-" not in resp.text
                recorded_statuses.append(resp.json()["status"])

        assert recorded_statuses == ["PENDING", "PENDING", "READY"]
        assert record_gw.live_calls == 3
        cassette = record_gw.finalize_cassette(
            "polling_job_suite", signing_key="signing-secret-0123456789"
        )
        assert cassette.manifest.entry_count == 3

    # 2. Prove REPLAY_STRICT makes ZERO outbound live sockets and replays exact FIFO order!
    def _block_all_sockets(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Outbound live network socket call attempted during REPLAY_STRICT!")

    monkeypatch.setattr(socket, "create_connection", _block_all_sockets)

    replay_gw = MockGateway(
        mode=MockGatewayMode.REPLAY_STRICT,
        cassette=cassette,
        fail_on_miss=True,
    )
    async with httpx.AsyncClient(transport=TraceVaultHttpTransport(replay_gw)) as client:
        replayed_statuses = []
        for _ in range(3):
            resp = await client.get(
                "https://api.example.com/jobs/42?nonce=changed",
                headers={"Authorization": "Bearer completely-different-token"},
            )
            assert resp.headers["x-tracevault-cache"] == "HIT"
            replayed_statuses.append(resp.json()["status"])

        assert replayed_statuses == ["PENDING", "PENDING", "READY"]
        assert replay_gw.cache_hits == 3
        assert replay_gw.live_calls == 0

        # 4th poll exceeds recorded FIFO sequence and fails closed!
        with pytest.raises(MockGatewayMissError) as miss_exc:
            await client.get("https://api.example.com/jobs/42")
        assert miss_exc.value.sequence_num == 3
        assert replay_gw.cache_misses == 1


async def test_stubs_record_replay_and_nearest_candidate_miss_diff() -> None:
    record_gw = MockGateway(mode=MockGatewayMode.RECORD_ALL)

    search_rec = WebSearchAdapter(
        record_gw,
        live_search_fn=lambda q: SearchResponse(
            query=q.query,
            results=[
                SearchResultItem(
                    title="Ada Lovelace",
                    url="https://en.wikipedia.org/wiki/Ada_Lovelace",
                    snippet="Mathematician and writer.",
                    rank=1,
                )
            ],
        ),
    )
    wiki_rec = WikipediaAdapter(
        record_gw,
        live_fetch_fn=lambda title, rev: WikipediaSummary(
            title=title,
            revision_id=rev or 12345,
            extract="Augusta Ada King, Countess of Lovelace.",
            url=f"https://en.wikipedia.org/wiki/{title}",
        ),
    )
    code_rec = CodeToolStubAdapter(
        record_gw,
        live_exec_fn=lambda _lang, _code, _stdin, _env: CodeExecutionResult(
            exit_code=0, stdout="42\n", stderr="", duration_ms=5
        ),
    )

    s_out = await search_rec.search("Ada Lovelace", num_results=3)
    w_out = await wiki_rec.get_summary("Ada Lovelace", revision_id=9876)
    c_out = await code_rec.execute(language="python", code="print(6 * 7)")

    cassette = record_gw.finalize_cassette("stubs_golden")
    assert cassette.manifest.entry_count == 3

    # Strict replay with NO live functions wired at all.
    replay_gw = MockGateway(mode=MockGatewayMode.REPLAY_STRICT, cassette=cassette)
    search_rep = WebSearchAdapter(replay_gw)
    wiki_rep = WikipediaAdapter(replay_gw)
    code_rep = CodeToolStubAdapter(replay_gw)

    assert await search_rep.search("Ada Lovelace", num_results=3) == s_out
    assert await wiki_rep.get_summary("Ada Lovelace", revision_id=9876) == w_out
    assert await code_rep.execute(language="python", code="print(6 * 7)") == c_out
    assert replay_gw.live_calls == 0

    # Mutated argument fails closed with pinpoint diff_summary.
    with pytest.raises(MockGatewayMissError) as exc_info:
        await wiki_rep.get_summary("Alan Turing", revision_id=9876)
    assert exc_info.value.diff_summary is not None
    assert exc_info.value.diff_summary["args.title"] == {
        "expected": "Ada_Lovelace",
        "actual": "Alan_Turing",
    }


async def test_passthrough_disabled_and_standalone_mock_proxy_app() -> None:
    disabled_gw = MockGateway(mode=MockGatewayMode.PASSTHROUGH_DISABLED)
    with pytest.raises(MockGatewayPassthroughDisabledError):
        await disabled_gw.handle_http("GET", "https://api.example.com/test")

    rec_gw = MockGateway(mode=MockGatewayMode.RECORD_ALL)
    await rec_gw.handle_tool(
        EntryType.TOOL,
        "calc",
        {"expr": "2+2"},
        live_fn=lambda _args: {"value": 4},
    )
    bundle = rec_gw.finalize_cassette("proxy_test")

    proxy_gw = MockGateway(mode=MockGatewayMode.REPLAY_STRICT, cassette=bundle)
    proxy_app = create_mock_gateway_app(proxy_gw)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=proxy_app), base_url="http://mockgw"
    ) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["mode"] == "replay_strict"

        hit = await client.post(
            "/v1/mock/tool",
            json={"entry_type": "tool", "target_name": "calc", "args": {"expr": "2+2"}},
        )
        assert hit.status_code == 200
        assert hit.json() == {"value": 4}

        miss = await client.post(
            "/v1/mock/tool",
            json={"entry_type": "tool", "target_name": "calc", "args": {"expr": "3+3"}},
        )
        assert miss.status_code == 404
        assert miss.json()["detail"]["error"] == "cassette_miss"
        assert miss.json()["detail"]["diff_summary"]["args.expr"] == {
            "expected": "2+2",
            "actual": "3+3",
        }


async def test_control_plane_cassette_api_create_list_entries_and_verify() -> None:
    settings = TraceVaultSettings(
        _env_file=None,
        cassette_signing_key=SecretStr("api-signing-key-0123456789abcdef"),
    )
    cstore = InMemoryCassetteStore()
    app = create_app(settings=settings, cassette_store=cstore)

    req = canonicalize_tool_request(EntryType.SEARCH, "web_search", {"query": "TraceVault"})
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        created = await client.post(
            "/api/v1/cassettes",
            json={
                "name": "ci_search_cassette",
                "entries": [
                    {
                        "entry_type": "search",
                        "canonical_request_hash": req.canonical_hash,
                        "sequence_num": 0,
                        "matcher_metadata_json": req.canonical_payload,
                        "response_payload_json": {
                            "text": "ok",
                            "secret": "sk-proj-abcdefghijklmnopqrstuvwxyz123456",
                        },
                        "recorded_latency_ms": 9,
                    }
                ],
            },
        )
        assert created.status_code == 201
        manifest = created.json()
        cid = manifest["id"]
        assert manifest["entry_count"] == 1
        assert manifest["signature_hmac"] is not None

        listed = await client.get("/api/v1/cassettes")
        assert listed.status_code == 200
        assert listed.json()[0]["id"] == cid

        entries = await client.get(f"/api/v1/cassettes/{cid}/entries")
        assert entries.status_code == 200
        assert entries.json()[0]["response_payload_json"]["secret"] == "[REDACTED]"

        verified = await client.post(f"/api/v1/cassettes/{cid}/verify")
        assert verified.status_code == 200
        assert verified.json()["valid"] is True
        assert verified.json()["signature_valid"] is True
