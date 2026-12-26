"""Built-in deterministic tool stubs backed by MockGateway (Search, Wikipedia, Code)."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tracevault.gateway.fingerprint import EntryType
from tracevault.gateway.mock_gateway import MockGateway


class SearchQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1)
    num_results: int = Field(default=5, ge=1, le=20)
    locale: str = "en-US"


class SearchResultItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    url: str
    snippet: str
    rank: int = Field(ge=1)


class SearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    results: list[SearchResultItem]


class WebSearchAdapter:
    """Deterministic web-search snapshot adapter backed by MockGateway."""

    def __init__(
        self,
        gateway: MockGateway,
        *,
        live_search_fn: Callable[[SearchQuery], Awaitable[SearchResponse] | SearchResponse]
        | None = None,
    ) -> None:
        self._gateway = gateway
        self._live_search_fn = live_search_fn

    async def search(
        self,
        query: str,
        *,
        num_results: int = 5,
        locale: str = "en-US",
    ) -> SearchResponse:
        envelope = SearchQuery(query=query.strip(), num_results=num_results, locale=locale)

        async def _live_wrapper(args: dict[str, Any]) -> dict[str, Any]:
            if self._live_search_fn is None:
                raise RuntimeError("No live search function configured")
            res = self._live_search_fn(SearchQuery.model_validate(args))
            if isinstance(res, SearchResponse):
                return res.model_dump(mode="json")
            awaited = await res
            return awaited.model_dump(mode="json")

        payload = await self._gateway.handle_tool(
            EntryType.SEARCH,
            "web_search",
            envelope.model_dump(mode="json"),
            live_fn=_live_wrapper if self._live_search_fn is not None else None,
        )
        return SearchResponse.model_validate(payload)


class WikipediaSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    revision_id: int | None = None
    extract: str
    url: str


class WikipediaAdapter:
    """Deterministic Wikipedia local snapshot cache backed by MockGateway."""

    def __init__(
        self,
        gateway: MockGateway,
        *,
        live_fetch_fn: Callable[[str, int | None], Awaitable[WikipediaSummary] | WikipediaSummary]
        | None = None,
    ) -> None:
        self._gateway = gateway
        self._live_fetch_fn = live_fetch_fn

    async def get_summary(
        self,
        title: str,
        *,
        revision_id: int | None = None,
    ) -> WikipediaSummary:
        normalized_title = title.strip().replace(" ", "_")
        args: dict[str, Any] = {"title": normalized_title, "revision_id": revision_id}

        async def _live_wrapper(call_args: dict[str, Any]) -> dict[str, Any]:
            if self._live_fetch_fn is None:
                raise RuntimeError("No live Wikipedia fetcher configured")
            res = self._live_fetch_fn(str(call_args["title"]), call_args.get("revision_id"))
            if isinstance(res, WikipediaSummary):
                return res.model_dump(mode="json")
            awaited = await res
            return awaited.model_dump(mode="json")

        payload = await self._gateway.handle_tool(
            EntryType.WIKIPEDIA,
            "wikipedia_summary",
            args,
            live_fn=_live_wrapper if self._live_fetch_fn is not None else None,
        )
        return WikipediaSummary.model_validate(payload)


class CodeExecutionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int = Field(ge=0)


class CodeToolStubAdapter:
    """Deterministic code-execution stub keyed on (language, code_sha256, stdin, env)."""

    def __init__(
        self,
        gateway: MockGateway,
        *,
        live_exec_fn: Callable[
            [str, str, str, Mapping[str, str]],
            Awaitable[CodeExecutionResult] | CodeExecutionResult,
        ]
        | None = None,
    ) -> None:
        self._gateway = gateway
        self._live_exec_fn = live_exec_fn

    async def execute(
        self,
        *,
        language: str,
        code: str,
        stdin: str = "",
        env_allowlist: Mapping[str, str] | None = None,
    ) -> CodeExecutionResult:
        code_sha256 = hashlib.sha256(code.encode("utf-8")).hexdigest()
        normalized_env = dict(sorted((env_allowlist or {}).items()))
        args: dict[str, Any] = {
            "language": language.strip().lower(),
            "code_sha256": code_sha256,
            "stdin": stdin,
            "env": normalized_env,
        }

        async def _live_wrapper(_call_args: dict[str, Any]) -> dict[str, Any]:
            if self._live_exec_fn is None:
                raise RuntimeError("No live code execution runner configured")
            res = self._live_exec_fn(language.strip().lower(), code, stdin, normalized_env)
            if isinstance(res, CodeExecutionResult):
                return res.model_dump(mode="json")
            awaited = await res
            return awaited.model_dump(mode="json")

        payload = await self._gateway.handle_tool(
            EntryType.CODE,
            "code_exec",
            args,
            live_fn=_live_wrapper if self._live_exec_fn is not None else None,
        )
        return CodeExecutionResult.model_validate(payload)
