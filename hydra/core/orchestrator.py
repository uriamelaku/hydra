"""The orchestrator — it drives one run from start to finish.

It enforces scope first, then runs recon, and (in later milestones) will wake
the attack heads, chain findings and verify them. It talks to the rest of the
system only through the event bus and the shared models.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from pathlib import Path

import httpx

from hydra.attackers import default_heads
from hydra.attackers.apk_exposure import scan_apk_exposure
from hydra.attackers.base import Attacker
from hydra.attackers.source_secrets import scan_for_secrets
from hydra.chaining import Chainer
from hydra.core.config import DEMO_MODE_NOTICE, Settings
from hydra.core.dedup import dedupe_by_check
from hydra.core.events import EventBus
from hydra.core.http_client import build_scoped_client
from hydra.core.models import Chain, Finding, Target, TargetKind
from hydra.core.scope import check_target
from hydra.llm.client import LLMClient
from hydra.llm.usage import UsageTracker
from hydra.recon.api_schema import discover_endpoints
from hydra.recon.apk import inspect_apk
from hydra.recon.crawl import crawl
from hydra.recon.fingerprint import fingerprint
from hydra.recon.result import ReconResult
from hydra.recon.sample import sample_responses
from hydra.recon.source import scan_directory
from hydra.recon.surface import map_surface
from hydra.report import build_report, build_sarif
from hydra.report.coverage import CoverageTracker
from hydra.verify import Verifier


class Orchestrator:
    """Runs the pipeline for one target."""

    def __init__(
        self,
        settings: Settings,
        bus: EventBus,
        llm: LLMClient,
        allow_list: list[str],
        usage_tracker: UsageTracker | None = None,
    ) -> None:
        self._settings = settings
        self._bus = bus
        self._llm = llm
        self._allow_list = allow_list
        self._usage_tracker = usage_tracker
        self._coverage_tracker = CoverageTracker()
        bus.subscribe(self._coverage_tracker)

    async def run(self, target: Target) -> list[Finding]:
        """Run the full pipeline against one target and return its findings.

        Raises ScopeError (before any network activity) if the target is not
        authorized.
        """

        await self._bus.emit(
            "run.started",
            f"starting run against {target.location}",
            mode=self._settings.run_mode,
            demo=self._settings.is_demo,
        )
        if self._settings.is_demo:
            await self._bus.emit("run.demo", DEMO_MODE_NOTICE)

        check_target(target, self._allow_list)
        await self._bus.emit("scope.ok", f"target authorized: {target.location}")

        findings = await self._run_recon_and_attacks(target)
        chains = await Chainer(self._bus).chain(findings, self._llm)
        await self._write_reports(target, findings, chains)
        await self._emit_usage_summary()

        await self._bus.emit(
            "run.done",
            f"run finished with {len(findings)} verified finding(s)",
            count=len(findings),
        )
        return findings

    async def _emit_usage_summary(self) -> None:
        """Report real-model token usage and cost, if any calls were tracked.

        The mock client never records anything, so a mock-only run emits
        nothing here — there is no spend to report.
        """

        if self._usage_tracker is None:
            return
        total = self._usage_tracker.total_tokens()
        if total == 0:
            return
        cost = self._usage_tracker.estimated_cost()
        cost_text = f"${cost:.4f}" if cost is not None else "unknown (no prices configured)"
        await self._bus.emit(
            "run.usage",
            f"model usage: {total} token(s), estimated cost {cost_text}",
            summary=self._usage_tracker.summary(),
            total_tokens=total,
            estimated_cost=cost,
        )

    async def _run_recon_and_attacks(self, target: Target) -> list[Finding]:
        """Dispatch to the pipeline matching the target's kind."""

        if target.kind is TargetKind.SOURCE:
            return await self._run_source_pipeline(target)
        if target.kind is TargetKind.APK:
            return await self._run_apk_pipeline(target)
        return await self._run_web_pipeline(target)

    async def _run_web_pipeline(self, target: Target) -> list[Finding]:
        """Run recon, the heads, then verification; return verified findings."""

        async with build_scoped_client(self._bus, self._allow_list) as client:
            recon = await self._run_recon(target, client)
            candidates = dedupe_by_check(await self._run_heads(target, recon, client))
            return await Verifier(self._bus).verify(target, candidates, client)

    async def _run_source_pipeline(self, target: Target) -> list[Finding]:
        """Scan a source directory for hardcoded secrets, then verify.

        This never calls the model: the scan is deterministic pattern
        matching. The verifier still runs, re-reading each file to confirm
        the secret is genuinely present before it ships in the report.
        """

        recon = await scan_directory(target, self._bus)
        candidates = dedupe_by_check(await scan_for_secrets(recon, self._bus))
        async with build_scoped_client(self._bus, self._allow_list) as client:
            return await Verifier(self._bus).verify(target, candidates, client)

    async def _run_apk_pipeline(self, target: Target) -> list[Finding]:
        """Inspect an APK's manifest and permissions, then verify.

        Also never calls the model: manifest/permission exposure is a plain
        structural read, not something that benefits from an LLM's judgment.
        """

        recon = await inspect_apk(target, self._bus)
        candidates = dedupe_by_check(await scan_apk_exposure(recon, target.location, self._bus))
        async with build_scoped_client(self._bus, self._allow_list) as client:
            return await Verifier(self._bus).verify(target, candidates, client)

    async def _write_reports(
        self, target: Target, findings: list[Finding], chains: list[Chain]
    ) -> None:
        """Write the requested report formats to fresh paths, keeping earlier runs."""

        now = datetime.now()
        run_mode = self._settings.run_mode
        demo = self._settings.is_demo
        if self._settings.writes_html:
            coverage = self._coverage_tracker.coverage()
            html = build_report(
                target, findings, chains, run_mode=run_mode, demo=demo, coverage=coverage
            )
            await self._save_report(self._settings.report_path_for_new_run(now), html)
        if self._settings.writes_sarif:
            sarif = build_sarif(target, findings, run_mode=run_mode, demo=demo)
            path = self._settings.sarif_path_for_new_run(now)
            await self._save_report(path, json.dumps(sarif, indent=2))

    async def _save_report(self, path: Path, content: str) -> None:
        """Write one report file and announce where it went."""

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        await self._bus.emit("report.done", f"report written to {path}", path=str(path))

    async def _run_recon(self, target: Target, client: httpx.AsyncClient) -> ReconResult:
        """Fingerprint, probe, crawl and read the API schema into one ReconResult.

        Crawling catches traditional sites whose surface is reachable by
        following links and forms. An API-only target has none, so its own
        schema supplies the endpoints and inputs. Common-path probing adds
        well-known pages that nothing links to. Finally each readable page is
        sampled once, so the heads can base proofs on real response text.
        """

        fingerprint_result = await fingerprint(target, self._bus, client)
        common_paths = await map_surface(target, self._bus, client)
        crawl_result = await crawl(target, self._bus, client)
        endpoints = await discover_endpoints(target, self._bus, client)

        merged_paths = list(dict.fromkeys(common_paths + crawl_result.paths))
        documented_params = [
            item.name
            for endpoint in endpoints
            for item in endpoint.inputs
            if item.location == "query"
        ]
        merged_params = list(dict.fromkeys(crawl_result.query_params + documented_params))
        samples = await sample_responses(target, self._bus, client, endpoints, merged_paths)
        return ReconResult(
            fingerprint=fingerprint_result,
            paths=merged_paths,
            query_params=merged_params,
            forms=crawl_result.forms,
            endpoints=endpoints,
            samples=samples,
        )

    async def _run_heads(
        self, target: Target, recon: ReconResult, client: httpx.AsyncClient
    ) -> list[Finding]:
        """Run all applicable heads concurrently and merge their findings."""

        heads = [head for head in default_heads() if head.applies_to(recon)]
        await self._bus.emit(
            "run.heads", f"waking {len(heads)} head(s)", heads=[head.name for head in heads]
        )

        results = await asyncio.gather(
            *(self._run_one_head(head, target, recon, client) for head in heads)
        )
        return [finding for head_findings in results for finding in head_findings]

    async def _run_one_head(
        self,
        head: Attacker,
        target: Target,
        recon: ReconResult,
        client: httpx.AsyncClient,
    ) -> list[Finding]:
        """Run a single head, passing it the shared bus, model and HTTP client."""

        return await head.run(target, recon, self._bus, self._llm, client)
