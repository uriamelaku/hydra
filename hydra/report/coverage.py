"""Work out what a run actually checked, so "no findings" never hides "did not look".

`CoverageTracker` is an event-bus subscriber: it watches a run and turns what it
saw into a `Coverage` summary. The report, the terminal and the dashboard all
show that same summary. Anything a run did not announce is stated as not
reported; it is never assumed to be fine.

Recon events may carry two optional keys that feed the summary: `limits` (a list
with one short text per limit reached) and `skipped_files` (a count).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import urlparse

from hydra.core.events import Event
from hydra.core.models import TargetKind

#: The events that end a run, after which its coverage is final.
RUN_END_KINDS = frozenset({"run.done", "run.failed", "scope.refused"})

_NOT_REPORTED = "not reported by this scan"

# Every class Hydra has a check for: head name, target kind it runs on, label.
_KNOWN_CLASSES: tuple[tuple[str, TargetKind, str], ...] = (
    ("auth", TargetKind.WEB, "Authentication and access control"),
    ("injection", TargetKind.WEB, "SQL and command injection"),
    ("data_exposure", TargetKind.WEB, "Exposed data and config files"),
    ("secrets", TargetKind.WEB, "Secrets sent to the browser"),
    ("business_logic", TargetKind.WEB, "Business logic"),
    ("csrf", TargetKind.WEB, "Cross-site request forgery (CSRF)"),
    ("security_headers", TargetKind.WEB, "Security headers"),
    ("misconfig", TargetKind.WEB, "Security misconfiguration"),
    ("source_secrets", TargetKind.SOURCE, "Secrets in source code"),
    ("apk_exposure", TargetKind.APK, "Android app exposure"),
)

# Well-known classes no head covers. Remove an entry when a head for it is added.
_CLASSES_WITHOUT_A_HEAD = (
    "Cross-site scripting (XSS)",
    "Access between two signed-in users",
    "Server-side request forgery (SSRF)",
    "Path traversal and file upload",
    "Vulnerable dependencies",
)

# Which target kind each recon stage belongs to.
_RECON_STAGE_KINDS = {
    "fingerprint": TargetKind.WEB,
    "source": TargetKind.SOURCE,
    "apk": TargetKind.APK,
}

# The recon stages that are bounded, and so may stop before seeing everything.
_BOUNDED_STAGES = {
    "recon.crawl.done": "crawl",
    "recon.api_schema.done": "API schema",
    "recon.sample.done": "response sampling",
    "recon.source.done": "source files",
}


class CoverageStatus(StrEnum):
    """Whether one class of weakness was looked at during a run."""

    CHECKED = "checked"
    NOT_APPLICABLE = "not applicable"
    NOT_CHECKED = "not checked"


@dataclass(frozen=True, slots=True)
class ClassCoverage:
    """What happened to one class of weakness, and why."""

    label: str
    status: CoverageStatus
    reason: str


@dataclass(frozen=True, slots=True)
class CoverageFact:
    """One named fact about how complete the run was, e.g. "Hosts refused"."""

    name: str
    value: str


@dataclass(frozen=True, slots=True)
class Coverage:
    """What a run checked, what it did not, and where it was cut short."""

    classes: list[ClassCoverage]
    facts: list[CoverageFact]

    def count(self, status: CoverageStatus) -> int:
        """Return how many classes ended up with this status."""

        return sum(1 for item in self.classes if item.status is status)

    @property
    def headline(self) -> str:
        """One line that sums up the coverage."""

        return ", ".join(f"{self.count(status)} {status.value}" for status in CoverageStatus)


@dataclass(slots=True)
class _HeadProgress:
    """How far one head got."""

    started: bool = False
    finished: bool = False
    proposed: int = 0
    malformed_answer: bool = False


@dataclass(slots=True)
class CoverageTracker:
    """Event-bus subscriber that records what a run looked at."""

    _kind: TargetKind | None = None
    _unreachable: bool = False
    _woken: bool = False
    _no_source_files: bool = False
    _heads: dict[str, _HeadProgress] = field(default_factory=dict)
    _limits: list[str] = field(default_factory=list)
    _silent_stages: list[str] = field(default_factory=list)
    _finished_stages: int = 0
    _skipped_files: int | None = None
    _refused_hosts: set[str] = field(default_factory=set)

    def __call__(self, event: Event) -> None:
        """Record one event. Used directly as an event-bus subscriber."""

        group = event.kind.split(".", 1)[0]
        if group == "recon":
            self._record_recon(event)
        elif group == "head":
            self._record_head(event)
        elif event.kind == "run.heads":
            self._woken = True
        elif event.kind == "scope.request_blocked":
            host = urlparse(str(event.data.get("url", ""))).hostname
            self._refused_hosts.add(host or "unknown host")

    def coverage(self) -> Coverage:
        """Summarize everything recorded so far."""

        known_heads = {name for name, _, _ in _KNOWN_CLASSES}
        classes = [self._class_coverage(*known) for known in _KNOWN_CLASSES]
        classes += [
            ClassCoverage(name.replace("_", " "), *self._progress_status(progress))
            for name, progress in self._heads.items()
            if name not in known_heads
        ]
        classes += [
            ClassCoverage(label, CoverageStatus.NOT_CHECKED, "Hydra has no check for this yet")
            for label in _CLASSES_WITHOUT_A_HEAD
        ]
        return Coverage(classes=classes, facts=self._facts())

    def _record_recon(self, event: Event) -> None:
        """Note the target kind, and any limit or skipped file recon announced."""

        stage = event.kind.split(".")[1]
        self._kind = self._kind or _RECON_STAGE_KINDS.get(stage)
        if event.kind == "recon.fingerprint.unreachable":
            self._unreachable = True
        if event.kind == "recon.source.done":
            self._no_source_files = event.data.get("count") == 0
        if "skipped_files" in event.data:
            self._skipped_files = (self._skipped_files or 0) + int(event.data["skipped_files"])
        if event.kind in _BOUNDED_STAGES:
            self._finished_stages += 1
            if "limits" in event.data:
                self._limits.extend(str(limit) for limit in event.data["limits"])
            else:
                self._silent_stages.append(_BOUNDED_STAGES[event.kind])

    def _record_head(self, event: Event) -> None:
        """Note how far one head got."""

        name = event.data.get("head")
        if not name:
            return
        progress = self._heads.setdefault(str(name), _HeadProgress())
        if event.kind == "head.started":
            progress.started = True
        elif event.kind == "head.schema_warning":
            progress.malformed_answer = True
        elif event.kind == "head.done":
            progress.finished = True
            progress.proposed = int(event.data.get("count", 0))

    def _class_coverage(self, head: str, kind: TargetKind, label: str) -> ClassCoverage:
        """Decide the status of one class Hydra has a head for."""

        return ClassCoverage(label, *self._known_status(head, kind))

    def _known_status(self, head: str, kind: TargetKind) -> tuple[CoverageStatus, str]:
        """Return the status and reason for one known head."""

        if self._kind is None:
            return CoverageStatus.NOT_CHECKED, "the run stopped before looking at the target"
        if kind is not self._kind:
            return CoverageStatus.NOT_APPLICABLE, f"only applies to {kind.value} targets"
        if self._unreachable:
            return CoverageStatus.NOT_CHECKED, "the target could not be reached"
        if kind is TargetKind.SOURCE and self._no_source_files:
            return CoverageStatus.NOT_CHECKED, "no files were found to scan"
        if head in self._heads:
            return self._progress_status(self._heads[head])
        if self._woken:
            return CoverageStatus.NOT_APPLICABLE, "nothing on this target for it to test"
        return CoverageStatus.NOT_CHECKED, "the run stopped before this check"

    def _progress_status(self, progress: _HeadProgress) -> tuple[CoverageStatus, str]:
        """Return the status and reason for a head that was heard from."""

        if not progress.finished:
            return CoverageStatus.NOT_CHECKED, "the check did not finish"
        if progress.malformed_answer and progress.proposed == 0:
            return CoverageStatus.NOT_CHECKED, "the model gave no usable answer"
        reason = f"{progress.proposed} possible finding(s) sent to verification"
        if progress.malformed_answer:
            reason += "; the model's answer was malformed, so some may be missing"
        return CoverageStatus.CHECKED, reason

    def _facts(self) -> list[CoverageFact]:
        """Return the limits, skipped files and refused hosts, in that order."""

        return [
            CoverageFact("Limits reached", self._limits_text()),
            CoverageFact("Files skipped", self._skipped_text()),
            CoverageFact("Hosts refused", ", ".join(sorted(self._refused_hosts)) or "none"),
        ]

    def _limits_text(self) -> str:
        """Describe the limits reached, naming every stage that did not say."""

        if self._finished_stages == len(self._silent_stages):
            return _NOT_REPORTED
        reached = "; ".join(self._limits) or "none"
        if self._silent_stages:
            reached += f" ({', '.join(self._silent_stages)}: {_NOT_REPORTED})"
        return reached

    def _skipped_text(self) -> str:
        """Describe how many files were skipped, if this kind of target has files."""

        if self._skipped_files is not None:
            return str(self._skipped_files)
        if self._kind in (TargetKind.WEB, TargetKind.APK):
            return "not applicable"
        return _NOT_REPORTED
