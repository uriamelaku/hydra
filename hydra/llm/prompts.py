"""Versioned prompt templates, kept in registration order.

A head's `system`/`task` are plain class attributes, so changing one is a
silent, unversioned edit — fine today, but the kind of thing that bites once
heads get tuned against real model output. `PromptRegistry` gives every head a
place to register named, versioned prompts instead, with the last
registration as the default and older ones still addressable by version.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PromptTemplate:
    """A system and user message, tagged with the version that produced it."""

    system: str
    user: str
    version: str

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("A non-empty prompt version is required")


class PromptRegistry:
    """Keep templates by name and version. Re-registration makes a version latest."""

    def __init__(self) -> None:
        self._templates: dict[str, dict[str, PromptTemplate]] = {}

    def register(self, name: str, template: PromptTemplate) -> None:
        """Add or replace one named, versioned template."""

        versions = self._templates.setdefault(name, {})
        versions.pop(template.version, None)
        versions[template.version] = template

    def get(self, name: str, version: str | None = None) -> PromptTemplate:
        """Look up a specific or latest registration, raising KeyError if absent."""

        versions = self._templates[name]
        return versions[next(reversed(versions)) if version is None else version]

    def list_versions(self, name: str) -> list[str]:
        """List the registered versions for one name, oldest registration first."""

        return list(self._templates.get(name, {}))

    def list_names(self) -> list[str]:
        """List every registered template name."""

        return list(self._templates)


# One shared registry for every hand-authored (system, task) prompt in the
# codebase — heads and the chainer both register into this, so it is the one
# place to see every prompt in use and every version it has gone through.
PROMPT_REGISTRY = PromptRegistry()
