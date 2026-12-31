"""Reporting: turn verified findings into a shareable HTML report or a SARIF log."""

from hydra.report.builder import build_report
from hydra.report.sarif import build_sarif

__all__ = ["build_report", "build_sarif"]
