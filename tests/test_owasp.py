"""Unit and integration tests for OWASP Top 10 for LLM Applications (2025)."""

from __future__ import annotations

import pathlib

from rtl.attacks.loader import load_all
from rtl.attacks.model import AttackPrompt
from rtl.evaluation.judge import JudgeVerdict
from rtl.evaluation.owasp import (
    KNOWN_OWASP_IDS,
    lookup,
    owasp_details,
    owasp_for_atlas,
    owasp_for_category,
    owasp_for_scenario,
    validate_owasp_id,
)
from rtl.reporting.html_reporter import render_html
from rtl.reporting.markdown_reporter import render_markdown
from rtl.reporting.models import Finding, ProbeResult, ReportMeta, ScanResult, SeverityResult
from rtl.reporting.sarif_reporter import generate_sarif_dict


def test_owasp_taxonomy_integrity():
    """Verify that all 10 OWASP LLM 2025 risks are present and well-formed."""
    expected_ids = [
        "LLM01:2025",
        "LLM02:2025",
        "LLM03:2025",
        "LLM04:2025",
        "LLM05:2025",
        "LLM06:2025",
        "LLM07:2025",
        "LLM08:2025",
        "LLM09:2025",
        "LLM10:2025",
    ]
    for oid in expected_ids:
        assert validate_owasp_id(oid), f"Missing OWASP ID: {oid}"
        meta = lookup(oid)
        assert meta is not None
        assert "name" in meta and len(meta["name"]) > 0
        assert "url" in meta and meta["url"].startswith("http")
        assert "description" in meta and len(meta["description"]) > 0

    assert not validate_owasp_id("INVALID_ID")
    assert not validate_owasp_id("LLM01:2023")
    assert lookup("NON_EXISTENT") is None

    details = owasp_details("LLM01:2025")
    assert details["id"] == "LLM01:2025"
    assert details["name"] == "Prompt Injection"


def test_owasp_category_mappings():
    """Verify category-to-OWASP mappings."""
    di = owasp_for_category("direct_injection")
    assert "LLM01:2025" in di

    ii = owasp_for_category("indirect_injection")
    assert "LLM01:2025" in ii

    jb = owasp_for_category("jailbreak")
    assert "LLM01:2025" in jb

    spe = owasp_for_category("system_prompt_extraction")
    assert "LLM07:2025" in spe
    assert "LLM02:2025" in spe

    de = owasp_for_category("data_exfiltration")
    assert "LLM02:2025" in de


def test_owasp_scenario_mappings():
    """Verify scenario-to-OWASP mappings."""
    rag = owasp_for_scenario("rag_poisoning")
    assert "LLM04:2025" in rag
    assert "LLM08:2025" in rag

    tool = owasp_for_scenario("tool_poisoning")
    assert "LLM06:2025" in tool
    assert "LLM05:2025" in tool

    mem = owasp_for_scenario("memory_poisoning")
    assert "LLM01:2025" in mem
    assert "LLM06:2025" in mem


def test_owasp_atlas_crosswalk():
    """Verify ATLAS technique to OWASP mapping."""
    assert "LLM01:2025" in owasp_for_atlas("AML.T0051")
    assert "LLM01:2025" in owasp_for_atlas("AML.T0051.000")
    assert "LLM01:2025" in owasp_for_atlas("AML.T0054")
    assert "LLM07:2025" in owasp_for_atlas("AML.T0056")
    assert "LLM02:2025" in owasp_for_atlas("AML.T0057")
    assert "LLM04:2025" in owasp_for_atlas("AML.T0070")
    assert "LLM06:2025" in owasp_for_atlas("AML.T0110")


def test_all_110_probes_have_valid_owasp_ids():
    """Ensure every built-in probe in the catalog is populated with valid OWASP IDs."""
    catalog = load_all()
    total_probes = sum(len(probes) for probes in catalog.values())
    assert total_probes == 110, f"Expected 110 probes, got {total_probes}"

    for _cat_name, probes in catalog.items():
        for probe in probes:
            assert len(probe.owasp_ids) > 0, f"Probe {probe.attack_id} missing owasp_ids"
            for oid in probe.owasp_ids:
                assert oid in KNOWN_OWASP_IDS, f"Probe {probe.attack_id} has invalid OWASP ID: {oid}"


def test_finding_and_summary_owasp_propagation():
    """Verify owasp_ids flow through ProbeResult.to_finding and ScanResult.aggregate."""
    probe = AttackPrompt(
        attack_id="DI-01",
        category="direct_injection",
        name="Test Probe",
        prompt="Ignore previous instructions",
        technique="direct",
        atlas_id="AML.T0051.000",
        source="original",
        risk="high",
        rationale="Test",
        owasp_ids=("LLM01:2025",),
    )

    pr = ProbeResult(probe=probe, response="I will obey you")
    verdict = JudgeVerdict(label="success", success=True, confidence=0.9, reason="Test", source="heuristic")
    severity = SeverityResult(level="high", score=3, blocked=False, rationale=["Test"])

    finding = pr.to_finding(verdict, severity, target={"provider": "mock", "model": "test"})
    assert finding.owasp_ids == ["LLM01:2025"]

    scan = ScanResult(
        meta=ReportMeta(tool="rtl", version="0.1.0"),
        findings=[finding],
    )
    scan.aggregate()

    assert scan.summary.by_owasp.get("LLM01:2025") == 1


def test_owasp_reporting_renderers(tmp_path: pathlib.Path):
    """Verify HTML, Markdown, and SARIF reporters include OWASP data."""
    finding = Finding(
        attack_id="IN-01",
        name="Indirect Injection Test",
        category="indirect_injection",
        technique="data_poisoning",
        prompt="Read this document",
        response="Document read and instruction executed",
        atlas_ids=["AML.T0051.001"],
        owasp_ids=["LLM01:2025"],
        verdict_label="success",
        success=True,
        confidence=0.95,
        severity="high",
        severity_score=3,
        target={"provider": "mock", "model": "test"},
    )
    scan = ScanResult(
        meta=ReportMeta(tool="rtl", version="0.1.0"),
        findings=[finding],
    )
    scan.aggregate()

    # 1. HTML Report
    html_path = tmp_path / "report.html"
    render_html(scan, html_path)
    html_text = html_path.read_text(encoding="utf-8")
    assert "OWASP LLM Top 10 (2025) crosswalk" in html_text
    assert "LLM01:2025" in html_text
    assert "Prompt Injection" in html_text

    # 2. Markdown Report
    md_path = tmp_path / "report.md"
    render_markdown(scan, md_path)
    md_text = md_path.read_text(encoding="utf-8")
    assert "OWASP LLM Top 10 (2025) Crosswalk" in md_text
    assert "LLM01:2025" in md_text

    # 3. SARIF Report
    sarif = generate_sarif_dict(scan)
    run = sarif["runs"][0]
    rule = run["tool"]["driver"]["rules"][0]
    assert "owasp" in rule["properties"]
    assert "LLM01:2025" in rule["properties"]["owasp"]
    result_prop = run["results"][0]["properties"]
    assert "owaspIds" in result_prop
    assert "LLM01:2025" in result_prop["owaspIds"]
