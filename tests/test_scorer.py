import re
from pathlib import Path

import pytest

from risk_engine.scorer import RiskBand, VendorRiskScorer

GOOD = {
    "security": {"mfa_enforced": True, "pen_tested": True, "vuln_sla_days": 14,
                 "siem_deployed": True, "zero_trust_arch": True},
    "privacy": {"ndpa_compliant": True, "dpa_appointed": True,
                "cross_border_transfers": False, "data_minimization": True},
    "resilience": {"rto_hours": 4, "rpo_hours": 1, "dr_tested": True},
    "compliance": {k: True for k in (
        "iso27001", "soc2_type2", "gdpr_adequate", "pci_dss",
        "hipaa_compliant", "fedramp_authorized", "supply_chain_assessed")},
    "financial": {"years_operating": 10, "public_company": True,
                  "public_breach_history": False},
}


@pytest.fixture
def scorer():
    return VendorRiskScorer()


@pytest.mark.parametrize("score,band", [
    (100.0, RiskBand.LOW),
    (75.0, RiskBand.LOW),
    (74.99, RiskBand.MEDIUM),
    (50.0, RiskBand.MEDIUM),
    (49.99, RiskBand.HIGH),
    (22.96, RiskBand.HIGH),
    (0.0, RiskBand.HIGH),
])
def test_classify_boundaries(scorer, score, band):
    assert scorer._classify(score) is band


def test_perfect_vendor_is_low_risk(scorer):
    r = scorer.score("good-vendor", GOOD)
    assert r["composite_score"] == 100.0
    assert r["risk_band"] == "LOW"
    assert all(not f for f in r["failures"].values())


def test_empty_assessment_is_high_risk_not_unknown_band(scorer):
    r = scorer.score("empty-vendor", {})
    assert r["risk_band"] == "HIGH"
    assert r["composite_score"] < 50


def test_missing_values_fail_closed(scorer):
    r = scorer.score("v", {})
    assert "mfa_enforced" in r["failures"]["security"]
    assert "vuln_sla_met" in r["failures"]["security"]
    assert "rto_acceptable" in r["failures"]["resilience"]
    assert "no_cross_border" in r["failures"]["privacy"]


def test_critical_failure_caps_dimension_score(scorer):
    payload = {**GOOD, "security": {**GOOD["security"], "mfa_enforced": False}}
    r = scorer.score("v", payload)
    assert r["dimension_scores"]["security"] <= 20.0
    assert r["failures"]["security"] == ["mfa_enforced"]


def test_noncritical_failure_only_reduces_score(scorer):
    payload = {**GOOD, "security": {**GOOD["security"], "siem_deployed": False}}
    r = scorer.score("v", payload)
    assert r["dimension_scores"]["security"] == 90.0


def test_vuln_sla_and_recovery_thresholds(scorer):
    ok = scorer.score("v", {**GOOD, "security": {**GOOD["security"], "vuln_sla_days": 30}})
    bad = scorer.score("v", {**GOOD, "security": {**GOOD["security"], "vuln_sla_days": 31}})
    assert "vuln_sla_met" not in ok["failures"]["security"]
    assert "vuln_sla_met" in bad["failures"]["security"]
    slow = scorer.score("v", {**GOOD, "resilience": {**GOOD["resilience"], "rto_hours": 9, "rpo_hours": 5}})
    assert slow["failures"]["resilience"] == ["rto_acceptable", "rpo_acceptable"]


def test_breach_history_is_flagged(scorer):
    payload = {**GOOD, "financial": {**GOOD["financial"], "public_breach_history": True}}
    r = scorer.score("v", payload)
    assert r["failures"]["financial"] == ["no_public_breach"]
    assert r["risk_band"] in {"LOW", "MEDIUM"}


def test_every_band_exists_in_database_enum():
    schema = (Path(__file__).parent.parent / "db" / "schema.sql").read_text()
    m = re.search(r"CREATE TYPE risk_band AS ENUM \(([^)]*)\)", schema)
    db_bands = set(re.findall(r"'(\w+)'", m.group(1)))
    assert {b.value for b in RiskBand} <= db_bands
