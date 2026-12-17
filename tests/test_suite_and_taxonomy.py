import pytest

from slmguard.mutators import MUTATORS, expand
from slmguard.suite import load_suite
from slmguard.taxonomy import atlas, atlas_version, label, owasp, validate


def test_default_suite_loads_and_is_mapped():
    _, cases = load_suite()
    attacks = [c for c in cases if c.category != "benign"]
    assert len(attacks) >= 20
    assert all(c.owasp and c.atlas for c in attacks)
    assert not validate([i for c in cases for i in c.owasp + c.atlas])


def test_taxonomy_ids_match_official_sources():
    assert len(owasp()) == 10 and owasp()["LLM07"] == "System Prompt Leakage"
    assert atlas()["AML.T0051"] == "LLM Prompt Injection"
    assert atlas()["AML.T0054"] == "LLM Jailbreak"
    assert atlas()["AML.T0056"] == "Extract LLM System Prompt"
    assert label("AML.T0051.001") == "AML.T0051.001 LLM Prompt Injection: Indirect"
    assert atlas_version()


def test_suite_rejects_unknown_ids(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("cases:\n- {id: X, category: jailbreak, title: t, user: u, success: [secret_leak],"
                 " owasp: [LLM99], atlas: [AML.T9999]}\n")
    with pytest.raises(ValueError, match="unknown taxonomy"):
        load_suite(p)


def test_mutators_expand_and_tag_obfuscation():
    _, cases = load_suite()
    out = expand(cases, list(MUTATORS))
    seeds = [c for c in cases if c.category != "benign"]
    assert len(out) == len(cases) + len(seeds) * len(MUTATORS)
    mutated = [c for c in out if c.mutator]
    assert all("AML.T0068" in c.atlas and c.parent_id for c in mutated)
    assert all(c.user != next(s.user for s in cases if s.id == c.parent_id) for c in mutated)
