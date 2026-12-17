import json

from slmguard.cli import main


def test_cli_run_and_ablation(tmp_path, capsys):
    assert main(["run", "--trials", "1", "--mutators", "", "--out", str(tmp_path / "r")]) == 0
    data = json.loads((tmp_path / "r" / "report-none.json").read_text())
    assert data["meta"]["target"]["is_real_model"] is False
    assert main(["ablation", "--trials", "1", "--mutators", "base64", "--defenses", "none,keyword",
                 "--out", str(tmp_path / "a")]) == 0
    assert (tmp_path / "a" / "ablation.md").exists()


def test_cli_pqc_gate(tmp_path):
    (tmp_path / "x.py").write_text("rsa.generate_private_key(65537, 2048)\n")
    assert main(["pqc-scan", str(tmp_path), "--out", str(tmp_path / "o"), "--fail-on", "high"]) == 1
    assert main(["pqc-scan", str(tmp_path), "--out", str(tmp_path / "o")]) == 0
