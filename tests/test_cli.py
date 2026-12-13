"""CLI options, allowlist template fallback, and non-editable path resolution."""

from __future__ import annotations

import pytest

from windanal import __version__, cli, config, export, validate


def test_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_allowlist_prefers_local_and_falls_back_to_example(tmp_path, monkeypatch, caplog):
    cfg = tmp_path / "config"
    cfg.mkdir()
    example = cfg / "allowlist.yaml.example"
    example.write_text("version: 1\n", encoding="utf-8")
    monkeypatch.setattr(config, "PACKAGE_ROOT", tmp_path)

    with caplog.at_level("INFO"):
        assert cli.resolve_default_allowlist() == example
    assert any("allowlist.yaml.example" in r.getMessage() for r in caplog.records)

    local = cfg / "allowlist.yaml"
    local.write_text("version: 1\n", encoding="utf-8")
    assert cli.resolve_default_allowlist() == local


def test_dashboard_data_skipped_when_dashboard_dir_absent(tmp_path, monkeypatch):
    fake_site = tmp_path / "site-packages"
    fake_site.mkdir()
    empty_cwd = tmp_path / "work"
    empty_cwd.mkdir()
    monkeypatch.setattr(config, "PACKAGE_ROOT", fake_site)
    monkeypatch.chdir(empty_cwd)
    assert cli.resolve_default_dashboard_data() is None

    (empty_cwd / "dashboard").mkdir()
    assert cli.resolve_default_dashboard_data() == empty_cwd / "dashboard" / "data"


def test_schema_lookup_falls_back_to_cwd(tmp_path, monkeypatch):
    fake_site = tmp_path / "site-packages"
    fake_site.mkdir()
    repo_root = config.PACKAGE_ROOT
    monkeypatch.setattr(config, "PACKAGE_ROOT", fake_site)
    monkeypatch.setattr(validate, "SCHEMA_DIR", fake_site / "schema")
    monkeypatch.setattr(export, "SCHEMA_PATH", fake_site / "schema" / "dashboard_data.schema.json")
    monkeypatch.chdir(repo_root)

    assert validate._schema_file("collection.schema.json") == repo_root / "schema" / "collection.schema.json"
    assert export._schema_path() == repo_root / "schema" / "dashboard_data.schema.json"

    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    with pytest.raises(FileNotFoundError, match="collection.schema.json"):
        validate._schema_file("collection.schema.json")
    with pytest.raises(FileNotFoundError, match="dashboard_data.schema.json"):
        export._schema_path()
