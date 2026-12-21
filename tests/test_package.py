from fedids import package


def test_paths_and_private_key_blocks_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(package, "PROJECT_ROOT", tmp_path)
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "node_1").write_text("x")
    (tmp_path / "notes.md").write_text("never commit a PRIVATE KEY")
    (tmp_path / "leak.txt").write_text("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc\n")  # split so this file is not flagged

    (tmp_path / "fedids" / "data").mkdir(parents=True)
    (tmp_path / "fedids" / "data" / "dataset.py").write_text("code")

    problems = package.check(["keys/node_1", "notes.md", "leak.txt", "fedids/data/dataset.py"])

    assert problems == ["keys/node_1: path must not be submitted", "leak.txt: contains a private key block"]
