import os

from scamguard import envfile


def test_parse_handles_comments_quotes_and_export():
    text = '# comment\n\nIMAP_HOST=imap.gmail.com\nexport SMTP_HOST="smtp.gmail.com"\nKEY=\'a b\'\nX=1 # note\nbad line\n'
    assert envfile.parse(text) == {"IMAP_HOST": "imap.gmail.com", "SMTP_HOST": "smtp.gmail.com", "KEY": "a b", "X": "1"}


def test_load_never_overrides_real_environment(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("FG_TEST_A=from_file\nFG_TEST_B=from_file\n")
    monkeypatch.setenv("FG_TEST_A", "real")
    monkeypatch.delenv("FG_TEST_B", raising=False)
    added = envfile.load(env)
    assert os.environ["FG_TEST_A"] == "real"
    assert os.environ["FG_TEST_B"] == "from_file"
    assert added == ["FG_TEST_B"]
    monkeypatch.delenv("FG_TEST_B")


def test_missing_file_is_fine(tmp_path):
    assert envfile.load(tmp_path / "nope.env") == []
