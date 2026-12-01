import asyncio

from http_auditor_ultra import menu


def test_banner_and_menu_shape():
    assert "HTTP AUDITOR ULTRA" in menu.BANNER or menu.BANNER.strip()
    keys = [k for k, _ in menu.MENU]
    assert keys == ["1", "2", "3", "4", "5", "6", "7", "0"]
    assert set(menu._PRESETS) == {"1", "2", "3", "4", "5", "6"}


def test_menu_exits_cleanly_on_eof(monkeypatch):
    def boom(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", boom)
    assert asyncio.run(menu.run_menu(None)) == 0


def test_menu_exit_option(monkeypatch, capsys):
    answers = iter(["0"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    assert asyncio.run(menu.run_menu(None)) == 0
    assert "Bye." in capsys.readouterr().out
