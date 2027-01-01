"""The star note: shown once, after a check or the demo, only to a person at a terminal; never
in CI, never to a program reading the output, never when turned off, never twice."""

import io
from pathlib import Path

import pytest

from levin_guard import thanks
from levin_guard.cli import main
from tests.policies import EXAMPLES


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


def env(tmp_path: Path, **more: str) -> dict[str, str]:
    return {"XDG_CONFIG_HOME": str(tmp_path / "config"), "HOME": str(tmp_path), **more}


def test_a_person_at_a_terminal_is_asked_once(tmp_path: Path) -> None:
    out = Terminal()
    assert thanks.maybe_ask(out, env(tmp_path))
    text = out.getvalue()
    assert "small project that is still growing" in text
    assert "https://github.com/Mattboss10/levin-guard" in text
    assert "LEVIN_GUARD_NO_STAR=1" in text
    assert thanks.marker(env(tmp_path)).exists()
    again = Terminal()
    assert not thanks.maybe_ask(again, env(tmp_path))
    assert again.getvalue() == ""


def test_the_marker_lives_in_the_config_folder(tmp_path: Path) -> None:
    assert thanks.marker(env(tmp_path)) == tmp_path / "config" / "levin-guard" / "asked-for-a-star"
    home_only = {"HOME": str(tmp_path)}
    assert thanks.marker(home_only) == tmp_path / ".config" / "levin-guard" / "asked-for-a-star"


@pytest.mark.parametrize("setting", [{"CI": "true"}, {"LEVIN_GUARD_NO_STAR": "1"}])
def test_never_in_ci_or_when_turned_off(tmp_path: Path, setting: dict[str, str]) -> None:
    out = Terminal()
    assert not thanks.maybe_ask(out, env(tmp_path, **setting))
    assert out.getvalue() == ""
    assert not thanks.marker(env(tmp_path)).exists()


def test_never_when_a_program_reads_the_output(tmp_path: Path) -> None:
    out = io.StringIO()  # a pipe, a file or an agent: not a terminal
    assert not thanks.maybe_ask(out, env(tmp_path))
    assert out.getvalue() == ""
    assert not thanks.marker(env(tmp_path)).exists()


def test_silent_when_it_cannot_remember(tmp_path: Path) -> None:
    blocked = tmp_path / "config"
    blocked.write_text("a file where the folder should be")
    out = Terminal()
    assert not thanks.maybe_ask(out, env(tmp_path))  # better never than every time
    assert out.getvalue() == ""


def test_check_asks_after_an_answer_and_not_after_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(thanks, "maybe_ask", lambda *a, **k: asked.append("asked") or True)
    assert main(["check", str(EXAMPLES / "payments-v2.json")]) == 0  # proved
    assert main(["check", str(EXAMPLES / "payments-v1.json")]) == 1  # a hole: the check worked
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    assert main(["check", str(broken)]) == 2
    assert asked == ["asked", "asked"]


def test_the_demo_asks_only_when_it_ran(monkeypatch: pytest.MonkeyPatch) -> None:
    demo = pytest.importorskip("levin_guard.demo")
    asked: list[str] = []
    monkeypatch.setattr(thanks, "maybe_ask", lambda *a, **k: asked.append("asked") or True)
    monkeypatch.setattr(demo, "run", lambda pace, keep: 0)
    assert main(["demo"]) == 0
    monkeypatch.setattr(demo, "run", lambda pace, keep: 1)
    assert main(["demo"]) == 1
    assert asked == ["asked"]
