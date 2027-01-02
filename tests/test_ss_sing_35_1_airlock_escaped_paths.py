"""Adversarial tests for AirlockScrubber escaped-backslash and percent-encoded host paths."""

from __future__ import annotations

import json
import time

import pytest

from smartscript_depot.constitution.kernel import (
    AIRLOCK_PATH_MARKERS,
    AirlockScrubber,
    AirlockViolationError,
    check_airlock,
)

_BS = "\\"
_FS = "/"
_USER_SEG = "Users"
_HOME_SEG = "home"


def _win_path(drive: str, sep: str, user: str, *rest: str, user_seg: str = _USER_SEG) -> str:
    return drive + ":" + sep + user_seg + sep + sep.join((user, *rest))


def _posix_path(root_seg: str, sep: str, user: str, *rest: str) -> str:
    return sep + root_seg + sep + sep.join((user, *rest))


class TestAirlockEscapedAndEncodedPaths:
    @pytest.fixture
    def scrubber(self) -> AirlockScrubber:
        return AirlockScrubber()

    @pytest.mark.parametrize(
        ("drive", "sep", "user_seg"),
        [
            ("C", _BS, _USER_SEG),
            ("c", _BS, "users"),
            ("D", _BS, _USER_SEG),
            ("d", _BS, "users"),
            ("E", _FS, _USER_SEG),
            ("e", _FS, "users"),
            ("C", _BS * 2, _USER_SEG),
            ("D", _BS * 2, "USERS"),
            ("C", _BS + _FS, _USER_SEG),
            ("D", _FS + _BS, _USER_SEG),
            ("C", _BS * 2 + _FS, _USER_SEG),
            ("C", "%5c", _USER_SEG),
            ("C", "%5C", _USER_SEG),
            ("d", "%5c", "users"),
            ("D", "%5C", "Users"),
            ("e", "%2f", "users"),
            ("E", "%2F", _USER_SEG),
        ],
    )
    def test_windows_drive_and_separator_variants_blocked_and_scrubbed(
        self,
        scrubber: AirlockScrubber,
        drive: str,
        sep: str,
        user_seg: str,
    ) -> None:
        raw = _win_path(drive, sep, "alice", "secret.txt", user_seg=user_seg)
        violations = scrubber.find_violations(raw)
        assert violations
        with pytest.raises(AirlockViolationError) as exc_info:
            check_airlock(raw)
        assert exc_info.value.code == "AIRLOCK_VIOLATION"

        scrubbed = scrubber.scrub_text(raw)
        assert "<HOME>" in scrubbed
        assert "alice" not in scrubbed
        assert user_seg not in scrubbed
        assert scrubber.find_violations(scrubbed) == []

    def test_json_escaped_and_nested_json_windows_paths(self, scrubber: AirlockScrubber) -> None:
        raw_c = _win_path("C", _BS, "alice", "config.json")
        raw_d = _win_path("d", _BS, "bob", "keys", "id.pem")
        single = json.dumps({"p": raw_c})
        nested = json.dumps({"outer": json.dumps({"inner": raw_d})})
        triple = json.dumps(nested)

        for payload, user in ((single, "alice"), (nested, "bob"), (triple, "bob")):
            assert scrubber.find_violations(payload)
            with pytest.raises(AirlockViolationError):
                check_airlock(payload)
            scrubbed = scrubber.scrub_text(payload)
            assert "<HOME>" in scrubbed
            assert user not in scrubbed
            assert scrubber.find_violations(scrubbed) == []

        parsed_single = json.loads(scrubber.scrub_text(single))
        assert parsed_single["p"].startswith("<HOME>")
        parsed_nested = json.loads(json.loads(scrubber.scrub_text(nested))["outer"])
        assert parsed_nested["inner"].startswith("<HOME>")

    def test_repr_escaped_windows_paths(self, scrubber: AirlockScrubber) -> None:
        raw_c = _win_path("C", _BS, "charlie", "notes.md")
        raw_e = _win_path("e", _BS, "dana", "dir", "file.log")
        for sample, user in ((repr(raw_c), "charlie"), (repr(raw_e), "dana")):
            assert scrubber.find_violations(sample)
            with pytest.raises(AirlockViolationError):
                check_airlock(sample)
            scrubbed = scrubber.scrub_text(sample)
            assert "<HOME>" in scrubbed
            assert user not in scrubbed
            assert scrubber.find_violations(scrubbed) == []

        nested_repr = repr(json.dumps({"p": raw_c}))
        assert scrubber.find_violations(nested_repr)
        scrubbed_nested = scrubber.scrub_text(nested_repr)
        assert "<HOME>" in scrubbed_nested
        assert "charlie" not in scrubbed_nested
        assert scrubber.find_violations(scrubbed_nested) == []

    def test_mixed_and_percent_encoded_drive_colon(self, scrubber: AirlockScrubber) -> None:
        samples = [
            "C:" + "%5c" + _USER_SEG + _FS + "alice" + _BS + "file.txt",
            "D:" + _BS + _USER_SEG + "%5C" + "bob" + "%5C" + "file.txt",
            "file:" + _FS * 3 + "C%3A" + _FS + _USER_SEG + _FS + "alice" + _FS + "doc.txt",
            "e%3a%5c" + "users" + "%5c" + "erin" + "%5c" + "x.py",
            "C:" + _BS + _FS + _USER_SEG + _FS + _BS + "frank" + _FS + "a.txt",
        ]
        for sample in samples:
            assert scrubber.find_violations(sample), f"Expected violation for {sample!r}"
            with pytest.raises(AirlockViolationError):
                check_airlock(sample)
            scrubbed = scrubber.scrub_text(sample)
            assert "<HOME>" in scrubbed
            assert scrubber.find_violations(scrubbed) == []

    @pytest.mark.parametrize(
        ("root_seg", "sep"),
        [
            (_USER_SEG, _FS),
            (_HOME_SEG, _FS),
            (_USER_SEG, _BS + _FS),
            (_HOME_SEG, _BS + _FS),
            (_USER_SEG, "%2f"),
            (_USER_SEG, "%2F"),
            (_HOME_SEG, "%2f"),
            (_HOME_SEG, "%2F"),
        ],
    )
    def test_posix_and_percent_encoded_home_paths(
        self,
        scrubber: AirlockScrubber,
        root_seg: str,
        sep: str,
    ) -> None:
        raw = _posix_path(root_seg, sep, "alice", "workspace", "app.py")
        assert scrubber.find_violations(raw)
        with pytest.raises(AirlockViolationError):
            check_airlock(raw)
        scrubbed = scrubber.scrub_text(raw)
        assert "<HOME>" in scrubbed
        assert "alice" not in scrubbed
        assert scrubber.find_violations(scrubbed) == []

    def test_non_json_raw_log_with_escaped_paths_and_scheme_boundary(self, scrubber: AirlockScrubber) -> None:
        escaped_win = _win_path("D", _BS * 2, "alice", "cfg.json")
        log_line = 'ERR [2027-01-02] {broken json: "' + escaped_win + '" (errno=2)'
        assert scrubber.find_violations(log_line)
        scrubbed = scrubber.scrub_text(log_line)
        assert scrubbed.startswith('ERR [2027-01-02] {broken json: "<HOME>')
        assert "alice" not in scrubbed
        assert scrubber.find_violations(scrubbed) == []

        scheme_path = "app:" + _FS + _USER_SEG + _FS + "alice" + _FS + "item"
        assert scrubber.find_violations(scheme_path)
        assert scrubber.scrub_text(scheme_path) == "app:<HOME>" + _FS + "item"

    def test_benign_relative_paths_and_strings_pass_cleanly(self, scrubber: AirlockScrubber) -> None:
        benign_inputs = [
            "src/smartscript_depot/constitution/kernel.py",
            "tests/test_ss_sing_35_1_airlock_escaped_paths.py",
            "docs/users_guide.md",
            "docs/home_page/index.html",
            "users/alice/notes.txt",
            "home/bob/readme.md",
            "relative" + _BS + "dir" + _BS + "file.txt",
            "https://example.com/api/v1/items?limit=10",
            "task-123 ask-owner risk-level jev_s1 jev_hosted JEV_API_KEY",
            "100%2f50 and %5c literal without home prefix",
            json.dumps({"path": "relative/sub/file.py", "count": 3}),
        ]
        for text in benign_inputs:
            assert scrubber.find_violations(text) == [], f"False positive for {text!r}"
            assert scrubber.scrub_text(text) == text
            check_airlock(text)

    def test_scrub_value_nested_structures_and_markers_present(self, scrubber: AirlockScrubber) -> None:
        nested = {
            "json_win": json.dumps({"p": _win_path("C", _BS, "alice", "a.txt")}),
            "enc_win": _win_path("D", "%5c", "bob", "b.txt"),
            "enc_posix": _posix_path(_HOME_SEG, "%2F", "carol", "c.txt"),
            "safe": "src/pkg/mod.py",
        }
        assert scrubber.find_violations(nested)
        scrubbed = scrubber.scrub_value(nested)
        assert scrubbed["safe"] == "src/pkg/mod.py"
        for key in ("json_win", "enc_win", "enc_posix"):
            assert "<HOME>" in scrubbed[key]
        assert scrubber.find_violations(scrubbed) == []

        assert any("%5c" in m for m in AIRLOCK_PATH_MARKERS)
        assert any("%2f" in m for m in AIRLOCK_PATH_MARKERS)
        assert any(_BS * 2 in m for m in AIRLOCK_PATH_MARKERS)

    def test_linear_time_on_adversarial_backslash_run(self, scrubber: AirlockScrubber) -> None:
        adversarial = "c:" + (_BS * 50_000) + "not_a_match"
        start = time.monotonic()
        assert scrubber.find_violations(adversarial) == []
        assert scrubber.scrub_text(adversarial) == adversarial
        assert time.monotonic() - start < 2.0
