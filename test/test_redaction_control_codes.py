"""The credential plan reads past terminal control codes.

A control code is not text a reader sees, so the plan scans a text with its control
codes taken out as well as the text as written, once for each kind of reader: a
terminal, a renderer that knows only the marked seven-bit codes, and a page. A value
found that way is replaced together with the codes inside it; the codes around it and
every other byte stay as written.
"""

from __future__ import annotations

import random
import sys

import pytest
from redaction_structured_cases import B64, OPENSSH_END, PEM_BEGIN, PEM_END, session_token
from regex_structure_helpers import unbounded_repeat_bodies

from kiro_crew import terminal_safe
from kiro_crew.security import StreamRedactor, redact
from kiro_crew.security import redaction as redaction_module
from kiro_crew.security import refuses
from kiro_crew.security.redaction import (
    REDACTED_CREDENTIAL_TAG,
    redact_credentials,
    redact_credentials_with_records,
)
from kiro_crew.security.redaction_structured import compat
from kiro_crew.testing.synthetic_credentials import (
    SAMPLE_AWS_SECRET,
    SAMPLE_SLACK_BOT_TOKEN,
    github_classic,
    synth,
)

ESC = "\x1b"
ST = ESC + "\\"
TAG = REDACTED_CREDENTIAL_TAG
GITHUB = github_classic()
KEY_ID = "AKIA" + synth(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 3)

#: Control characters a scan reads past, each on its own.
CONTROL_CHARACTERS = {
    "start-of-heading": "\x01",
    "bell": "\x07",
    "backspace": "\x08",
    "vertical-tab": "\x0b",
    "form-feed": "\x0c",
    "shift-out": "\x0e",
    "escape": ESC,
    "unit-separator": "\x1f",
    "delete": "\x7f",
    "c1-low": "\x80",
    "c1-csi": "\x9b",
    "c1-string-terminator": "\x9c",
    "c1-osc": "\x9d",
}

#: Whole control codes as a terminal takes them.
TERMINAL_CODES = {
    "csi-colour": ESC + "[31m",
    "csi-reset": ESC + "[0m",
    "csi-no-parameter": ESC + "[m",
    "csi-256-colour": ESC + "[38;5;196m",
    "csi-truecolour": ESC + "[38;2;255;0;0m",
    "csi-erase-line": ESC + "[K",
    "csi-cursor": ESC + "[10;20H",
    "csi-private-mode": ESC + "[?25l",
    "csi-bracketed-paste": ESC + "[200~",
    "csi-intermediate": ESC + "[1 q",
    "csi-eight-bit": "\x9b31m",
    "csi-holding-a-control": ESC + "[3\x071m",
    "csi-after-a-control-in-the-escape": ESC + "\x01[31m",
    "csi-parameter-after-intermediate": ESC + "[ 1~",
    "csi-cancelled": ESC + "[3\x18",
    "osc-through-bel": ESC + "]0;build host\x07",
    "osc-through-st": ESC + "]8;;https://example.com/a" + ST,
    "osc-eight-bit": "\x9d0;t\x9c",
    "osc-eight-bit-terminator": ESC + "]0;t\x9c",
    "osc-cancelled": ESC + "]0;t\x18",
    "osc-holding-a-control": ESC + "]0;a\x05b\x07",
    "osc-after-a-control-in-the-escape": ESC + "\x7f]0;t\x07",
    "dcs": ESC + "Pq#0;2;0;0;0" + ST,
    "dcs-holding-a-bell": ESC + "Pq\x07more" + ST,
    "dcs-after-a-control-in-the-escape": ESC + "\x01Pqz" + ST,
    "sos": ESC + "Xnote" + ST,
    "pm": ESC + "^note" + ST,
    "apc": ESC + "_Gf=24;x" + ST,
    "apc-eight-bit": "\x9fx\x9c",
    "apc-holding-a-control": ESC + "_a\x05b" + ST,
    "charset": ESC + "(B",
    "save-cursor": ESC + "7",
    "keypad": ESC + "=",
    "reverse-index": ESC + "M",
}

#: Text with control codes and no credential, as tools and terminals write it.
PLAIN_TEXTS = {
    "git-log": f"{ESC}[33mcommit 79c1b60c7a286fa9f796cd1ea2aa75319ced2277{ESC}[m (HEAD)\n",
    "ls": f"{ESC}[0m{ESC}[01;34msrc{ESC}[0m  {ESC}[01;32mrun.sh{ESC}[0m  README.md\n",
    "test-run": f"test_x.py::test_a {ESC}[32mPASSED{ESC}[0m{ESC}[32m [ 50%]{ESC}[0m\n",
    "grep": f"{ESC}[35m{ESC}[Ksrc/app.py{ESC}[m{ESC}[K:def {ESC}[01;31m{ESC}[Kmain{ESC}[m{ESC}[K():\n",
    "diff": f"{ESC}[36m@@ -1,3 +1,3 @@{ESC}[m\n{ESC}[31m-old = 1{ESC}[m\n{ESC}[32m+new = 2{ESC}[m\n",
    "progress": "Downloading 10%\rDownloading 55%\rDownloading 100%\ndone\n",
    "spinner": "|\b/\b-\b\\\b|\bdone\n",
    "manual-page": "N\bNA\bAM\bME\bE\n       ls - list directory contents\n",
    "title-and-link": f"{ESC}]0;user@host: ~/project\x07$ ls\n{ESC}]8;;https://example.com/docs{ST}docs\n",
    "hex-dump": "".join(f"{ESC}[34m{i:02x}{(i * 7) % 256:02x}{ESC}[0m" for i in range(64)) + "\n",
    "stored-note": "note: \x9d my deploy runbook lives here \x9c see also",
    "crlf-prose": "first line\r\nsecond line\r\nthird line\r\n",
    "wide-encoded": "plain words".encode("utf-16-le").decode("latin-1"),
}


_PROSE = "the build host deploy plan review meeting notes server queue cache worker retry "

#: A value in a stream of prose, with the colour codes a tool prints around and inside it.
STREAMED = {
    "codes-around": f"{_PROSE}key {ESC}[31m{GITHUB}{ESC}[0m {_PROSE}{_PROSE}",
    "code-inside": f"{_PROSE}key {GITHUB[:14]}{ESC}[31m{GITHUB[14:]} {_PROSE}{_PROSE}",
    "codes-around-and-inside": (
        f"{_PROSE}key {ESC}[1m{GITHUB[:20]}{ESC}[31m{GITHUB[20:]}{ESC}[0m {_PROSE}{_PROSE}"
    ),
    "control-character-inside": f"{_PROSE}key {GITHUB[:20]}\x07{GITHUB[20:]} {_PROSE}{_PROSE}",
    # Control characters ``str.isspace`` accepts, and ones outside ASCII.
    "vertical-tab-inside": f"{_PROSE}key {GITHUB[:20]}\x0b{GITHUB[20:]} {_PROSE}{_PROSE}",
    "unit-separator-inside": f"{_PROSE}key {GITHUB[:20]}\x1f{GITHUB[20:]} {_PROSE}{_PROSE}",
    "next-line-inside": f"{_PROSE}key {GITHUB[:20]}\x85{GITHUB[20:]} {_PROSE}{_PROSE}",
    "eight-bit-code-inside": f"{_PROSE}key {GITHUB[:20]}\x9b31m{GITHUB[20:]} {_PROSE}{_PROSE}",
    # Codes that hold a blank.
    "title-inside": f"{_PROSE}key {GITHUB[:20]}{ESC}]0;build host\x07{GITHUB[20:]} {_PROSE}{_PROSE}",
    "cursor-style-inside": f"{_PROSE}key {GITHUB[:20]}{ESC}[1 q{GITHUB[20:]} {_PROSE}{_PROSE}",
}


def _inside(code: str, at: int, token: str = GITHUB) -> str:
    return token[:at] + code + token[at:]


def _text(token: str) -> str:
    return f"token {token} done"


def _redacted(text: str) -> str:
    return redact_credentials(text)[0]


def _fed(chunks: list[str]) -> str:
    stream = StreamRedactor()
    return "".join(stream.feed(chunk) for chunk in chunks) + stream.flush()


def _shows(out: str, value: str) -> bool:
    """Whether any 8-character piece of *value* is in *out*."""
    return any(value[k : k + 8] in out for k in range(len(value) - 7))


@pytest.mark.parametrize("at", [4, 20], ids=["after-prefix", "mid-value"])
@pytest.mark.parametrize("char", CONTROL_CHARACTERS.values(), ids=CONTROL_CHARACTERS.keys())
def test_a_control_character_is_read_past(char: str, at: int) -> None:
    assert _redacted(_text(_inside(char, at))) == _text(TAG)


@pytest.mark.parametrize("at", [4, 20], ids=["after-prefix", "mid-value"])
@pytest.mark.parametrize("code", TERMINAL_CODES.values(), ids=TERMINAL_CODES.keys())
def test_a_whole_terminal_code_is_read_past(code: str, at: int) -> None:
    out, warnings = redact_credentials(_text(_inside(code, at)))
    assert warnings
    # The value goes with the code inside it, the code's printable characters included.
    assert out == _text(TAG)


def test_a_struck_out_character_is_read_past() -> None:
    assert _redacted(_text(_inside("x\b", 20))) == _text(TAG)


@pytest.mark.parametrize(
    "struck",
    ["".join(c + "\b" + c for c in GITHUB), "".join("_\b" + c for c in GITHUB)],
    ids=["bold", "underline"],
)
def test_a_value_printed_by_overstrike_goes_with_its_struck_out_copies(struck: str) -> None:
    # The copy struck out before the first character read belongs to the value too.
    assert _redacted(_text(struck)) == _text(TAG)
    assert _redacted(f"N\bNA\bAM\bME\bE {struck} done") == f"N\bNA\bAM\bME\bE {TAG} done"


@pytest.mark.parametrize(
    "code",
    [ESC + "[31m", ESC + "]0;t\x07", ESC + "(B"],
    ids=["csi", "osc", "charset"],
)
def test_an_escape_with_no_marked_shape_is_dropped_alone_beside_a_marked_code(code: str) -> None:
    # The renderer's reading: the marked code goes whole, and the other escape character
    # goes alone, the character after it kept.
    assert GITHUB[6].isalpha()
    token = GITHUB[:6] + ESC + GITHUB[6:20] + code + GITHUB[20:]
    assert _redacted(_text(token)) == _text(TAG)


def test_the_printable_characters_after_an_escape_are_read_as_text_too() -> None:
    # The page's reading: only the control character goes. Here the two characters after
    # the escape have the shape of an escape's intermediate and final characters, and
    # they belong to the value.
    at = SAMPLE_AWS_SECRET.index("/")
    assert SAMPLE_AWS_SECRET[at + 1].isalnum()
    text = f"aws_secret_access_key = {_inside(ESC, at, SAMPLE_AWS_SECRET)} end"
    assert _redacted(text) == f"aws_secret_access_key = {TAG} end"


@pytest.mark.parametrize(
    "code", [ESC + "[31m", "\x9b31m", ESC + "]0;t\x07"], ids=["csi", "c1", "osc"]
)
def test_other_credentials_are_read_the_same_way(code: str) -> None:
    slack = _inside(code, len(SAMPLE_SLACK_BOT_TOKEN) // 2, SAMPLE_SLACK_BOT_TOKEN)
    assert _redacted(f"bot token {slack} for the channel") == f"bot token {TAG} for the channel"
    secret = _inside(code, 20, SAMPLE_AWS_SECRET)
    # A key ID is an identifier and stays as written; the secret paired with it goes.
    key_id = _inside(code, 4, KEY_ID)
    assert _redacted(f"keys: {key_id} {secret} done") == f"keys: {key_id} {TAG} done"


def test_codes_around_a_value_are_left_as_written() -> None:
    wrapped = f"{ESC}[01;31m{ESC}[K{GITHUB}{ESC}[m{ESC}[K"
    assert _redacted(_text(wrapped)) == _text(f"{ESC}[01;31m{ESC}[K{TAG}{ESC}[m{ESC}[K")
    # A highlight that ends inside the value: the codes before it stay, the ones inside go.
    highlighted = f"{ESC}[01;31m{ESC}[K{GITHUB[:4]}{ESC}[m{ESC}[K{GITHUB[4:]}"
    assert _redacted(_text(highlighted)) == _text(f"{ESC}[01;31m{ESC}[K{TAG}")
    link = f"{ESC}]8;;https://example.com/a{ST}{GITHUB}{ESC}]8;;{ST}"
    assert _redacted(_text(link)) == _text(f"{ESC}]8;;https://example.com/a{ST}{TAG}{ESC}]8;;{ST}")


def test_spans_and_records_line_up_with_the_text_as_written() -> None:
    inside = _inside(ESC + "[31m", 10)
    text = f"a {inside} b {GITHUB} c\x07"
    clean, _warnings, records = redact_credentials_with_records(text)
    assert clean == f"a {TAG} b {TAG} c\x07"
    assert [record.value for record in records] == [inside, GITHUB]


def test_a_value_is_replaced_once_however_many_readings_find_it() -> None:
    out, warnings = redact_credentials(_text(_inside("\x01", 10)))
    assert out == _text(TAG)
    assert len(warnings) == 1


@pytest.mark.parametrize("text", PLAIN_TEXTS.values(), ids=PLAIN_TEXTS.keys())
def test_text_without_a_credential_keeps_its_bytes(text: str) -> None:
    assert redact_credentials(text) == (text, [])
    assert redact(text) == text
    assert not refuses(text, redact)


def test_a_gate_refuses_a_value_whatever_control_codes_it_holds() -> None:
    assert refuses(_text(GITHUB), redact)
    assert refuses(_text(_inside(ESC + "[31m", 10)), redact)
    assert not refuses(_text(f"{ESC}[31mplain words{ESC}[0m"), redact)


def test_a_text_without_a_control_character_gets_no_control_reading(monkeypatch) -> None:
    from kiro_crew.security.redaction_structured import compat

    plans: list[str] = []
    real = compat.credential_plan

    def counting(text, *args, **kwargs):
        plans.append(text)
        return real(text, *args, **kwargs)

    monkeypatch.setattr(compat, "credential_plan", counting)
    redaction_module.redact_credentials("plain words on\ttwo lines\r\nwith no code in them")
    assert len(plans) == 1
    del plans[:]
    # Coloured text reads the same to the terminal and to the renderer: one more plan for
    # them, and one for the page.
    redaction_module.redact_credentials(PLAIN_TEXTS["test-run"])
    assert len(plans) == 3


def test_the_cheap_checks_answer_as_the_patterns_they_stand_for() -> None:
    # ``holds_control`` is ``CONTROL_RE`` and ``reads_as_written`` is "nothing the scrub
    # could remove", for every character, beside ASCII and beside a character outside it.
    for point in range(sys.maxunicode + 1):
        char = chr(point)
        control = terminal_safe.CONTROL_RE.match(char) is not None
        removable = terminal_safe.strip_control_characters(char) != char or (
            terminal_safe._is_invisible(char)
        )
        if not (control or removable or point < 0x3000):
            continue
        for text in ("a" + char + "b", "\u5bc6" + char + "b"):
            assert terminal_safe.holds_control(text) is control, hex(point)
            assert terminal_safe.reads_as_written(text) is not removable, hex(point)
    assert terminal_safe.reads_as_written("") and not terminal_safe.holds_control("")


def test_text_a_renderer_joins_after_the_scan_is_scanned_again() -> None:
    # A line renderer drops a carriage return, which the scan reads as content.
    from kiro_crew.cli_chat_spec_hooks import _owned_text

    joined = _owned_text(f"agent {GITHUB[:20]}\r{GITHUB[20:]} is ready")
    assert joined == f"agent {TAG} is ready"
    assert _owned_text("agent build-host is ready") == "agent build-host is ready"


@pytest.mark.parametrize("name", ["TERMINAL_CODE_RE", "MARKED_CODE_RE", "CONTROL_RUN_RE"])
def test_no_repeat_sits_inside_another_in_a_code_pattern(name: str) -> None:
    # A repeat inside a repeat is the shape that reads one stretch many times.
    pattern = getattr(terminal_safe, name).pattern
    for body in unbounded_repeat_bodies(pattern):
        assert unbounded_repeat_bodies(body) == [], body


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("A" + ESC + "[31mB", "AB"),
        ("A" + ESC + "[3\x181mB", "A1mB"),
        ("A" + ESC + "[ 1~B", "AB"),
        ("A" + ESC + "[3\x071mB", "AB"),
        ("A" + ESC + "\x07[31mB", "AB"),
        ("A" + ESC + "\x7f]0;t\x07B", "AB"),
        ("A" + ESC + "\x01Pqz" + ST + "B", "AB"),
        ("A" + ESC + "\x01 ]B", "AB"),
        ("A" + ESC + "]0;title\x07B", "AB"),
        ("A" + ESC + "]0;a\x05b" + ST + "B", "AB"),
        ("A" + ESC + "Pq\x07more" + ST + "B", "AB"),
        ("A" + ESC + "Pq\x18B", "AB"),
        ("A\x9b31mB", "AB"),
        ("A" + ESC + "(BB", "AB"),
        ("A" + ESC + "7B", "AB"),
        ("A\x01B", "AB"),
        ("Ax\bB", "AB"),
    ],
    ids=[
        "csi",
        "csi-cancelled",
        "csi-parameter-after-intermediate",
        "csi-holding-a-control",
        "csi-after-a-control-in-the-escape",
        "osc-after-a-control-in-the-escape",
        "dcs-after-a-control-in-the-escape",
        "escape-with-an-intermediate-after-a-control",
        "osc-through-bel",
        "osc-holding-a-control",
        "dcs-holding-a-bell",
        "dcs-cancelled",
        "csi-eight-bit",
        "charset",
        "save-cursor",
        "control-character",
        "struck-out-character",
    ],
)
def test_the_terminal_reading_takes_a_code_as_a_terminal_parser_does(text: str, shown: str) -> None:
    assert terminal_safe.TERMINAL_CODE_RE.sub("", text) == shown


def test_only_the_character_before_a_backspace_is_struck_out() -> None:
    # No cursor is moved: a second backspace strikes out nothing.
    assert terminal_safe.TERMINAL_CODE_RE.sub("", "ab\b\bc") == "ac"
    assert terminal_safe.TERMINAL_CODE_RE.sub("", "line\n\bc") == "line\nc"
    # A blank or a character outside ASCII is not struck out: a stream ends a word there.
    assert terminal_safe.TERMINAL_CODE_RE.sub("", "a \bc") == "a c"
    assert terminal_safe.TERMINAL_CODE_RE.sub("", "a\u00e9\bc") == "a\u00e9c"
    assert terminal_safe.TERMINAL_CODE_RE.sub("", "a\u5bc6\bc") == "a\u5bc6c"


@pytest.mark.parametrize("struck", [" ", "\u3000", "\u5bc6"], ids=["blank", "wide-blank", "cjk"])
def test_a_stream_and_the_whole_text_read_a_struck_out_word_end_alike(struck: str) -> None:
    # Where a stream ends a word, the whole text reads no further either.
    text = f"{_PROSE}key {GITHUB[:20]}{struck}\b{GITHUB[20:]} {_PROSE}"
    assert redact(text) == text
    for cut in range(len(text) + 1):
        assert _fed([text[:cut], text[cut:]]) == text, f"split at {cut}"


@pytest.mark.parametrize(
    ("text", "terminal", "marked"),
    [
        (ESC + "]0;a title with no end", "", "]0;a title with no end"),
        ("\x9d a note with no end", "", " a note with no end"),
        (ESC + "P a string with no end", "", "P a string with no end"),
        (ESC + "[38;5;", "", "[38;5;"),
        (ESC + "]0;a title\nthe next line", "\nthe next line", "]0;a title\nthe next line"),
    ],
    ids=["osc", "osc-eight-bit", "dcs", "csi", "osc-ended-by-a-newline"],
)
def test_a_code_with_no_end_runs_on_for_a_terminal_and_loses_its_introducer_otherwise(
    text: str, terminal: str, marked: str
) -> None:
    # A terminal's parser stays in a code until something ends it, and a content
    # character does; the other readers know only complete codes.
    assert terminal_safe.TERMINAL_CODE_RE.sub("", text) == terminal
    assert terminal_safe.MARKED_CODE_RE.sub("", text) == marked
    assert terminal_safe.CONTROL_RUN_RE.sub("", text) == text.replace(ESC, "").replace("\x9d", "")


def test_only_a_struck_out_copy_before_a_value_goes_with_it() -> None:
    # A backspace with nothing to strike out, or after a control character, is a code
    # beside the value like any other.
    assert _redacted(f"key\n\b{GITHUB} done") == f"key\n\b{TAG} done"
    assert _redacted(f"key \x07\b{GITHUB} done") == f"key \x07\b{TAG} done"
    # The character before the backspace ends a code: the code stays whole.
    assert _redacted(f"key {ESC}[3m\b{GITHUB} done") == f"key {ESC}[3m\b{TAG} done"
    assert _redacted(f"key {ESC}B\b{GITHUB} done") == f"key {ESC}B\b{TAG} done"
    # A backspace sent inside an escape belongs to the escape.
    assert _redacted(f"key {ESC}\b{GITHUB} done") == f"key {ESC}\b{TAG} done"
    # Only the copy directly before the value: one another code separates from it stays.
    copy = GITHUB[0] + "\b"
    assert _redacted(f"key {copy}\x07{GITHUB} done") == f"key {copy}\x07{TAG} done"
    assert _redacted(f"key {copy}{ESC}[1m{GITHUB} done") == f"key {copy}{ESC}[1m{TAG} done"


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("A" + ESC + "[\u00e9B", "A\u00e9B"),
        ("A" + ESC + "[1\u00e9B", "A\u00e9B"),
        ("A" + ESC + "\u00e9B", "A\u00e9B"),
        ("A\x9b\u00ffB", "A\u00ffB"),
        ("A" + ESC + "]0;caf\u00e9\x07B", "AB"),
    ],
    ids=["csi", "csi-after-a-parameter", "escape", "csi-eight-bit", "string-payload"],
)
def test_a_character_outside_ascii_ends_a_code_and_is_text(text: str, shown: str) -> None:
    # Only ASCII characters make up a CSI sequence or an escape; a string's payload is
    # whatever its terminator ends.
    assert terminal_safe.TERMINAL_CODE_RE.sub("", text) == shown
    assert _parser_shows(text) == shown


@pytest.mark.parametrize("text", STREAMED.values(), ids=STREAMED.keys())
def test_a_stream_reads_a_value_the_same_wherever_its_chunks_end(text: str) -> None:
    assert not _shows(redact(text), GITHUB)
    for cut in range(len(text) + 1):
        assert not _shows(_fed([text[:cut], text[cut:]]), GITHUB), f"split at {cut}"


@pytest.mark.parametrize("text", PLAIN_TEXTS.values(), ids=PLAIN_TEXTS.keys())
def test_a_stream_sends_text_without_a_credential_as_written(text: str) -> None:
    for cut in range(len(text) + 1):
        assert _fed([text[:cut], text[cut:]]) == text, f"split at {cut}"


def test_a_stream_word_runs_through_what_the_scan_reads_past() -> None:
    # A stream commits up to the start of its last word, so a word must not end where
    # the scan reads on: at a control character it reads past, or inside a control code.
    for char in ("\x07", "\x0b", "\x0c", "\x1c", "\x1f", "\x7f", "\x85", "\x9b"):
        assert not compat.ends_word(char), repr(char)
    for char in (" ", "\t", "\n", "\r"):
        assert compat.ends_word(char), repr(char)
    word = f"gh{ESC}]0;build host\x07p_{ESC}[1 qx"
    assert compat.word_start(f"ab {word}", len(word) + 3) == 3
    # A code still open where the buffer ends may close in the next chunk.
    assert compat.word_start(f"ab gh{ESC}]0;build ho", 18) == 3
    # A blank after a code ends a word, and so does one on a line the code is not on.
    assert compat.word_start(f"ab {ESC}]0;t\x07 cd", 12) == 10
    assert compat.word_start(f"ab gh{ESC}]0;build\nho st", 20) == 18


def test_a_stream_reads_a_value_paired_with_the_end_of_a_dropped_line() -> None:
    # A value past the stream's bound is dropped with the rest of its line, which ends
    # in a scheme; the scheme's value comes after a run longer than the raw look-behind,
    # so only the look-behind the stream keeps as the whole text is read still holds the
    # scheme. Every reader reads the window after that one too.
    value = session_token(64)
    coloured = value[:32] + ESC + "[31m" + value[32:]
    text = "X-Api-Key: " + synth(5600) + " Authorization: Basic" + " " * 1500 + "\n"
    text += coloured + "\n" + "plain words " * 100 + "\n"
    assert not _shows(redact(text), value)
    for size in (4500, 900, 64):
        chunks = [text[i : i + size] for i in range(0, len(text), size)]
        assert not _shows(_fed(chunks), value), size


def test_a_window_is_read_after_the_look_behind_a_stream_kept() -> None:
    value = session_token(64)
    window = value[:32] + ESC + "[31m" + value[32:] + "\n"
    kept = "Authorization: Basic" + " " * 64 + "\n"
    with compat.look_behind(" " * 1024 + "\n", window, 0, "", kept):
        assert _redacted(window) == TAG + "\n"
    # The only control character is in that look-behind.
    kept = "Authori\x07zation: Basic" + " " * 64 + "\n"
    with compat.look_behind(" " * 1024 + "\n", value + "\n", 0, "", kept):
        assert _redacted(value + "\n") == TAG + "\n"


@pytest.mark.parametrize("mark", ["\x07", "\u200b"], ids=["control", "ignorable"])
def test_a_reading_resumes_the_private_key_scan_where_the_stream_left_it(mark: str) -> None:
    # The window starts with the end of a private-key block the stream has sent, which
    # holds the BEGIN line of another key type. The look-behind is one character every
    # reading but the raw one reads past, so nothing of it is left in them; their scan
    # still starts after that block, as the raw one's does.
    body = [synth(64, B64, seed) for seed in range(10, 14)]
    sent = f"{body[0]}\n{PEM_BEGIN}\n{body[1]}\n{OPENSSH_END}\n"
    window = sent + f"plain words after the key{mark} and more plain words\n"
    with compat.look_behind(mark, window, len(sent)):
        assert _redacted(window) == window
    # A later block only those readings read whole, holding that type's END line.
    begin, end = PEM_BEGIN.replace("RSA", "EC"), PEM_END.replace("RSA", "EC")
    begin = begin[:16] + mark + begin[16:]
    window = f"{sent}between the keys\n{begin}\n{body[2]}\n{PEM_END}\n{body[3]}\n{end}\nplain\n"
    with compat.look_behind(mark, window, len(sent)):
        assert _redacted(window) == f"{sent}between the keys\n{begin}\n{TAG}\n{end}\nplain\n"


def test_a_window_and_what_is_around_it_are_read_as_one_text() -> None:
    # A code that crosses an end of the window is the same code on both sides of it, and
    # the offset the private-key scan resumes at moves by the characters read past
    # before it.
    reader = terminal_safe.TERMINAL_CODE_RE
    assert redaction_module._control_reading(reader, "", ESC + "[31mOK", "", 3).look_behind == (
        "",
        "OK",
        0,
        "",
    )
    assert redaction_module._control_reading(reader, ESC + "[", "31mOK", "", 2).look_behind == (
        "",
        "OK",
        0,
        "",
    )
    reading = redaction_module._control_reading(reader, "abc" + ESC + "[", "31mdef", "", 3)
    assert reading.look_behind == ("abc", "def", 0, "")
    assert [reading.to_text(i) for i in range(3)] == [3, 4, 5]
    reading = redaction_module._control_reading(reader, "", "ab" + ESC + "]0;t", "itle\x07cd", 0)
    assert reading.look_behind == ("", "ab", 0, "cd")
    # Between a struck-out character and its backspace: the pair is one stretch.
    reading = redaction_module._control_reading(reader, "", "ax\bb", "", 2)
    assert reading.look_behind == ("", "ab", 1, "")
    assert reading.struck == {3: 1}
    # Two control characters in a row are no struck-out pair, for any reader.
    for pattern in (reader, terminal_safe.MARKED_CODE_RE, terminal_safe.CONTROL_RUN_RE):
        assert redaction_module._control_reading(pattern, "", "a\x07\bb", "", 0).struck == {}
    # A pair that crosses an end of the window is no pair of the window's.
    assert redaction_module._control_reading(reader, "x", "\bb", "", 0).struck == {}


_CONTENT = "\x00\t\n\r"
_ENTERS = {
    0x9B: "csi",
    0x9D: "osc",
    0x90: "string",
    0x98: "string",
    0x9E: "string",
    0x9F: "string",
}
_INVISIBLE = terminal_safe.CONTROL_RUN_RE


def _parser_shows(text: str) -> str:
    """What a terminal's parser prints of *text*, one character and one state at a time.

    The states are the DEC VT500-series parser model's, with the four differences
    ``terminal_safe`` states: a content character ends a code, BEL ends an OSC string, a
    character outside ASCII ends a CSI sequence or an escape and is text, and a backspace
    strikes out only a printable ASCII character other than a blank printed directly
    before it.
    """
    shown: list[str] = []
    state = "ground"
    printed = False  # whether a backspace would strike out the character before this one
    for ch in text:
        code = ord(ch)
        before, printed = printed, False
        if ch in _CONTENT:
            state = "ground"
            shown.append(ch)
            continue
        if code in (0x18, 0x1A) or code == 0x1B or 0x80 <= code <= 0x9F:
            state = "escape" if code == 0x1B else _ENTERS.get(code, "ground")
            continue
        control = ch < " " or ch == "\x7f"
        if state in ("osc", "string"):
            if state == "osc" and ch == "\x07":
                state = "ground"
            continue
        if state != "ground":
            if control:
                continue  # acted on; the escape or the CSI sequence goes on
            if code <= 0x7E:
                if state == "escape" and ch in "[]PX^_":
                    state = {"[": "csi", "]": "osc"}.get(ch, "string")
                elif state != "csi" and ch <= "/":
                    state = "escape-intermediate"
                elif not (state == "csi" and ch <= "?"):
                    state = "ground"  # the final character
                continue
            state = "ground"  # a character outside ASCII ends the code and is text
        if ch == "\b":
            if before:
                shown.pop()
        elif not control and not _INVISIBLE.fullmatch(ch):
            shown.append(ch)
            printed = "!" <= ch <= "~"  # what a backspace strikes out
    return "".join(shown)


def test_the_terminal_reading_agrees_with_a_step_by_step_parser() -> None:
    # Seeded, so the same 6,000 texts every run: introducers, parameters, intermediates,
    # finals, the controls that end, cancel or sit inside a code, content characters and
    # characters outside ASCII.
    alphabet = list("Ab7 /[]P^_Xm;?~\\") + [
        ESC,
        "\x07",
        "\x01",
        "\b",
        "\x18",
        "\x1a",
        "\x7f",
        "\x00",
        "\t",
        "\n",
        "\r",
        "\x85",
        "\x90",
        "\x9b",
        "\x9c",
        "\x9d",
        "\x9f",
        "\u00e9",
        "\u200b",
    ]
    rng = random.Random(12854)
    for _ in range(6000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(1, 16)))
        assert terminal_safe.TERMINAL_CODE_RE.sub("", text) == _parser_shows(text), repr(text)
