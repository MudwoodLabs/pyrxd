"""The look-alike check flags mimicry, not foreign script (issue #727).

``looks_confusable_with_latin`` judged each character on its own, so an honest
whole word in Cyrillic, Greek, Hebrew or Arabic was flagged and
``pyrxd glyph inspect`` warned on every legitimate token in those scripts.

Look-alikes are written as ``\\u`` escapes, with a comment naming them.
"""

from __future__ import annotations

import unicodedata

import pytest

from pyrxd.glyph._confusables import _CONFUSABLE_MAP
from pyrxd.glyph._inspect_core import _classify_raw_tx
from pyrxd.glyph.confusables import _INVISIBLE_LETTERS, _is_latin_letter, _script, looks_confusable_with_latin
from pyrxd.glyph.types import GlyphMetadata, GlyphProtocol
from tests.test_inspect_core_classification import _build_reveal_tx

HONEST = [
    "москва",
    "Россия",
    "σοφία",
    "שלום",
    "مرحبا",
    "トークン",
    "中文",
    "한국",
    "हिन्दी",
    "ไทย",
    "straße",
    "Łódź",
    "Café",
    "USD-Доллар",
    "Это его токен",
    "Токен для всех и каждого, его можно купить",
    "Το token για όλους",
    "ο λόγος",
    "שלום עולם",
    "مرحبا بالعالم",
    # Ukrainian spells its apostrophe U+02BC, a modifier letter shared by all scripts.
    "п\u02bcять",
    "пам\u02bcять",
    "об\u02bcєкт",
]

SPOOFS = [
    "cas\u0456no",  # Cyrillic і in "casino"
    "USD\u0421",  # Cyrillic С
    "\U0001d414\U0001d412\U0001d403\U0001d402",  # Mathematical Bold "USDC"
    "\uff54\uff4f\uff4b\uff45\uff4e",  # fullwidth "token"
    "\u0412\u0422\u0421",  # Cyrillic ВТС
    "\u0430\u0440\u0440\u04cf\u0435",  # Cyrillic "apple" (а р р ӏ е)
    "\u0392\u039f\u039a",  # Greek Β Ο Κ
    "\u03a4\u039f\u039a\u0395\u039d",  # Greek ΤΟΚΕΝ
    "Pay \u0420\u04301",  # Cyrillic Р а
    "\u0421af\u00e9",  # Cyrillic С in "Café"
    "\u0412\u0422\u0421\u00f6",  # Cyrillic ВТС, Latin ö appended
    "USD\u200b\u0421",  # zero-width space, then Cyrillic С
    "\u0251pple",  # Latin alpha ɑ
    "\u202eCDSU",  # right-to-left override
    "\u0412\u0422\u0421\u3164",  # Cyrillic ВТС, invisible Hangul filler
    "\u0412\u0422\u0421 \u3164",  # the same, filler as its own word
    "\u0412\u0422\u0421 stra\u00dfe",  # Cyrillic ВТС beside Latin "straße" (ß has no ASCII skeleton)
    "\u0412\u0422\u0421\u0451",  # Cyrillic ВТС + ё: NFD splits ё into е and a mark
    # Found by the hostile review of this change:
    "\u051c\u0415\u0412\u0417",  # Cyrillic ԜЕВЗ, "WEB3": З reduces to the digit 3
    "\u0412\u0422\u0421\u02bc",  # Cyrillic ВТС + U+02BC, a letter that reduces to '
    "\ua4f4\ua4e2\ua4d3\ua4da\ua4f8",  # Lisu "USDC.": the tone letter reduces to '.'
    "\u0412\u0422\u0421 \U00013441",  # Cyrillic ВТС, a blank Egyptian hieroglyph
    "\u0441\u0430\u043a\u0435",  # Cyrillic саке, "cake": к reduces to kra (U+0138)
    "\u0455\u043a\u0443",  # Cyrillic ѕку, "sky"
    "\u03ba\u03b1\u03ba\u03bf",  # Greek κακο reads as "kako"
    "USD\u2065\u0421 \u03bb",  # unassigned U+2065 inside "USDС", then Greek λ
    "\ua4f4\ua4e2\ua4d3\ua4da (\u7a33\u5b9a\u5e01)",  # Lisu "USDC" beside Chinese text
    "\u0412\u0422\u0421 \u30fc",  # Cyrillic ВТС, katakana long-vowel mark
    "\u0412\u0422\u0421 \ua78c",  # Cyrillic ВТС, Latin saltillo (a thin apostrophe)
    "\u0412\u0422\u0421 \u03bb",  # Cyrillic ВТС, Greek λ: the only Cyrillic word
]

# Each carries a letter that reduces to no ASCII, so the whole-string rule cannot
# fire: only the per-word rules flag these.
PER_WORD_ONLY = [
    "USD\u0421\u03bb",  # Cyrillic С, Greek λ: one word, three scripts
    "USD\u0421 \u043c\u043e\u0441\u043a\u0432\u0430",  # mixed word beside honest "москва"
    "cas\u0456no \u03bb",  # Cyrillic і, then a separate Greek λ
    "\u0251pple \u03bb",  # Latin alpha ɑ (single-script Latin word), Greek λ
]


@pytest.mark.parametrize("name", HONEST, ids=ascii)
def test_honest_text_is_not_flagged(name: str) -> None:
    assert not looks_confusable_with_latin(name)


@pytest.mark.parametrize("name", SPOOFS + PER_WORD_ONLY, ids=ascii)
def test_mimicry_is_flagged(name: str) -> None:
    assert looks_confusable_with_latin(name)


def test_known_accepted_limit_a_look_alike_word_beside_a_same_script_word_is_not_flagged() -> None:
    """Known, accepted limit (#727): Cyrillic ВТС beside the honest Cyrillic word
    "биткоин". Flagging a word that reads as Latin wherever it stands would flag
    the short words of honest prose: "его" in "Это его токен"."""
    assert not looks_confusable_with_latin("\u0412\u0422\u0421 (\u0431\u0438\u0442\u043a\u043e\u0438\u043d)")
    assert not looks_confusable_with_latin("\u042d\u0442\u043e \u0435\u0433\u043e \u0442\u043e\u043a\u0435\u043d")


def _script_lookalikes() -> dict[str, str]:
    """Per script, every letter the TR39 table maps to one ASCII letter, derived
    from the vendored table rather than typed."""
    out: dict[str, str] = {}
    for cp, target in _CONFUSABLE_MAP.items():
        ch = chr(cp)
        if not (len(target) == 1 and target.isascii() and target.isalpha()):
            continue
        if not unicodedata.category(ch).startswith("L") or _is_latin_letter(ch):
            continue
        out.setdefault(_script(ch) or "?", "")
        out[_script(ch) or "?"] += ch
    return out


def test_a_string_of_any_scripts_ascii_look_alikes_is_flagged() -> None:
    """Every script's letters that TR39 reduces to an ASCII letter, run together,
    read as a Latin string, so each such run is flagged."""
    by_script = _script_lookalikes()
    assert {"CYRILLIC", "GREEK", "CHEROKEE", "LISU"} <= set(by_script), sorted(by_script)
    missed = {sc: run for sc, run in by_script.items() if not looks_confusable_with_latin(run)}
    assert not missed, missed


def test_every_blank_letter_is_treated_as_invisible() -> None:
    """The invisible-letter set is hand-typed; derive the candidates from names."""
    blank = {
        cp
        for cp in range(0x110000)
        if unicodedata.category(chr(cp)).startswith("L")
        and any(w in unicodedata.name(chr(cp), "") for w in ("FILLER", "BLANK"))
    }
    assert {0x3164} <= blank
    assert blank <= _INVISIBLE_LETTERS, sorted(hex(cp) for cp in blank - _INVISIBLE_LETTERS)


def _classified(name: str) -> dict:
    raw, txid = _build_reveal_tx(GlyphMetadata(protocol=[GlyphProtocol.NFT], name=name))
    return _classify_raw_tx(txid, raw)["metadata"]


def test_the_inspect_path_does_not_warn_on_an_honest_cyrillic_name() -> None:
    assert "display_warnings" not in _classified("москва")


def test_the_inspect_path_warns_on_a_mixed_script_name() -> None:
    assert _classified("cas\u0456no").get("display_warnings", {}).get("name")


def test_the_inspect_path_warns_on_a_ticker_and_a_description() -> None:
    raw, txid = _build_reveal_tx(
        GlyphMetadata(protocol=[GlyphProtocol.NFT], name="ok", ticker="\u0412\u0422\u0421", description="cas\u0456no")
    )
    warnings = _classify_raw_tx(txid, raw)["metadata"].get("display_warnings", {})
    assert set(warnings) == {"ticker", "description"}, warnings
