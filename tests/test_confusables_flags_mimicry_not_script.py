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
    "Токен BTC для всех",
    "Azərbaycan",  # ə is a Latin letter with no ASCII look, not a homoglyph
    "\u0442\u043e\u043a\u0435\u043d",  # Russian токен: small-capital т and н are not read as Latin
    "שלום עולם",
    "مرحبا بالعالم",
    # Ukrainian spells its apostrophe U+02BC, a modifier letter shared by all scripts.
    "п\u02bcять",
    "пам\u02bcять",
    "об\u02bcєкт",
]

# Running text with a short word made only of look-alikes ("его", "а", "ο", "Το").
# Read as prose they pass; read strictly, as a name, they are flagged.
PROSE = [
    "\u042d\u0442\u043e \u0435\u0433\u043e \u0442\u043e\u043a\u0435\u043d",  # Это его токен
    "Токен для всех и каждого, его можно купить",
    "Το token για όλους",
    "ο λόγος",
    "Россия а мир",
    "RXD с ETH для всех",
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
    # Found by the re-review:
    "\u0412\u0422\u0421\u02cc",  # Cyrillic ВТС + a modifier low vertical line
    "\ua4f4\ua4e2\ua4d3\ua4da\u02cc",  # Lisu "USDC" + the same modifier
    "\u0412\u0422\u0421\ua67f",  # Cyrillic ВТС + payerok (a modifier letter)
    "\u0412\u0422\u0421 \u0412\u0422\u0421 \u03bb",  # two look-alike words do not excuse each other
    "\u0420\u0415\u0420\u0415 \u0421\u041e\u0421\u041e \u4e2d\u6587",  # РЕРЕ СОСО beside Chinese
    "\u0415\u0422\u04a2",  # Cyrillic ЕТҢ: Ң reduces to H plus a mark
    "\u0412\u0422\u04aa",  # Cyrillic ВТҪ
    "USD\u200a\u0421 \u043c\u043e\u0441\u043a\u0432\u0430",  # hair space splits off С
    "USD-\u0421 \u0442\u043e\u043a\u0435\u043d",  # hyphen splits off С
    "USD\u0001\u0421 \u0442\u043e\u043a\u0435\u043d",  # control character splits off С
    "\u0412\u0422\u0421 \u044c",  # Cyrillic ВТС beside a lone soft sign
]

# Mixed words beside text that does not read as Latin.
PER_WORD_ONLY = [
    "USD\u0421\u03bb",  # Cyrillic С, Greek λ: one word, three scripts
    "USD\u0421 \u043c\u043e\u0441\u043a\u0432\u0430",  # mixed word beside honest "москва"
    "cas\u0456no \u03bb",  # Cyrillic і, then a separate Greek λ
    "\u0251pple \u03bb",  # Latin alpha ɑ (single-script Latin word), Greek λ
]


@pytest.mark.parametrize("name", HONEST, ids=ascii)
def test_honest_text_is_not_flagged(name: str) -> None:
    assert not looks_confusable_with_latin(name)


@pytest.mark.parametrize("name", HONEST, ids=ascii)
def test_honest_text_is_not_flagged_as_prose_either(name: str) -> None:
    assert not looks_confusable_with_latin(name, prose=True)


@pytest.mark.parametrize("name", SPOOFS + PER_WORD_ONLY, ids=ascii)
def test_mimicry_is_flagged(name: str) -> None:
    assert looks_confusable_with_latin(name)


@pytest.mark.parametrize("text", PROSE, ids=ascii)
def test_prose_excuses_a_short_look_alike_word_and_a_name_does_not(text: str) -> None:
    assert not looks_confusable_with_latin(text, prose=True)
    assert looks_confusable_with_latin(text)


# Prose mode excuses a word that reads as ASCII when the string shows its script, so
# these, which ride on that, are the only spoofs it may miss; every other spoof is
# flagged as prose too.
PROSE_EXCUSED = {
    "USD\u200a\u0421 \u043c\u043e\u0441\u043a\u0432\u0430",
    "USD-\u0421 \u0442\u043e\u043a\u0435\u043d",
    "USD\u0001\u0421 \u0442\u043e\u043a\u0435\u043d",
    "\u0412\u0422\u0421 \u044c",
}


@pytest.mark.parametrize("name", [x for x in SPOOFS + PER_WORD_ONLY if x not in PROSE_EXCUSED], ids=ascii)
def test_mimicry_is_flagged_as_prose_too(name: str) -> None:
    assert looks_confusable_with_latin(name, prose=True)


def test_known_accepted_limit_prose_excuses_a_look_alike_word_beside_its_script() -> None:
    """Known, accepted limit (#727): in prose, Cyrillic ВТС beside the honest
    Cyrillic word "биткоин" passes. Excusing nothing would flag the short words of
    honest prose: "его" in "Это его токен". Read as a name, it is flagged."""
    text = "\u0412\u0422\u0421 (\u0431\u0438\u0442\u043a\u043e\u0438\u043d)"
    assert not looks_confusable_with_latin(text, prose=True)
    assert looks_confusable_with_latin(text)


def test_known_accepted_limit_small_capital_look_alikes_are_not_read_as_latin() -> None:
    """Known, accepted limit (#727): Greek τ and ε reduce to small capital T and a
    barred c, not ASCII, so "τοκεη" passes. Reading small capitals as Latin would
    flag the honest Russian "токен" (т and н reduce to small capitals too)."""
    assert not looks_confusable_with_latin("\u03c4\u03bf\u03ba\u03b5\u03b7")


def test_no_modifier_letter_hides_a_word_that_reads_as_ascii() -> None:
    """Every modifier letter (category Lm), derived from the Unicode database, appended
    to Cyrillic ВТС or Lisu "USDC", leaves it flagged."""
    modifiers = [chr(cp) for cp in range(0x110000) if unicodedata.category(chr(cp)) == "Lm"]
    assert len(modifiers) > 200, len(modifiers)
    for base in ("\u0412\u0422\u0421", "\ua4f4\ua4e2\ua4d3\ua4da"):
        missed = [hex(ord(m)) for m in modifiers if not looks_confusable_with_latin(base + m)]
        assert not missed, (ascii(base), missed)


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


def test_the_inspect_path_reads_the_description_as_prose_and_the_name_strictly() -> None:
    text = "\u042d\u0442\u043e \u0435\u0433\u043e \u0442\u043e\u043a\u0435\u043d"  # Это его токен
    raw, txid = _build_reveal_tx(GlyphMetadata(protocol=[GlyphProtocol.NFT], name=text, description=text))
    warnings = _classify_raw_tx(txid, raw)["metadata"].get("display_warnings", {})
    assert set(warnings) == {"name"}, warnings
