"""The look-alike check flags mimicry, not foreign script (issue #727).

``looks_confusable_with_latin`` judged each character on its own, so an honest
whole word in Cyrillic, Greek, Hebrew or Arabic was flagged and
``pyrxd glyph inspect`` warned on every legitimate token in those scripts.

Look-alikes are written as ``\\u`` escapes, with a comment naming them.
"""

from __future__ import annotations

import pytest

from pyrxd.glyph._inspect_core import _classify_raw_tx
from pyrxd.glyph.confusables import looks_confusable_with_latin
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
    "κακο",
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


def test_known_accepted_limit_a_look_alike_word_beside_an_honest_word_is_not_flagged() -> None:
    """Known, accepted limit (#727): Cyrillic ВТС, a space, Greek λ. It renders
    as "BTC λ", which is not identical to any all-Latin string."""
    assert not looks_confusable_with_latin("\u0412\u0422\u0421 \u03bb")


def _classified(name: str) -> dict:
    raw, txid = _build_reveal_tx(GlyphMetadata(protocol=[GlyphProtocol.NFT], name=name))
    return _classify_raw_tx(txid, raw)["metadata"]


def test_the_inspect_path_does_not_warn_on_an_honest_cyrillic_name() -> None:
    assert "display_warnings" not in _classified("москва")


def test_the_inspect_path_warns_on_a_mixed_script_name() -> None:
    assert _classified("cas\u0456no").get("display_warnings", {}).get("name")
