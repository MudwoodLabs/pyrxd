"""The look-alike warning names which kind of flag it is (issue #727).

``looks_confusable_with_latin`` flags a Cyrillic, Greek, Hebrew or Arabic word with any
look-alike letter, honest or not. Loosening it was tried and dropped: four hostile reviews each found
new spoofs a looser rule let through with no warning at all. So the check stays as it
is, and ``lookalike_reason`` only picks the reason: signs of imitation get the
mimicry reason, a word in one non-Latin alphabet gets a softer reason that still says
to identify the token by txid.

Look-alikes are written as ``\\u`` escapes, with a comment naming them.
"""

from __future__ import annotations

import pytest

from pyrxd.cli.glyph_inspect import _render_txid_human
from pyrxd.glyph._confusables import _CONFUSABLE_MAP
from pyrxd.glyph._inspect_core import _classify_raw_tx
from pyrxd.glyph.confusables import (
    ALPHABET_REASON,
    MIMICRY_REASON,
    _letter_runs,
    lookalike_reason,
    looks_confusable_with_latin,
)
from pyrxd.glyph.types import GlyphMetadata, GlyphProtocol
from tests.test_inspect_core_classification import _build_reveal_tx

# The honest names from the issue's table: flagged, with the softer reason.
HONEST_ALPHABET = [
    "\u043c\u043e\u0441\u043a\u0432\u0430",  # москва
    "\u0420\u043e\u0441\u0441\u0438\u044f",  # Россия
    "\u03c3\u03bf\u03c6\u03af\u03b1",  # σοφία
    "\u05e9\u05dc\u05d5\u05dd",  # שלום
    "\u0645\u0631\u062d\u0628\u0627",  # مرحبا
    "\u05e9\u05dc\u05d5\u05dd \u05e2\u05d5\u05dc\u05dd",  # שלום עולם
    "\u043f\u02bc\u044f\u0442\u044c",  # Ukrainian пʼять, with the modifier apostrophe U+02BC
    "\u043c\u043e\u0438\u0306",  # мой written decomposed (NFD)
    "\u30c8\u30fc\u30af\u30f3 \u043c\u043e\u0441\u043a\u0432\u0430",  # トークン москва: only москва is flagged
    "\u043c\u043e\u0441\u043a\u0432\u0430 24",  # москва 24: an unflagged word is not judged
    "\u043f\u0440\u0438\u0432\u0435\u0442\u2026",  # привет…: punctuation ends a word
    "\u0432\u00a0\u043c\u0438\u0440\u0435",  # в, no-break space, мире: в shows its alphabet
]

# Running text with a one-letter word made only of look-alikes. As a description
# (prose) it gets the softer reason; as a name, mimicry.
PROSE = [
    "\u043c\u0438\u0440 \u043e \u043b\u044e\u0431\u0432\u0438",  # мир о любви
    "\u0422\u043e\u043a\u0435\u043d \u0441 \u0438\u0441\u0442\u043e\u0440\u0438\u0435\u0439",  # Токен с историей
    "\u03bf \u03ba\u03cc\u03c3\u03bc\u03bf\u03c2",  # ο κόσμος
    "\u043c\u0438\u0440\u00a0\u043e\u00a0\u043b\u044e\u0431\u0432\u0438",  # мир о любви, no-break spaces
]

# Signs of imitation: the mimicry reason.
MIMICRY = [
    "cas\u0456no",  # Cyrillic і in "casino"
    "USD\u0421",  # Cyrillic С
    "\u0412\u0422\u0421",  # Cyrillic ВТС, every letter a Latin look-alike
    "\u0412\u0422\u0421\u30fc\u043c\u043e\u0441\u043a\u0432\u0430",  # ВТС, a modifier-letter dash, москва
    "\u0412\u0422\u0421\u02d0\u043c\u043e\u0441\u043a\u0432\u0430",  # ВТС, a modifier-letter colon, москва
    "\u0412\u0422\u0421\u0903\u043c\u043e\u0441\u043a\u0432\u0430",  # ВТС, a spacing mark, москва
    "\u043c\u043e\u0441\u043a\u0432\u0430 \u1d2e\u1d40\u1d9c",  # москва, modifier letters ᴮᵀᶜ
    "\u0412\u0456\u043f\u0430\u043f\u200b\u03c2\u03b5",  # Віпап, a zero-width space, Greek ςε
    "\u03c4\u03bf\u03ba\u200b\u0435\u043f",  # Greek τοκ, a zero-width space, Cyrillic еп
    "\u03a4\u039f\u039a\u0395\u039d",  # Greek ΤΟΚΕΝ
    "\U0001d414\U0001d412\U0001d403\U0001d402",  # Mathematical Bold "USDC"
    "\uff54\uff4f\uff4b\uff45\uff4e",  # fullwidth "token"
    "\u202eCDSU",  # right-to-left override
    "\u0251pple",  # Latin alpha ɑ
    "\u0412\u0422\u0421\u03bb",  # Cyrillic ВТС and Greek λ in one word
    "\u0412\u0422\u0421 \u03bb",  # the same, as two words: ВТС is all look-alikes
    "Pay \u0420\u04301",  # Cyrillic Р а beside Latin
    "So\u026bana",  # Latin ɫ (l with a middle tilde) in "Solana"
    # Found by the review of this change:
    "\u051c\u0415\u0412\u0417",  # ԜЕВЗ, skeleton "WEB3": З reduces to a digit, which shows nothing
    "\u0405\u041d\u0410\u0417",  # ЅНАЗ, "SHA3"
    "\u0425\u0415\u0421\u0417",  # ХЕСЗ, "XEC3"
    "Bi\u200a\u0442\u0441\u043e\u0456\u200an",  # hair spaces do not split a word
    "USD \u043c\u043e\u0441\u043a\u0432\u0430",  # Latin anywhere in the field
    "\u00e9\u043c\u043e\u0441\u043a\u0432\u0430",  # Latin é inside the word
    "\u202e\u043c\u043e\u0441\u043a\u0432\u0430",  # bidi override before an honest word
    # Found by the re-review:
    "\u0400\u0422\u041d",  # ЀТН, "ETH": an accent does not show the alphabet
    "\u03a4\u038c\u039a\u0395\u039d",  # ΤΌΚΕΝ
    "\u1e6c\u1eb8\u1e6c\u1e24\u1eb8\u1e5a \u043c\u0438\u0440",  # Latin above U+024F, then мир
    "\u0299\u1d1b \u043c\u043e",  # Latin small capitals, then мо
    "\u0299\u1d1b\u1d04",  # small capitals "BTC" alone
    "\u0412\u0422\u0421\u2800\u044f",  # ВТС, blank braille, я: a separate word
    "\u0412\u0422\u0421\t\u044f",  # ВТС, tab, я
    # Found by the third review:
    "\u24ca\u24c8\u24b9\u24b8",  # circled ⓊⓈⒹⒸ: symbols, not letters
    "\U0001f131\U0001f143\U0001f132",  # squared 🄱🅃🄲
    "\u2169\u216f\u216d",  # Roman numerals ⅩⅯⅭ
    "\u24b7\u24c9\u24b8 \u043c\u043e\u0441\u043a\u0432\u0430",  # ⒷⓉⒸ москва
    "B\u0268tcoin",  # Latin ɨ (i with a stroke) in "Bitcoin"
    "\u0412\u0422\u0421 (\u0431\u0438\u0442\u043a\u043e\u0438\u043d)",  # look-alike word beside an honest one
]

# Every spoof the four hostile reviews of the dropped loosening found. Each one is
# flagged today; this pins that it still gets SOME warning, whichever reason.
REVIEW_SPOOFS = [
    "\u051c\u0415\u0412\u0417",  # ԜЕВЗ, "WEB3"
    "\u0412\u0422\u0421\u02bc",  # ВТС + U+02BC
    "\ua4f4\ua4e2\ua4d3\ua4da\ua4f8",  # Lisu "USDC."
    "\u0412\u0422\u0421 \U00013441",  # ВТС, blank Egyptian hieroglyph
    "\u0441\u0430\u043a\u0435",  # саке, "cake"
    "\u0455\u043a\u0443",  # ѕку, "sky"
    "USD\u2065\u0421 \u03bb",
    "\ua4f4\ua4e2\ua4d3\ua4da (\u7a33\u5b9a\u5e01)",  # Lisu "USDC" beside Chinese
    "\u0412\u0422\u0421\u02cc",
    "\u0412\u0422\u0421\ua67f",
    "\u0412\u0422\u0421 \u0412\u0422\u0421 \u03bb",
    "\u0415\u0422\u04a2",  # ЕТҢ
    "USD\u200a\u0421 \u043c\u043e\u0441\u043a\u0432\u0430",
    "\u0420\u0430\u0443\u048e\u0430\u04cf",  # РауҎаӏ, "PayPal"
    "\u0415\u0422\u04a4",  # ЕТҤ
    "\ua646\u041e\u0422\u0410",  # ꙆОТА
    "\u0412\u0456\u043f\u0430\u043f\u0441\u0435",  # Віпапсе, "Binance"
    "\u1d1c\ua731\u1d05\u1d04",  # small capitals "USDC"
    "\u144c\u1515\u15ea\u1455",  # Canadian syllabics "USDC"
    "\u2c88\u2ca6\u2c8e",  # Coptic "ETH"
    "SOL\u039bN\u039b",
    "\u03b2TC",
    "\u03c4\u03bf\u03ba\u03b5\u03b7",  # τοκεη
    "\u044c\u043f\u044c",  # ьпь, "bnb"
    "\u044b\u043e\u0441\u043a",  # ыоск, "block"
]


@pytest.mark.parametrize("name", HONEST_ALPHABET, ids=ascii)
def test_an_honest_non_latin_name_gets_the_alphabet_reason(name: str) -> None:
    assert lookalike_reason(name) == ALPHABET_REASON


@pytest.mark.parametrize("name", MIMICRY, ids=ascii)
def test_imitation_gets_the_mimicry_reason(name: str) -> None:
    assert lookalike_reason(name) == MIMICRY_REASON


@pytest.mark.parametrize("text", PROSE, ids=ascii)
def test_a_description_is_read_as_prose_and_a_name_is_not(text: str) -> None:
    assert lookalike_reason(text, prose=True) == ALPHABET_REASON
    assert lookalike_reason(text) == MIMICRY_REASON


def test_prose_does_not_excuse_a_word_whose_script_nothing_shows() -> None:
    """The excuse needs another word that shows the same alphabet: a lone look-alike
    word stays mimicry in a description too."""
    assert lookalike_reason("\u0412\u0422\u0421", prose=True) == MIMICRY_REASON
    assert lookalike_reason("\u0412\u0422\u0421 \u03c3\u03bf\u03c6\u03af\u03b1", prose=True) == MIMICRY_REASON


@pytest.mark.parametrize(
    "text",
    [
        "\u0412\u0422-\u0421",  # ВТ-С
        "\u0412.\u0422.\u0421.",  # В.Т.С.
        "\u0422 \u041e \u041a \u0415 \u041d",  # Т О К Е Н
        "\u0412\u0422\u2065\u0421",  # an unassigned invisible character inside ВТС
        "\u0412\u0422\u200a\u0421",  # a hair space inside ВТС
        "\u0412\u0422 - \u0421",  # ВТ - С: punctuation between the pieces
        "\u0412 . \u0422 . \u0421",  # В . Т . С
        "\u0422 \u00b7 \u041e \u00b7 \u041a \u00b7 \u0415 \u00b7 \u041d",  # Т · О · К · Е · Н
        "\u0412\u0422\u200a\u200b\u200a\u0421",  # an invisible token between hair spaces
        "\u0412\u0422\u200a\u115f\u200a\u0421",  # a Hangul filler between hair spaces
        "\u0412\u0422\u200a\U0001f74c",  # ВТ, then an alchemical symbol shaped like C
        "\u0412\u0422\u200a\u531a",  # ВТ, then a CJK radical shaped like C
        "\u2229\u200a\u0405",  # a set symbol shaped like U, then Ѕ
        "\u0412\u0422\x1c\u531a",  # a control character between the pieces
        "\u0412\u0422\u2282",  # ВТ⊂: the short word is cut out of its token
        "\u0412\u0422\u200a\u2282-\u0442\u043e\u043a\u0435\u043d",  # ВТ ⊂-токен: neighbour not one word
        "\u0412\u0422\u200a\u531a(\u0442\u043e\u043a\u0435\u043d)",  # ВТ 匚(токен)
        "\u222a\u200a\u0405 \u0442\u043e\u043a\u0435\u043d",  # ∪ Ѕ токен: the left neighbour is a symbol
    ],
    ids=ascii,
)
def test_prose_does_not_excuse_a_look_alike_word_cut_into_pieces(text: str) -> None:
    official = "\u041e\u0444\u0438\u0446\u0438\u0430\u043b\u044c\u043d\u044b\u0439 "  # Официальный
    assert lookalike_reason(official + text, prose=True) == MIMICRY_REASON


def test_prose_excuses_at_most_one_short_word() -> None:
    """A second short look-alike word is mimicry even in honest text: "мир о любви
    и с ней"; and a short word is not excused with nothing beside it: "о"."""
    text = "\u043c\u0438\u0440 \u043e \u043b\u044e\u0431\u0432\u0438 \u0438 \u0441 \u043d\u0435\u0439"
    assert lookalike_reason(text, prose=True) == MIMICRY_REASON
    assert lookalike_reason("\u043e", prose=True) == MIMICRY_REASON


def test_prose_excuses_a_two_letter_word_counted_in_letters() -> None:
    """Two letters are excused, plain or with a combining accent (three code points):
    "мир ос любви", "мир о\u0301с любви"."""
    for word in ("\u043e\u0441", "\u043e\u0301\u0441"):
        text = "\u043c\u0438\u0440 " + word + " \u043b\u044e\u0431\u0432\u0438"
        assert lookalike_reason(text, prose=True) == ALPHABET_REASON, ascii(text)


def test_prose_excuses_only_a_word_in_the_script_other_words_show() -> None:
    """Cyrillic "о" beside Greek "σοφία" is not excused: "о σοφία"."""
    assert lookalike_reason("\u043e \u03c3\u03bf\u03c6\u03af\u03b1", prose=True) == MIMICRY_REASON


@pytest.mark.parametrize(
    "text",
    [
        "\u0442\u043e\u043a\u0435\u043d \u0412\u0422 \u0417",  # токен ВТ З (reads BT3): З shows nothing
        "\u0412\u0422 \u0417",  # ВТ З
    ],
    ids=ascii,
)
def test_prose_excuse_needs_a_neighbour_that_shows_the_alphabet(text: str) -> None:
    """A neighbour in the right script is not enough: it must hold a letter that shows it."""
    assert lookalike_reason(text, prose=True) == MIMICRY_REASON


def test_prose_does_not_excuse_a_styled_latin_word() -> None:
    """Mathematical bold "BT" is one short word of no single script: "𝐁𝐓 З" is mimicry."""
    assert lookalike_reason("\U0001d401\U0001d413 \u0417", prose=True) == MIMICRY_REASON


def test_a_word_holding_a_letter_with_no_readable_script_is_mimicry() -> None:
    """A Tangut letter (no character name in some Python versions) inside "мова"."""
    assert lookalike_reason("\u043c\u043e\U00017000\u0432\u0430") == MIMICRY_REASON


def test_a_styled_copy_the_check_does_not_flag_is_softer_beside_an_honest_word() -> None:
    """The limit the CHANGELOG states: "\U0001f151\U0001f163\U0001f152" is not flagged alone, so
    beside "мо" only the honest word is judged. Pinned so a change is deliberate."""
    styled = "\U0001f151\U0001f163\U0001f152"
    assert lookalike_reason(styled) is None
    assert lookalike_reason(styled + " \u043c\u043e") == ALPHABET_REASON


def test_a_word_the_check_does_not_flag_is_not_judged() -> None:
    """ "З" alone folds to a digit, so the check does not flag it and it is not judged:
    "москва З" keeps the alphabet reason as a name."""
    assert lookalike_reason("\u043c\u043e\u0441\u043a\u0432\u0430 \u0417") == ALPHABET_REASON


def test_only_letters_and_non_spacing_marks_join_a_word() -> None:
    v, t, c, ya = "\u0412", "\u0422", "\u0421", "\u044f"
    assert _letter_runs(v + t + c + "\u0301" + ya) == [v + t + c + "\u0301" + ya]
    assert _letter_runs(v + t + c + "\u20dd" + ya) == [v + t + c + "\u20dd" + ya]
    for sep in ("\u2065", "\u200b", "\u30fc", "\u02d0", "\u0903", " ", "-"):
        assert _letter_runs(v + t + c + sep + ya) == [v + t + c, ya], ascii(sep)


def test_prose_excuses_a_two_letter_word_at_the_end_of_a_description() -> None:
    """The accepted cost of prose mode, pinned so a change to it is deliberate:
    "Официальный ВТ" gets the softer reason in a description, mimicry as a name."""
    text = "\u041e\u0444\u0438\u0446\u0438\u0430\u043b\u044c\u043d\u044b\u0439 \u0412\u0422"
    assert lookalike_reason(text, prose=True) == ALPHABET_REASON
    assert lookalike_reason(text) == MIMICRY_REASON


def test_prose_excuses_only_a_one_or_two_letter_word() -> None:
    """A three-letter look-alike word beside an honest word stays mimicry in prose:
    "Официальный ВТС" ("official BTC")."""
    text = "\u041e\u0444\u0438\u0446\u0438\u0430\u043b\u044c\u043d\u044b\u0439 \u0412\u0422\u0421"
    assert lookalike_reason(text, prose=True) == MIMICRY_REASON


@pytest.mark.parametrize("name", REVIEW_SPOOFS, ids=ascii)
def test_every_spoof_the_reviews_found_still_gets_a_warning(name: str) -> None:
    assert lookalike_reason(name) in (MIMICRY_REASON, ALPHABET_REASON)


@pytest.mark.parametrize(
    "name",
    [
        "\u0420\u0430\u0443\u048e\u0430\u04cf",  # РауҎаӏ (PayPal)
        "\u0412\u0456\u043f\u0430\u043f\u0441\u0435",  # Віпапсе (Binance)
        "\u0422\u0435\u0442\u04bb\u0435\u0433",  # Тетһег (Tether)
        "\u044c\u043f\u044c",
    ],
    ids=ascii,
)
def test_documented_spoofs_that_get_the_softer_reason(name: str) -> None:
    """The trade-off the CHANGELOG states, pinned so a change to it is deliberate:
    one letter TR39 does not reduce to plain Latin makes these copies softer."""
    assert lookalike_reason(name) == ALPHABET_REASON


@pytest.mark.parametrize(
    "name",
    [
        "\u0440\u0443\u043a\u0430",  # рука
        "\u041c\u041e\u0421\u041a\u0412\u0410",  # МОСКВА
        "\u0395\u039b\u039b\u0391\u03a3",  # ΕΛΛΑΣ
        "\u0391\u03b8\u03ae\u03bd\u03b1",  # Αθήνα
        "\u043e\u0431\u02bc\u0454\u043a\u0442",  # обʼєкт
    ],
    ids=ascii,
)
def test_documented_honest_names_that_keep_the_mimicry_reason(name: str) -> None:
    """The other side of the trade-off, as the CHANGELOG states it: nothing in these
    shows the alphabet, so they read like look-alikes."""
    assert lookalike_reason(name) == MIMICRY_REASON


def test_the_alphabet_reason_is_still_a_caution() -> None:
    """Some spoofs land on the softer reason ("ьпь"), so it must not read as an
    all-clear: it names the look-alike possibility and says to use the txid."""
    assert "look-alike" in ALPHABET_REASON and "txid" in ALPHABET_REASON


def test_the_reason_never_changes_whether_a_string_is_flagged() -> None:
    """``lookalike_reason`` is None exactly when the check does not flag. Corpus: every
    character in the vendored TR39 table, alone, inside an ASCII word, and inside a
    Cyrillic word, plus the lists above; derived, not typed."""
    corpus = HONEST_ALPHABET + MIMICRY + REVIEW_SPOOFS + ["USDC", "Café", "トークン", "中文", ""]
    for cp in _CONFUSABLE_MAP:
        ch = chr(cp)
        corpus += [ch, f"US{ch}C", f"\u043c\u043e{ch}\u0432\u0430", f"\u043c\u043e\u0441 {ch}"]
    assert len(corpus) > 10_000, len(corpus)
    wrong = [ascii(s) for s in corpus if (lookalike_reason(s) is None) != (not looks_confusable_with_latin(s))]
    assert not wrong, wrong[:20]


def _metadata(**fields: str) -> dict:
    raw, txid = _build_reveal_tx(GlyphMetadata(protocol=[GlyphProtocol.NFT], **fields))
    return _classify_raw_tx(txid, raw)["metadata"]


def test_the_inspect_path_gives_an_honest_cyrillic_name_the_alphabet_reason() -> None:
    warnings = _metadata(name="\u043c\u043e\u0441\u043a\u0432\u0430").get("display_warnings", {})
    assert warnings == {"name": ALPHABET_REASON}, warnings


def test_the_inspect_path_reads_the_description_as_prose() -> None:
    text = "\u043c\u0438\u0440 \u043e \u043b\u044e\u0431\u0432\u0438"  # мир о любви
    warnings = _metadata(name=text, description=text).get("display_warnings", {})
    assert warnings == {"name": MIMICRY_REASON, "description": ALPHABET_REASON}, warnings


def test_the_inspect_path_reads_the_ticker_strictly() -> None:
    text = "\u043c\u0438\u0440 \u043e \u043b\u044e\u0431\u0432\u0438"  # мир о любви
    warnings = _metadata(name="ok", ticker=text).get("display_warnings", {})
    assert warnings == {"ticker": MIMICRY_REASON}, warnings


def test_the_inspect_path_gives_a_mixed_script_name_the_mimicry_reason() -> None:
    warnings = _metadata(name="cas\u0456no", ticker="\u0412\u0422\u0421").get("display_warnings", {})
    assert warnings == {"name": MIMICRY_REASON, "ticker": MIMICRY_REASON}, warnings


def test_the_cli_still_prints_a_warning_for_the_alphabet_reason() -> None:
    metadata = _metadata(name="\u043c\u043e\u0441\u043a\u0432\u0430")
    text = _render_txid_human(
        {
            "txid": "aa" * 32,
            "version": 2,
            "locktime": 0,
            "byte_length": 300,
            "input_count": 1,
            "output_count": 1,
            "inputs": [],
            "outputs": [],
            "metadata": metadata,
        }
    )
    assert "*** WARNING: name contains letters shaped like Latin ones" in text, text
    assert text.index("WARNING") < text.index("name:"), "the warning must precede the name"
