"""``SatoshisPerKilobyte.compute_fee`` rounds up in exact arithmetic.

The float form ``ceil((size / 1000) * value)`` turned an exact fee such as
280 bytes at 25 photons/kB (= 7) into 7.000000000000001 and charged 8. The same
model with ``value=1000`` is used as a byte counter (``pyrxd.glyph.fees._measure``),
where the float error reported sizes one byte too large (2007 bytes as 2008).
"""

from __future__ import annotations

import math

from pyrxd.fee_models import SatoshisPerKilobyte
from pyrxd.script.script import Script
from pyrxd.transaction.transaction import Transaction
from pyrxd.transaction.transaction_output import TransactionOutput


def _tx_with_output_script(length: int) -> Transaction:
    tx = Transaction()
    tx.add_output(TransactionOutput(Script(b"\x6a" * length), 0))
    return tx


def _size(tx: Transaction) -> int:
    # No inputs, so the serialized length is exactly the size compute_fee estimates.
    return len(tx.serialize())


def test_exact_fees_are_not_rounded_up() -> None:
    # Derive the cases where the float form was wrong rather than hand-typing them.
    cases = []
    for script_len in (260, 540, 1987):
        tx = _tx_with_output_script(script_len)
        size = _size(tx)
        for rate in range(1, 5001):
            if (size * rate) % 1000 == 0 and math.ceil((size / 1000) * rate) != size * rate // 1000:
                cases.append((tx, size, rate))
    assert cases, "expected at least one size/rate pair where float rounding is wrong"
    for tx, size, rate in cases:
        assert SatoshisPerKilobyte(rate).compute_fee(tx) == size * rate // 1000


def test_inexact_fees_still_round_up() -> None:
    # Honest path: a fractional fee still rounds up to the next photon.
    tx = _tx_with_output_script(262)
    size = _size(tx)
    rate = 1
    assert (size * rate) % 1000 != 0
    assert SatoshisPerKilobyte(rate).compute_fee(tx) == size * rate // 1000 + 1


def test_value_1000_counts_bytes_exactly() -> None:
    for script_len in range(1980, 2000):
        tx = _tx_with_output_script(script_len)
        assert SatoshisPerKilobyte(1000).compute_fee(tx) == _size(tx)


def test_float_rate_is_still_exact() -> None:
    tx = _tx_with_output_script(262)
    size = _size(tx)
    assert SatoshisPerKilobyte(2.5).compute_fee(tx) == math.ceil(size * 5 / 2000)


def test_float_rate_is_read_as_its_decimal_value() -> None:
    # Review finding: Fraction(0.1) is the binary value, slightly above 1/10, so an
    # exact fee such as 10000 bytes at 0.1 per kB (= 1) rounded up to 2.
    tx = _tx_with_output_script(9979)
    size = _size(tx)
    assert size == 10000
    assert SatoshisPerKilobyte(0.1).compute_fee(tx) == 1
    assert SatoshisPerKilobyte(1.1).compute_fee(tx) == 11
