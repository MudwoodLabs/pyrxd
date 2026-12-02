from __future__ import annotations

import math
from fractions import Fraction

from ..fee_model import FeeModel


class SatoshisPerKilobyte(FeeModel):
    """
    Represents the "satoshis per kilobyte" transaction fee model.
    """

    def __init__(self, value: int):
        """
        Constructs an instance of the sat/kb fee model.

        :param value: The number of satoshis per kilobyte to charge as a fee.
        """
        self.value = value

    def compute_fee(self, tx) -> int:
        """
        Computes the fee for a given transaction.

        :param tx: The transaction for which a fee is to be computed.
        :returns: The fee in satoshis for the transaction.
        """

        def get_varint_size(i: int) -> int:
            # Bitcoin CompactSize boundaries are inclusive at the lower edge:
            # < 0xFD -> 1 byte, <= 0xFFFF -> 3, <= 0xFFFFFFFF -> 5, else 9. Using
            # >= (not >) so the exact boundary values 253 / 2**16 / 2**32 are sized
            # to the wider encoding they actually require (a 2-byte underestimate
            # otherwise — harmless in practice, but wrong at the wire boundary).
            if i >= 2**32:
                return 9
            elif i >= 2**16:
                return 5
            elif i >= 253:
                return 3
            else:
                return 1

        # Compute the (potentially estimated) size of the transaction
        size = 4  # version
        size += get_varint_size(len(tx.inputs))  # number of inputs

        for tx_input in tx.inputs:
            size += 40  # txid, output index, sequence number
            if tx_input.unlocking_script:
                script_length = len(tx_input.unlocking_script.serialize())
            elif tx_input.unlocking_script_template:
                script_length = tx_input.unlocking_script_template.estimated_unlocking_byte_length()
            else:
                raise ValueError(
                    "All inputs must have an unlocking script or an unlocking script template for sat/kb fee computation."
                )
            size += get_varint_size(script_length)  # unlocking script length
            size += script_length  # unlocking script

        size += get_varint_size(len(tx.outputs))  # number of outputs

        for tx_output in tx.outputs:
            size += 8  # satoshis
            length = len(tx_output.locking_script.serialize())
            size += get_varint_size(length)  # script length
            size += length  # script

        size += 4  # lock time

        # Round up so the miner gets the extra photon, but in exact arithmetic:
        # the float form (size / 1000) * value rounded an exact fee up by one
        # (280 bytes at 25 per kB is 7, which the float made 7.000000000000001,
        # so ceil gave 8). A float rate is read by its shortest decimal form
        # (Fraction("0.1") == 1/10), not its binary value (slightly above 0.1),
        # so 10000 bytes at 0.1 per kB is 1, as the float form also gave.
        rate = self.value if isinstance(self.value, int) else Fraction(str(self.value))
        fee = math.ceil(Fraction(size) * rate / 1000)
        return fee
