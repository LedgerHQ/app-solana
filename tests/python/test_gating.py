import struct

import pytest
from ragger.error import ExceptionRAPDU
from solders.pubkey import Pubkey

from application_client import solana_utils as SOL
from application_client.solana import ErrorType
from application_client.solana_cmd_builder import PROGRAM_ID_SYSTEM
from application_client.solana_signing_partners import GATING_PARTNER

from .test_blind_signing import _craft_blind_signing, SystemInstruction

INTRO_MESSAGE = "To scan for threats and verify this transaction before signing, use Ledger Multisig."
TINY_URL = "ledger.com/ledger-multisig"
SYSTEM_PROGRAM_ID = bytes(Pubkey.from_string(PROGRAM_ID_SYSTEM))
CREATE_ACCOUNT_DISCRIMINATOR = struct.pack("<I", SystemInstruction.SystemCreateAccount)
OTHER_PROGRAM_ID = bytes([0x42] * 32)


def test_gating_blind_signing_accept(sol, scenario_navigator, navigation_helper, test_name):
    navigation_helper.enable_blind_signing()
    message_data = _craft_blind_signing(sol)
    sol.provide_gating_descriptor(SYSTEM_PROGRAM_ID, INTRO_MESSAGE, TINY_URL, CREATE_ACCOUNT_DISCRIMINATOR)
    with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
        # The gating screen comes before the blind signing warning
        scenario_navigator.review_approve_with_warning(test_name=test_name, nb_warnings=2)


def test_gating_descriptor_mismatch(sol, navigation_helper):
    navigation_helper.enable_blind_signing()
    message_data = _craft_blind_signing(sol)
    sol.provide_gating_descriptor(OTHER_PROGRAM_ID, INTRO_MESSAGE, TINY_URL)
    with pytest.raises(ExceptionRAPDU) as e:
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
    assert e.value.status == ErrorType.GATING_DESCRIPTOR_MISMATCH


def test_gating_descriptor_invalid_signature(sol):
    with pytest.raises(ExceptionRAPDU) as e:
        sol.provide_gating_descriptor(SYSTEM_PROGRAM_ID,
                                      INTRO_MESSAGE,
                                      TINY_URL,
                                      signature=GATING_PARTNER.sign(b"another payload"))
    assert e.value.status == ErrorType.INVALID_GATING_DESCRIPTOR
