"""Ledger Donjon security suite for Solana clear signing.

App-local, Speculos-only device-integrity checks (no independent oracle needed - the
property is about the app binary itself). The display-vs-independent-decode differential
lives in the registry oracle (clear-signing-solana-registry/tests/clear-signing-attacks-checker).

Tests here:
  test_no_trusted_name_rejected      - a transfer to an ATA with no trusted name must be
                                       refused (a raw ATA the user can't read isn't clear signing).
  test_paging_material_fields_survive - T8-28: expert mode renders full addresses, so the
                                       review spans several pages; golden snapshots pin every
                                       page, so any truncation fails the test.

Other Speculos-only checks are covered elsewhere: T1-1 reviewed==signed and T4-18 signature
binding by test_delayed_signing.py.

BUILD REQUIREMENT: the trusted-name tests inject TEST-key-signed descriptors, so build with
`TRUSTED_NAME_TEST_KEY=1` (as CI does). A default build rejects them at provisioning with
`ApduReplySolanaInvalidTrustedInfo (0x6c00)` - an environment error, not a real failure.
"""
import pytest
from solders.pubkey import Pubkey
from spl.token.constants import TOKEN_PROGRAM_ID
from spl.token.instructions import transfer_checked, get_associated_token_address
try:
    from spl.token.models import TransferCheckedParams
except ImportError:  # older spl layout keeps the Params in .instructions
    from spl.token.instructions import TransferCheckedParams

from ledgered.devices import DeviceType
from ragger.error import ExceptionRAPDU

from application_client import solana_utils as SOL
from application_client.solana import ErrorType
from application_client.solana_cmd_builder import verify_signature


def _accounts():
    sender = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
    mint = Pubkey.from_string(SOL.JUP_MINT_ADDRESS_STR)
    sender_ata = get_associated_token_address(sender, mint)
    dest_ata = str(get_associated_token_address(
        Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR), mint))
    return sender, mint, sender_ata, dest_ata


def _transfer_checked(sender, mint, sender_ata, dest_ata, amount=1, decimals=6):
    return transfer_checked(TransferCheckedParams(
        program_id=TOKEN_PROGRAM_ID, source=sender_ata, mint=mint,
        dest=Pubkey.from_string(dest_ata), owner=sender,
        amount=amount, decimals=decimals))


class TestSPLDonjon:

    def test_no_trusted_name_rejected(self, sol):
        """Name binding. An SPL transfer to an ATA with NO trusted name at all. Showing
        a raw ATA the user cannot recognize is not clear signing, so the app must refuse
        rather than silently sign a recipient the user can't verify."""
        sender, mint, sender_ata, dest_ata = _accounts()
        message = sol.craft_tx([_transfer_checked(sender, mint, sender_ata, dest_ata)],
                               sender)

        with pytest.raises(ExceptionRAPDU) as e:
            with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
                pass
        assert e.value.status == ErrorType.SDK_NOT_SUPPORTED

    def test_paging_material_fields_survive(self, backend, sol, scenario_navigator, navigator,
                                            test_name, navigation_helper, root_pytest_dir):
        """T8-28 paging. In expert mode the app renders the FULL raw account addresses
        (sender, recipient ATA, mint) as long base58 fields, so a single trusted-name SPL
        transfer review spans several pages. scenario_navigator walks every page and the
        golden snapshots pin each one, so a truncation - a field wrapped onto Sign, a
        page-count overflow (IR-F08/F09/F50) - changes the snapshots and fails.
        verify_signature over the exact signed bytes re-asserts the display/signature
        binding for the paged transaction.

        Flex only: this asserts against per-device golden snapshots and the golden set is
        maintained for flex. To extend to stax/apex_p/nano, regenerate snapshots on the full
        device matrix (CI 'Compilation & tests' workflow_dispatch with golden_run 'Open a PR')
        and drop this gate."""
        if backend.device.type != DeviceType.FLEX:
            pytest.skip("paging golden snapshots are maintained for flex only")

        navigation_helper.enable_expert_mode()

        sender, mint, sender_ata, dest_ata = _accounts()
        message = sol.craft_tx(
            [_transfer_checked(sender, mint, sender_ata, dest_ata, amount=123_456)], sender)
        sol.enroll_ata(SOL.JUP_MINT_ADDRESS, dest_ata.encode('utf-8'),
                       SOL.FOREIGN_ADDRESS_STR.encode('utf-8'))

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            scenario_navigator.review_approve(path=root_pytest_dir)

        signature = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message, signature)
