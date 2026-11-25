import pytest
import struct
from ragger.error import ExceptionRAPDU

from solders.pubkey import Pubkey
from solders.instruction import Instruction, AccountMeta
from solders.system_program import transfer, TransferParams

from application_client.solana import ErrorType
from application_client.solana_cmd_builder import SystemInstructionTransfer, SplMemoInstruction, Message, verify_signature, PROGRAM_ID_SYSTEM
from application_client import solana_utils as SOL

class TestMessageSigning:

    def test_solana_simple_transfer_ok_1(self, sol, scenario_navigator, root_pytest_dir):
        from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

        instruction: SystemInstructionTransfer = SystemInstructionTransfer(from_public_key, SOL.FOREIGN_PUBLIC_KEY, SOL.AMOUNT)
        message: bytes = Message([instruction]).serialize()

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            scenario_navigator.review_approve(path=root_pytest_dir)

        signature: bytes = sol.get_async_response().data
        verify_signature(from_public_key, message, signature)


    def test_solana_simple_transfer_ok_2(self, sol, scenario_navigator, root_pytest_dir):
        from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH_2)

        instruction: SystemInstructionTransfer = SystemInstructionTransfer(from_public_key, SOL.FOREIGN_PUBLIC_KEY_2, SOL.AMOUNT_2)
        message: bytes = Message([instruction]).serialize()

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH_2, message):
            scenario_navigator.review_approve(path=root_pytest_dir)

        signature: bytes = sol.get_async_response().data
        verify_signature(from_public_key, message, signature)


    def test_solana_v1_transfer_with_priority_fee(self, sol, scenario_navigator, root_pytest_dir):
        from_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        to_pubkey = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        transfer_instruction = transfer(TransferParams(from_pubkey=from_pubkey, to_pubkey=to_pubkey, lamports=SOL.AMOUNT))
        message: bytes = sol.craft_v1_tx([transfer_instruction],
                                         from_pubkey,
                                         priority_fee=1000000,
                                         compute_unit_limit=450)
        assert message[0] == 0x81

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            scenario_navigator.review_approve(path=root_pytest_dir)

        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message, signature)

    def test_solana_unsupported_message_version(self, sol):
        from_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        to_pubkey = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        transfer_instruction = transfer(TransferParams(from_pubkey=from_pubkey, to_pubkey=to_pubkey, lamports=SOL.AMOUNT))
        message: bytes = bytes([0x82]) + sol.craft_tx([transfer_instruction], from_pubkey)

        with pytest.raises(ExceptionRAPDU) as e:
            with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
                pass
        assert e.value.status == ErrorType.SOLANA_UNSUPPORTED_MESSAGE_VERSION

    def test_solana_transfer_with_memo_ok(self, sol, scenario_navigator, root_pytest_dir):
        from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

        # Longer than the display buffer of the other items, the review must show all of it
        memo = b"Deposit reference 4815162342 for the exchange account of the user, keep it in full"
        empty_memo = b""
        transfer_instruction = SystemInstructionTransfer(from_public_key, SOL.FOREIGN_PUBLIC_KEY, SOL.AMOUNT)
        message: bytes = Message([transfer_instruction, SplMemoInstruction(memo), SplMemoInstruction(empty_memo)]).serialize()

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            scenario_navigator.review_approve(path=root_pytest_dir)

        signature: bytes = sol.get_async_response().data
        verify_signature(from_public_key, message, signature)

    def test_solana_transfer_with_long_memo_details_ok(self, sol, backend, navigation_helper):
        if backend.device.is_nano:
            pytest.skip("A Nano shows a long value on the pages of its own step, without a details page")

        from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

        # Too long for its review page, the review shows it in details pages
        long_memo = b" ".join(b"Line %d of a memo that the review shows in its details pages." % index for index in range(1, 12)) + b" Terminus"
        short_memo = b"Last memo"
        transfer_instruction = SystemInstructionTransfer(from_public_key, SOL.FOREIGN_PUBLIC_KEY, SOL.AMOUNT)
        message: bytes = Message([transfer_instruction, SplMemoInstruction(long_memo), SplMemoInstruction(short_memo)]).serialize()

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            # The title page and the transfer page come before the long memo
            navigation_helper.open_value_details_and_approve(review_swipes=2, last_details_text=r"(?s).*Terminus")

        signature: bytes = sol.get_async_response().data
        verify_signature(from_public_key, message, signature)

    def test_solana_transfer_with_unreviewable_memo_refused(self, sol):
        from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

        # More lines than the review pages can show, the transaction needs blind signing, which is disabled
        unreviewable_memo = b"\n" * 2500
        transfer_instruction = SystemInstructionTransfer(from_public_key, SOL.FOREIGN_PUBLIC_KEY, SOL.AMOUNT)
        message: bytes = Message([transfer_instruction, SplMemoInstruction(unreviewable_memo)]).serialize()

        with pytest.raises(ExceptionRAPDU) as e:
            with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
                pass
        assert e.value.status == ErrorType.SDK_NOT_SUPPORTED

    def test_solana_simple_transfer_refused(self, sol, scenario_navigator, root_pytest_dir):
        from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

        instruction: SystemInstructionTransfer = SystemInstructionTransfer(from_public_key, SOL.FOREIGN_PUBLIC_KEY, SOL.AMOUNT)
        message: bytes = Message([instruction]).serialize()

        with pytest.raises(ExceptionRAPDU) as e:
            with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
                scenario_navigator.review_reject(path=root_pytest_dir)
        assert e.value.status == ErrorType.USER_CANCEL

    def test_system_create_account(self, sol, scenario_navigator, root_pytest_dir):
        from_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        new_account = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        # Use a non-well-known program so the owner is displayed on screen
        owner_program = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)

        create_account = Instruction(
            program_id=Pubkey.from_string(PROGRAM_ID_SYSTEM),
            accounts=[
                AccountMeta(pubkey=from_pubkey, is_signer=True, is_writable=True),
                AccountMeta(pubkey=new_account, is_signer=True, is_writable=True),
            ],
            # SystemCreateAccount: kind(u32) + lamports(u64) + space(u64) + owner(pubkey)
            data=struct.pack("<IQQ", 0, 2000000, 165) + bytes(owner_program),
        )

        message_data = sol.craft_tx([create_account], from_pubkey)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            scenario_navigator.review_approve(path=root_pytest_dir)
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def test_system_create_account_with_seed(self, sol, scenario_navigator, root_pytest_dir):
        from_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        new_account = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        base_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        # Use a well-known program so the owner is NOT displayed on screen
        owner_program = Pubkey.from_string("Stake11111111111111111111111111111111111111")
        seed = b"stake:0"

        create_account_with_seed = Instruction(
            program_id=Pubkey.from_string(PROGRAM_ID_SYSTEM),
            accounts=[
                AccountMeta(pubkey=from_pubkey, is_signer=True, is_writable=True),
                AccountMeta(pubkey=new_account, is_signer=False, is_writable=True),
            ],
            # SystemCreateAccountWithSeed: kind(u32) + base(pubkey) + seed_len(u64) + seed + lamports(u64) + space(u64) + owner(pubkey)
            data=struct.pack("<I", 3)
                + bytes(base_pubkey)
                + struct.pack("<Q", len(seed))
                + seed
                + struct.pack("<QQ", 5000000, 200)
                + bytes(owner_program),
        )

        message_data = sol.craft_tx([create_account_with_seed], from_pubkey)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            scenario_navigator.review_approve(path=root_pytest_dir)
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def test_solana_large_transaction_ok(self, sol, backend, navigation_helper, root_pytest_dir):
        # A transaction larger than the legacy on-chain packet size (1232 bytes) is received across
        # multiple APDU chunks (the reception buffer grows dynamically) and signed. No size cap is
        # enforced on transaction data.
        navigation_helper.enable_blind_signing()
        from_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        # Unrecognized program forces blind signing; the data padding pushes the message past 1232.
        unknown_program = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        big_instruction = Instruction(
            program_id=unknown_program,
            accounts=[AccountMeta(pubkey=from_pubkey, is_signer=False, is_writable=False)],
            data=b"\x00" * 2048,
        )
        message_data = sol.craft_tx([big_instruction], from_pubkey)
        assert len(message_data) > 1232, "test message must exceed the legacy 1232-byte packet size"

        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            navigation_helper.navigate_with_blind_signing_and_accept()
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def test_solana_oversized_transaction_rejected(self, sol):
        # There is no transaction size cap: the only size-based refusal is a reception buffer
        # allocation failure. A message too large for any single allocation is refused cleanly.
        from_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        unknown_program = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        oversized_instruction = Instruction(
            program_id=unknown_program,
            accounts=[AccountMeta(pubkey=from_pubkey, is_signer=False, is_writable=False)],
            data=b"\x00" * 40000,
        )
        message_data = sol.craft_tx([oversized_instruction], from_pubkey)
        with pytest.raises(ExceptionRAPDU) as e:
            with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
                pass
        assert e.value.status == ErrorType.SOLANA_INVALID_MESSAGE_SIZE
    def test_system_allocate_with_seed(self, sol, scenario_navigator, root_pytest_dir):
        base_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        allocated_account = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        # The instruction gives the derived account to this program, the screen must show it
        owner_program = Pubkey.from_string(SOL.CHORUS_ONE_ADDRESS_STR)
        seed = b"attacker:0"

        allocate_with_seed = Instruction(
            program_id=Pubkey.from_string(PROGRAM_ID_SYSTEM),
            accounts=[
                AccountMeta(pubkey=allocated_account, is_signer=False, is_writable=True),
                AccountMeta(pubkey=base_pubkey, is_signer=True, is_writable=False),
            ],
            # SystemAllocateWithSeed: kind(u32) + base(pubkey) + seed_len(u64) + seed + space(u64) + owner(pubkey)
            data=struct.pack("<I", 9)
                + bytes(base_pubkey)
                + struct.pack("<Q", len(seed))
                + seed
                + struct.pack("<Q", 200)
                + bytes(owner_program),
        )

        message_data = sol.craft_tx([allocate_with_seed], base_pubkey)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            scenario_navigator.review_approve(path=root_pytest_dir)
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def test_system_allocate_with_seed_refused(self, sol, scenario_navigator, root_pytest_dir):
        base_pubkey = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)
        allocated_account = Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR)
        owner_program = Pubkey.from_string(SOL.CHORUS_ONE_ADDRESS_STR)
        seed = b"attacker:0"

        allocate_with_seed = Instruction(
            program_id=Pubkey.from_string(PROGRAM_ID_SYSTEM),
            accounts=[
                AccountMeta(pubkey=allocated_account, is_signer=False, is_writable=True),
                AccountMeta(pubkey=base_pubkey, is_signer=True, is_writable=False),
            ],
            data=struct.pack("<I", 9)
                + bytes(base_pubkey)
                + struct.pack("<Q", len(seed))
                + seed
                + struct.pack("<Q", 200)
                + bytes(owner_program),
        )

        message_data = sol.craft_tx([allocate_with_seed], base_pubkey)
        with pytest.raises(ExceptionRAPDU) as e:
            with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
                scenario_navigator.review_reject(path=root_pytest_dir)
        assert e.value.status == ErrorType.USER_CANCEL
