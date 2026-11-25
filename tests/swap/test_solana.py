import pytest
import struct
import base58
from hashlib import sha256
from ragger.error import ExceptionRAPDU

from ledger_app_clients.exchange.test_runner import ExchangeTestRunner, ALL_TESTS_EXCEPT_MEMO_AND_THORSWAP, ALL_TESTS_EXCEPT_MEMO_THORSWAP_AND_FEES
from ledger_app_clients.exchange.client import PayinExtraDataID
from application_client.solana import SolanaClient, ErrorType
from application_client.solana_cmd_builder import SystemInstructionTransfer, ComputeBudgetInstructionSetComputeUnitLimit, ComputeBudgetInstructionSetComputeUnitPrice, SplMemoInstruction, verify_signature
from application_client.solana_cmd_builder import ComputeBudgetInstructionType, PROGRAM_ID_COMPUTE_BUDGET
from application_client.solana_cmd_builder import Message as MessageCustom
from application_client.solana_utils import sol_to_lamports, lamports_to_bytes
from application_client import solana_utils as SOL

from . import cal_helper as cal

from solders.pubkey import Pubkey
from spl.token.constants import TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID
from spl.token.instructions import transfer_checked, get_associated_token_address, create_associated_token_account
from spl.token.models import TransferCheckedParams
from solders.instruction import Instruction, AccountMeta
from solders.system_program import transfer, TransferParams

# A bit hacky but way less hassle than actually writing an actual address decoder
SOLANA_ADDRESS_DECODER = {
    SOL.FOREIGN_ADDRESS: SOL.FOREIGN_PUBLIC_KEY,
    SOL.FOREIGN_ADDRESS_2: SOL.FOREIGN_PUBLIC_KEY_2,
}

FEES = sol_to_lamports(0.002123)
FEES_BYTES = lamports_to_bytes(FEES)

FEES_2 = sol_to_lamports(0.005543)
FEES_2_BYTES = lamports_to_bytes(FEES_2)

# Network fee of one signature
FEE_LAMPORTS_PER_SIGNATURE = 5000

# unit_price is in micro lamports, so this budget costs COMPUTE_UNIT_PRICE lamports of priority fee
COMPUTE_UNIT_LIMIT = 1_000_000
COMPUTE_UNIT_PRICE = 1_000
COMPUTE_BUDGET_PROGRAM_ID = Pubkey.from_string(PROGRAM_ID_COMPUTE_BUDGET)

TRANSFER_FEE_EXTENSION = 26
TRANSFER_CHECKED_WITH_FEE = 1
TRANSFER_CHECKED = 12

UNSUPPORTED_MESSAGE_VERSION_BYTE = 0x82
# Three signer and readonly counts, then a one-byte account count
LEGACY_MESSAGE_HEADER_LENGTH = 4

# ExchangeTestRunner implementation for Solana
class GenericSolanaTests(ExchangeTestRunner):
    currency_configuration = cal.SOL_CURRENCY_CONFIGURATION
    valid_destination_1 = SOL.FOREIGN_ADDRESS
    valid_destination_2 = SOL.FOREIGN_ADDRESS_2
    valid_refund = SOL.OWNED_ADDRESS
    valid_send_amount_1 = SOL.AMOUNT
    valid_send_amount_2 = SOL.AMOUNT_2
    valid_fees_1 = FEES
    valid_fees_2 = FEES_2
    fake_refund = SOL.FOREIGN_ADDRESS
    fake_payout = SOL.FOREIGN_ADDRESS
    signature_refusal_error_code = ErrorType.SOLANA_SUMMARY_FINALIZE_FAILED
    invalid_payin_extra_data = PayinExtraDataID.EVM_CALLDATA.to_bytes(1, byteorder='big') + sha256(b"wrong").digest()

    partner_name = "Partner name"
    fund_user_id = "Daft Punk"
    fund_account_name = "Account 0"

    sender_public_key = Pubkey.from_string(SOL.OWNED_ADDRESS_STR)

    def perform_final_tx(self, destination, send_amount, fees, memo):
        decoded_destination = SOLANA_ADDRESS_DECODER[destination]
        instruction: SystemInstructionTransfer = SystemInstructionTransfer(SOL.OWNED_PUBLIC_KEY, decoded_destination, send_amount)
        message: bytes = MessageCustom([instruction]).serialize()
        sol = SolanaClient(self.backend)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message, signature)


# Use a class to reuse the same Speculos instance
class TestsSolana:

    @pytest.mark.parametrize('test_to_run', ALL_TESTS_EXCEPT_MEMO_THORSWAP_AND_FEES)
    def test_solana(self, backend, exchange_navigation_helper, test_to_run):
        GenericSolanaTests(backend, exchange_navigation_helper).run_test(test_to_run)

    def test_solana_unsupported_extra_data(self, backend, exchange_navigation_helper):
        GenericSolanaTests(backend, exchange_navigation_helper).run_test("thorswap_invalid_type")

# ExchangeTestRunner implementation for Solana
class SolanaPriorityFeesTests(GenericSolanaTests):
    def perform_final_tx(self, destination, send_amount, fees, memo):
        decoded_destination = SOLANA_ADDRESS_DECODER[destination]
        # max_priority_fee = ceil(unit_price * unit_limit / MICRO_LAMPORT_MULTIPLIER)
        # With unit_limit = MICRO_LAMPORT_MULTIPLIER, max_priority_fee = unit_price
        unit_limit = 1_000_000
        unit_price = fees
        computeUnitLimit: ComputeBudgetInstructionSetComputeUnitLimit = ComputeBudgetInstructionSetComputeUnitLimit(unit_limit)
        computeUnitPrice: ComputeBudgetInstructionSetComputeUnitPrice = ComputeBudgetInstructionSetComputeUnitPrice(unit_price)
        instruction: SystemInstructionTransfer = SystemInstructionTransfer(SOL.OWNED_PUBLIC_KEY, decoded_destination, send_amount)
        message: bytes = MessageCustom([computeUnitLimit, computeUnitPrice, instruction]).serialize()
        sol = SolanaClient(self.backend)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message, signature)


# Use a class to reuse the same Speculos instance
class TestsSolanaPriorityFees:
    @pytest.mark.parametrize('test_to_run', ALL_TESTS_EXCEPT_MEMO_AND_THORSWAP)
    def test_solana_priority_fees(self, backend, exchange_navigation_helper, test_to_run):
        SolanaPriorityFeesTests(backend, exchange_navigation_helper).run_test(test_to_run)

class SolanaV1PriorityFeesTests(GenericSolanaTests):
    def perform_final_tx(self, destination, send_amount, fees, memo):
        # A V1 message gives its priority fee in lamports
        decoded_destination = Pubkey.from_bytes(SOLANA_ADDRESS_DECODER[destination])
        transfer_instruction = transfer(TransferParams(from_pubkey=self.sender_public_key,
                                                       to_pubkey=decoded_destination,
                                                       lamports=send_amount))
        sol = SolanaClient(self.backend)
        message = sol.craft_v1_tx([transfer_instruction],
                                  self.sender_public_key,
                                  priority_fee=fees)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message, signature)


# Use a class to reuse the same Speculos instance
class TestsSolanaV1PriorityFees:
    @pytest.mark.parametrize('test_to_run', ['swap_valid_1', 'swap_wrong_fees'])
    def test_solana_v1_priority_fees(self, backend, exchange_navigation_helper, test_to_run):
        SolanaV1PriorityFeesTests(backend, exchange_navigation_helper).run_test(test_to_run)

class SolanaInvalidMessageTests(GenericSolanaTests):
    def _send_transfer_message(self, destination, send_amount, extra_instructions, transform_message):
        decoded_destination = SOLANA_ADDRESS_DECODER[destination]
        instruction: SystemInstructionTransfer = SystemInstructionTransfer(SOL.OWNED_PUBLIC_KEY, decoded_destination, send_amount)
        message: bytes = transform_message(MessageCustom([instruction] + extra_instructions).serialize())
        sol = SolanaClient(self.backend)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            pass

    def perform_final_tx_unsupported_version(self, destination, send_amount, fees, memo):
        self._send_transfer_message(destination, send_amount, [], lambda message: bytes([UNSUPPORTED_MESSAGE_VERSION_BYTE]) + message)

    def perform_final_tx_truncated_header(self, destination, send_amount, fees, memo):
        # The header announces accounts that the message does not contain
        self._send_transfer_message(destination, send_amount, [], lambda message: message[:LEGACY_MESSAGE_HEADER_LENGTH])

    def perform_final_tx_with_memo(self, destination, send_amount, fees, memo):
        # Exchange gives no memo to compare with, so a swap transaction that carries one is refused
        self._send_transfer_message(destination, send_amount, [SplMemoInstruction(b"memo")], lambda message: message)


class TestsSolanaInvalidMessage:
    @pytest.mark.parametrize('fault_test_to_run', [
        "perform_final_tx_unsupported_version",
        "perform_final_tx_truncated_header",
        "perform_final_tx_with_memo",
    ])
    def test_solana_invalid_message_returns_to_exchange(self, backend, exchange_navigation_helper, fault_test_to_run):
        test_class = SolanaInvalidMessageTests(backend, exchange_navigation_helper)
        test_class.perform_final_tx = getattr(test_class, fault_test_to_run)
        test_class.perform_valid_swap_from_custom(test_class.valid_destination_1,
                                                  test_class.valid_send_amount_1,
                                                  test_class.valid_fees_1,
                                                  test_class.valid_destination_memo_1)
        with pytest.raises(ExceptionRAPDU) as e:
            test_class.perform_coin_specific_final_tx(test_class.valid_destination_1,
                                                      test_class.valid_send_amount_1,
                                                      test_class.valid_fees_1,
                                                      test_class.valid_destination_memo_1)
        assert e.value.status == test_class.signature_refusal_error_code
        test_class.assert_exchange_is_started()

class SPLTokenTests(GenericSolanaTests):
    currency_configuration = cal.SOL_USDC_CURRENCY_CONFIGURATION

    valid_destination_1 = "JA2zDGUjCJePxBWbW895rMPUSBPPU15Q5UbqspezSzwF"
    valid_destination_2 = str(
        get_associated_token_address(
            Pubkey.from_string(SOL.FOREIGN_ADDRESS_2_STR),
            Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR)
        )
    )
    valid_refund = SOL.OWNED_ADDRESS

    valid_send_amount_1 = SOL.AMOUNT
    valid_send_amount_2 = SOL.AMOUNT_2
    valid_fees_1 = FEES
    valid_fees_2 = FEES_2
    fake_refund = SOL.FOREIGN_ADDRESS_STR
    fake_payout = SOL.FOREIGN_ADDRESS_STR
    signature_refusal_error_code = ErrorType.SOLANA_SUMMARY_FINALIZE_FAILED

    # Signs a create destination account plus transfer message, prefixed by the given instructions
    def _perform_final_tx_with_leading_instructions(self, destination, send_amount, leading_instructions):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR)
            )
        )

        sender_ata = get_associated_token_address(self.sender_public_key, Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR))

        # Create the transaction

        create_instruction = create_associated_token_account(
            payer=sender_ata,
            owner=Pubkey.from_string(destination),
            mint=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
        )
        transfer_instruction = transfer_checked(
            TransferCheckedParams(
                program_id=TOKEN_PROGRAM_ID,
                source=sender_ata,
                mint=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                dest=Pubkey.from_string(destination_ata),
                owner=self.sender_public_key,
                amount=send_amount,
                decimals=6  # Number of decimals for USDC token
            )
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx(leading_instructions + [create_instruction, transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.USDC_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def perform_final_tx(self, destination, send_amount, fees, memo):
        self._perform_final_tx_with_leading_instructions(destination, send_amount, [])

# Use a class to reuse the same Speculos instance
class TestsSPLToken:
    @pytest.mark.parametrize('test_to_run', ALL_TESTS_EXCEPT_MEMO_THORSWAP_AND_FEES)
    def test_solana_spl_token(self, backend, exchange_navigation_helper, test_to_run):
        SPLTokenTests(backend, exchange_navigation_helper).run_test(test_to_run)


# The message of SPLTokenTests creates the destination token account and carries no ComputeBudget
# instruction, so the application sums no SOL and a fee that only covers the network signatures is
# a valid Exchange fee. The rent of the created account is not summed.
class SPLTokenCreateNetworkFeeOnlyTests(SPLTokenTests):
    valid_fees_1 = FEE_LAMPORTS_PER_SIGNATURE


# Same message plus a ComputeBudget whose priority fee is above the fee validated by Exchange.
class SPLTokenCreateFeeBelowComputeBudgetTests(SPLTokenTests):
    valid_fees_1 = COMPUTE_UNIT_PRICE - 1

    def perform_final_tx(self, destination, send_amount, fees, memo):
        unit_limit = Instruction(
            program_id=COMPUTE_BUDGET_PROGRAM_ID,
            accounts=[],
            data=struct.pack("<BI", ComputeBudgetInstructionType.SetComputeUnitLimit, COMPUTE_UNIT_LIMIT),
        )
        unit_price = Instruction(
            program_id=COMPUTE_BUDGET_PROGRAM_ID,
            accounts=[],
            data=struct.pack("<BQ", ComputeBudgetInstructionType.SetComputeUnitPrice, COMPUTE_UNIT_PRICE),
        )
        self._perform_final_tx_with_leading_instructions(destination, send_amount, [unit_limit, unit_price])


class TestsSPLTokenCreate:
    def test_solana_spl_token_create_with_network_fee_only(self, backend, exchange_navigation_helper):
        SPLTokenCreateNetworkFeeOnlyTests(backend, exchange_navigation_helper).run_test("swap_valid_1")

    def test_solana_spl_token_create_refuses_fee_below_compute_budget(self, backend, exchange_navigation_helper):
        with pytest.raises(ExceptionRAPDU) as e:
            test_class = SPLTokenCreateFeeBelowComputeBudgetTests(backend, exchange_navigation_helper)
            test_class.run_test("swap_valid_1")
        assert e.value.status == test_class.signature_refusal_error_code


# An SPL transfer accepts a delegate as authority, so the device key can move a token account it
# does not own. The debited account must be the canonical ATA of the signer.
class SPLTokenDelegatedSourceTests(SPLTokenTests):
    def perform_final_tx(self, destination, send_amount, fees, memo):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR)
            )
        )

        # A token account of the same mint owned by somebody else, delegated to the device key
        delegated_source = get_associated_token_address(
            Pubkey.from_string(SOL.FOREIGN_ADDRESS_STR),
            Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR)
        )

        transfer_instruction = transfer_checked(
            TransferCheckedParams(
                program_id=TOKEN_PROGRAM_ID,
                source=delegated_source,
                mint=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                dest=Pubkey.from_string(destination_ata),
                owner=self.sender_public_key,
                amount=send_amount,
                decimals=6  # Number of decimals for USDC token
            )
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx([transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.USDC_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)


class TestsSPLTokenDelegatedSource:
    def test_solana_spl_token_refuses_delegated_source(self, backend, exchange_navigation_helper):
        with pytest.raises(ExceptionRAPDU) as e:
            test_class = SPLTokenDelegatedSourceTests(backend, exchange_navigation_helper)
            test_class.run_test("swap_valid_1")
        assert e.value.status == test_class.signature_refusal_error_code


# Wrapped SOL has the same ticker as the native coin. The Exchange parameters give the asset kind,
# so the swap must use an SPL transfer of the wrapped SOL mint.
class WrappedSolTests(SPLTokenTests):
    currency_configuration = cal.SOL_WSOL_CURRENCY_CONFIGURATION

    valid_destination_2 = str(
        get_associated_token_address(
            Pubkey.from_string(SOL.FOREIGN_ADDRESS_2_STR),
            Pubkey.from_string(SOL.WSOL_MINT_ADDRESS_STR)
        )
    )

    def perform_final_tx(self, destination, send_amount, fees, memo):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.WSOL_MINT_ADDRESS_STR)
            )
        )
        sender_ata = get_associated_token_address(self.sender_public_key, Pubkey.from_string(SOL.WSOL_MINT_ADDRESS_STR))

        transfer_instruction = transfer_checked(
            TransferCheckedParams(
                program_id=TOKEN_PROGRAM_ID,
                source=sender_ata,
                mint=Pubkey.from_string(SOL.WSOL_MINT_ADDRESS_STR),
                dest=Pubkey.from_string(destination_ata),
                owner=self.sender_public_key,
                amount=send_amount,
                decimals=9  # Number of decimals for the wrapped SOL token
            )
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx([transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.WSOL_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    # A System Program transfer moves native lamports, not the approved token. It must be refused.
    def perform_final_tx_native_transfer(self, destination, send_amount, fees, memo):
        instruction: SystemInstructionTransfer = SystemInstructionTransfer(SOL.OWNED_PUBLIC_KEY, base58.b58decode(destination), send_amount)
        message: bytes = MessageCustom([instruction]).serialize()
        sol = SolanaClient(self.backend)
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message, signature)


# Use a class to reuse the same Speculos instance
class TestsWrappedSol:
    def test_solana_wrapped_sol_spl_transfer(self, backend, exchange_navigation_helper):
        WrappedSolTests(backend, exchange_navigation_helper).run_test("swap_valid_1")

    def test_solana_wrapped_sol_refuses_native_transfer(self, backend, exchange_navigation_helper):
        with pytest.raises(ExceptionRAPDU) as e:
            test_class = WrappedSolTests(backend, exchange_navigation_helper)
            test_class.perform_final_tx = test_class.perform_final_tx_native_transfer
            test_class.run_test("swap_valid_1")
        assert e.value.status == test_class.signature_refusal_error_code

class SPLToken2022Tests(SPLTokenTests):
    def perform_final_tx(self, destination, send_amount, fees, memo):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                token_program_id=TOKEN_2022_PROGRAM_ID,
            )
        )
        sender_ata = get_associated_token_address(
            self.sender_public_key,
            Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
            token_program_id=TOKEN_2022_PROGRAM_ID,
        )

        accounts = [
            AccountMeta(pubkey=sender_ata, is_signer=False, is_writable=True),
            AccountMeta(pubkey=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR), is_signer=False, is_writable=False),
            AccountMeta(pubkey=Pubkey.from_string(destination_ata), is_signer=False, is_writable=True),
            AccountMeta(pubkey=self.sender_public_key, is_signer=True, is_writable=False),
        ]
        transfer_instruction = Instruction(
            program_id=TOKEN_2022_PROGRAM_ID,
            accounts=accounts,
            data=struct.pack("<BBQBQ", TRANSFER_FEE_EXTENSION, TRANSFER_CHECKED_WITH_FEE, send_amount, 6, 0)
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx([transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.USDC_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def perform_final_tx_with_transfer_fees(self, destination, send_amount, fees, memo):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                token_program_id=TOKEN_2022_PROGRAM_ID,
            )
        )
        sender_ata = get_associated_token_address(
            self.sender_public_key,
            Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
            token_program_id=TOKEN_2022_PROGRAM_ID,
        )

        accounts = [
            AccountMeta(pubkey=sender_ata, is_signer=False, is_writable=True),
            AccountMeta(pubkey=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR), is_signer=False, is_writable=False),
            AccountMeta(pubkey=Pubkey.from_string(destination_ata), is_signer=False, is_writable=True),
            AccountMeta(pubkey=self.sender_public_key, is_signer=True, is_writable=False),
        ]
        transfer_instruction = Instruction(
            program_id=TOKEN_2022_PROGRAM_ID,
            accounts=accounts,
            data=struct.pack("<BBQBQ", TRANSFER_FEE_EXTENSION, TRANSFER_CHECKED_WITH_FEE, send_amount, 6, 767)
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx([transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.USDC_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def perform_final_tx_with_unknown_transfer_fees(self, destination, send_amount, fees, memo):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                token_program_id=TOKEN_2022_PROGRAM_ID,
            )
        )
        sender_ata = get_associated_token_address(
            self.sender_public_key,
            Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
            token_program_id=TOKEN_2022_PROGRAM_ID,
        )

        # Create the transaction
        transfer_instruction = transfer_checked(
            TransferCheckedParams(
                program_id=TOKEN_2022_PROGRAM_ID,
                source=sender_ata,
                mint=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                dest=Pubkey.from_string(destination_ata),
                owner=self.sender_public_key,
                amount=send_amount,
                decimals=6  # Number of decimals for USDC token
            )
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx([transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.USDC_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

    def perform_final_tx_with_transfer_hook(self, destination, send_amount, fees, memo):
        destination_ata = str(
            get_associated_token_address(
                Pubkey.from_string(destination),
                Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
                token_program_id=TOKEN_2022_PROGRAM_ID,
            )
        )
        sender_ata = get_associated_token_address(
            self.sender_public_key,
            Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR),
            token_program_id=TOKEN_2022_PROGRAM_ID,
        )
        hook_account = Pubkey.from_string("FcheSyMboM2FKxieZPsT7r69s5UunZiK8tNSmSKts92i")

        accounts = [
            AccountMeta(pubkey=sender_ata, is_signer=False, is_writable=True),
            AccountMeta(pubkey=Pubkey.from_string(SOL.USDC_MINT_ADDRESS_STR), is_signer=False, is_writable=False),
            AccountMeta(pubkey=Pubkey.from_string(destination_ata), is_signer=False, is_writable=True),
            AccountMeta(pubkey=self.sender_public_key, is_signer=True, is_writable=False),
            AccountMeta(pubkey=hook_account, is_signer=False, is_writable=True),
        ]
        transfer_instruction = Instruction(
            program_id=TOKEN_2022_PROGRAM_ID,
            accounts=accounts,
            data=struct.pack("<BBQBQ", TRANSFER_FEE_EXTENSION, TRANSFER_CHECKED_WITH_FEE, send_amount, 6, 0)
        )

        sol = SolanaClient(self.backend)
        message_data = sol.craft_tx([transfer_instruction], self.sender_public_key)
        sol.enroll_ata(SOL.USDC_MINT_ADDRESS, destination_ata.encode('utf-8'), destination.encode('utf-8'))
        with sol.send_async_sign_message(SOL.SOL_PACKED_DERIVATION_PATH, message_data):
            pass
        signature: bytes = sol.get_async_response().data
        verify_signature(SOL.OWNED_PUBLIC_KEY, message_data, signature)

# Use a class to reuse the same Speculos instance
class TestsSPLToken2022:
    @pytest.mark.parametrize('test_to_run', ALL_TESTS_EXCEPT_MEMO_THORSWAP_AND_FEES)
    def test_solana_spl_token_2022(self, backend, exchange_navigation_helper, test_to_run):
        SPLToken2022Tests(backend, exchange_navigation_helper).run_test(test_to_run)

    def test_solana_spl_token_2022_token_fees(self, backend, exchange_navigation_helper):
        with pytest.raises(ExceptionRAPDU) as e:
            test_class = SPLToken2022Tests(backend, exchange_navigation_helper)
            test_class.perform_final_tx = test_class.perform_final_tx_with_transfer_fees
            test_class.run_test("swap_valid_1")
        assert e.value.status == test_class.signature_refusal_error_code

    def test_solana_spl_token_2022_unknown_token_fees(self, backend, exchange_navigation_helper):
        with pytest.raises(ExceptionRAPDU) as e:
            test_class = SPLToken2022Tests(backend, exchange_navigation_helper)
            test_class.perform_final_tx = test_class.perform_final_tx_with_unknown_transfer_fees
            test_class.run_test("swap_valid_1")
        assert e.value.status == test_class.signature_refusal_error_code

    def test_solana_spl_token_2022_token_hook(self, backend, exchange_navigation_helper):
        with pytest.raises(ExceptionRAPDU) as e:
            test_class = SPLToken2022Tests(backend, exchange_navigation_helper)
            test_class.perform_final_tx = test_class.perform_final_tx_with_transfer_hook
            test_class.run_test("swap_valid_1")
        assert e.value.status == test_class.signature_refusal_error_code
