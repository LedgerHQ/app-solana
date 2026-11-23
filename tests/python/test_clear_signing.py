import hashlib
import struct

import base58

import pytest

from ragger.error import ExceptionRAPDU
from ragger.navigator import NavInsID

from solders.pubkey import Pubkey
from solders.hash import Hash
from solders.instruction import Instruction, AccountMeta
from spl.token.constants import TOKEN_2022_PROGRAM_ID
from spl.token.instructions import get_associated_token_address

from application_client.solana import (SolanaClient, INS, CLA, P2_NONE, P1_NON_CONFIRM, ErrorType,
                                      TokenAccountStateTag, AltResolutionTag, EnumVariantTag,
                                      InstructionInfoTag, ValueTag, AccountConstraint,
                                      build_account_schema, pack_account_constraint)
from application_client.solana_signing_partners import GENERIC_CLEAR_SIGNING_PARTNER
from application_client.solana_cmd_builder import verify_signature, V0OffchainMessage
from application_client.tlv import format_tlv
from application_client import solana_utils as SOL


# DISPLAY_FIELD / PARAM / VALUE source tag values (spec/device/tlv_structs.md)
DISPLAY_FIELD_TAG_VERSION = 0x00
DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE = 0x01
DISPLAY_FIELD_TAG_NAME = 0x02
DISPLAY_FIELD_TAG_PARAM_TYPE = 0x03
DISPLAY_FIELD_TAG_PARAM = 0x04
PARAM_TYPE_RAW = 0x00
PARAM_TYPE_AMOUNT = 0x01
PARAM_TYPE_TOKEN_AMOUNT = 0x02
PARAM_TYPE_DATETIME = 0x03
PARAM_TYPE_DURATION = 0x04
PARAM_TYPE_UNIT = 0x05
PARAM_TYPE_ENUM = 0x06
PARAM_TYPE_TRUSTED_NAME = 0x07
PARAM_TYPE_ACCOUNT = 0x08
PARAM_TYPE_STRING = 0x09
PARAM_TAG_VERSION = 0x00
PARAM_TAG_VALUE = 0x01
PARAM_TAG_DECIMALS = 0x02  # PARAM_AMOUNT tag for decimals
PARAM_TAG_IS_NATIVE = 0x04  # PARAM_TOKEN_AMOUNT tag for is_native flag
PARAM_AMOUNT_TAG_MAX_LABEL = 0x03  # PARAM_AMOUNT MAX_LABEL sentinel string
PARAM_TOKEN_TAG_MAX_LABEL = 0x05   # PARAM_TOKEN_AMOUNT MAX_LABEL sentinel string
PARAM_ENUM_TAG_SKIP_INNER = 0x02   # PARAM_ENUM 1=render variant name only
PARAM_DATETIME_TAG_TICKS = 0x02       # PARAM_DATETIME ticks-per-second (BE uint)
PARAM_UNIT_TAG_SYMBOL = 0x02
PARAM_UNIT_TAG_DECIMALS = 0x03
PARAM_UNIT_TAG_PREFIX = 0x04          # PARAM_UNIT 1=symbol before value
PARAM_STRING_TAG_ENCODING = 0x02
PARAM_STRING_TAG_SLICE_KIND = 0x03    # PARAM_STRING slice kind (bounded/sized)
PARAM_STRING_TAG_SLICE_START = 0x04   # PARAM_STRING slice start (BE u16)
PARAM_STRING_TAG_SLICE_END = 0x05     # PARAM_STRING bounded slice end (BE u16)
PARAM_STRING_TAG_SLICE_SIZE = 0x06    # PARAM_STRING sized slice size (BE u16)
PARAM_STRING_TAG_SLICE_REVERSED = 0x07  # PARAM_STRING sized slice from tail
PARAM_STRING_TAG_SLICE_APPLIES_TO = 0x08  # PARAM_STRING 0=formatted, 1=source
STRING_ENCODING_ASCII = 0x00
STRING_ENCODING_UTF8 = 0x01
STRING_ENCODING_BASE58 = 0x02
STRING_ENCODING_BASE64 = 0x03
STRING_ENCODING_HEX = 0x04
SLICE_KIND_BOUNDED = 0x00
SLICE_KIND_SIZED = 0x01
SLICE_APPLIES_TO_FORMATTED = 0x00
SLICE_APPLIES_TO_SOURCE = 0x01
PARAM_TOKEN_TAG_TOKEN = 0x02     # PARAM_TOKEN_AMOUNT tag for the TOKEN reference (VALUE)
PARAM_TOKEN_TAG_DECIMALS = 0x03  # PARAM_TOKEN_AMOUNT tag for the DECIMALS override (VALUE)
PARAM_TRUSTED_NAME_TAG_TYPES = 0x02   # PARAM_TRUSTED_NAME allowed TrustedNameType list
PARAM_TRUSTED_NAME_TAG_SOURCES = 0x03  # PARAM_TRUSTED_NAME allowed TrustedNameSource list
TRUSTED_NAME_TYPE_SMART_CONTRACT = 0x02
TRUSTED_NAME_TYPE_TOKEN = 0x04
TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST = 0x01
VALUE_SOURCE_ARGUMENT_PATH = 0x00
VALUE_SOURCE_ACCOUNT_PATH = 0x01
VALUE_SOURCE_CONSTANT = 0x02
IDL_KIND_U8 = 0x01
IDL_KIND_U32 = 0x03
IDL_KIND_U64 = 0x04
IDL_KIND_U128 = 0x05
IDL_KIND_I32 = 0x08
IDL_KIND_I64 = 0x09
IDL_KIND_I128 = 0x0A
IDL_KIND_F32 = 0x0B
IDL_KIND_F64 = 0x0C
IDL_KIND_SHORT_U16 = 0x0D
IDL_KIND_BOOL_U16 = 0x0F
IDL_KIND_PUBKEY_32 = 0x11
IDL_KIND_BYTES_FIXED = 0x12
IDL_KIND_STRING_PREFIXED = 0x14
IDL_KIND_STRUCT = 0x20
IDL_KIND_OPTION_DYNAMIC = 0x22
IDL_KIND_ARRAY_PREFIXED = 0x26
SUBSTRUCTURE_TYPE_DISPLAY_FIELD = 0x00
SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT = 0x01
SUBSTRUCTURE_TYPE_HIDE_RULE = 0x02
SUBSTRUCTURE_TYPE_ACCOUNT_RESET = 0x03

# VALUE_FLOW_PORT / HIDE_RULE / ACCOUNT_RESET tag values (spec/device/tlv_structs.md)
VFP_TAG_VERSION = 0x00
VFP_TAG_SUBSTRUCT_TYPE = 0x01
VFP_TAG_DIRECTION = 0x02
VFP_TAG_ACCOUNT_INDEX = 0x03
VFP_TAG_VALUE_KIND = 0x04
VFP_TAG_AMOUNT_VALUE = 0x05
VFP_TAG_TOKEN_VALUE = 0x06
VFP_TAG_ACTIVE_WHEN = 0x07
VFP_TAG_STRATEGY = 0x08
PORT_DIRECTION_INPUT = 0x00
PORT_DIRECTION_OUTPUT = 0x01
PORT_VALUE_KIND_NATIVE = 0x00
PORT_VALUE_KIND_SPL_TOKEN = 0x01
AMOUNT_VALUE_TAG_KIND = 0x01
AMOUNT_VALUE_TAG_VALUE = 0x02
AMOUNT_KIND_NUMERIC = 0x00
AMOUNT_KIND_BALANCE = 0x01
TOKEN_VALUE_TAG_KIND = 0x01
TOKEN_VALUE_TAG_VALUE = 0x02
TOKEN_VALUE_TAG_ACCOUNT = 0x03
TOKEN_VALUE_TAG_FALLBACK = 0x04
TOKEN_KIND_DIRECT = 0x00
TOKEN_KIND_RESOLVE = 0x01
TOKEN_KIND_NULL = 0x02
TOKEN_KIND_NATIVE = 0x03
OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID = 0x00
OPTIONAL_ACCOUNT_STRATEGY_OMITTED = 0x01
PARAM_ACCOUNT_TAG_STRATEGY = 0x02
HIDE_RULE_TAG_VERSION = 0x00
HIDE_RULE_TAG_SUBSTRUCT_TYPE = 0x01
HIDE_RULE_TAG_RULE_SET_INDEX = 0x02
HIDE_RULE_TAG_TARGET = 0x03
HIDE_RULE_TAG_CONDITION = 0x04
HIDE_CONDITION_IS_SIGNER = 0x01
HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE = 0x02
HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE = 0x04
ACCOUNT_RESET_TAG_VERSION = 0x00
ACCOUNT_RESET_TAG_SUBSTRUCT_TYPE = 0x01
ACCOUNT_RESET_TAG_ACCOUNT_INDEX = 0x02
ACCOUNT_RESET_TAG_REQUIRE_ZERO = 0x03
ACCOUNT_RESET_TAG_RESET_VALUE = 0x04
ACCOUNT_RESET_TAG_RESET_SCOPE = 0x05
ACCOUNT_RESET_TAG_VALUE_KIND = 0x06
ACCOUNT_RESET_TAG_TOKEN = 0x07
ACCOUNT_RESET_TAG_REQUIRE_NATIVE_ZERO = 0x08
RESET_SCOPE_TAG_PROGRAM_ID = 0x01
RESET_SCOPE_TAG_DISCRIMINATOR = 0x02
RESET_SCOPE_TAG_WITNESS_RESET_INDEX = 0x03
RESET_SCOPE_TAG_WITNESS_CONSUMER = 0x04


def _substructures_hash(substructures: list) -> bytes:
    """SUBSTRUCTURES_HASH over (type, tlv) pairs in streamed order."""
    digest = hashlib.sha256()
    for substructure_type, tlv in substructures:
        # The type and the length frame each TLV, so the hash commits to each substructure type
        # and boundary. The CAL tooling and the device both use this framing, see
        # spec/device/tlv_structs.md#substructure-framing.
        digest.update(bytes([substructure_type]))
        digest.update(len(tlv).to_bytes(4, "big"))
        digest.update(tlv)
    return digest.digest()


def _display_fields_hash(*display_fields: bytes) -> bytes:
    """SUBSTRUCTURES_HASH for a template whose substructures are all DISPLAY_FIELDs."""
    return _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, tlv) for tlv in display_fields])


def _begin_session(sol: SolanaClient, message: bytes) -> None:
    """Open a clear-signing context by sending START GENERIC CLEAR SIGNING SESSION (0x0A)."""
    sol.start_generic_clear_signing_session(SOL.SOL_PACKED_DERIVATION_PATH, message)


def _wipe_session(sol: SolanaClient) -> None:
    """End a partial clear-signing flow. A garbage APDU is rejected with 0x6d00 and, on that error
    reply, the app wipes the parked session and delayed-sign fingerprint so nothing lingers."""
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.send_false_apdu()
    assert exc_info.value.status == ErrorType.UNIMPLEMENTED_INSTRUCTION


def _craft_single_instruction_message(sol: SolanaClient, program_id: bytes, data: bytes) -> bytes:
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    instruction = Instruction(
        program_id=Pubkey.from_bytes(program_id),
        accounts=[AccountMeta(pubkey=sender, is_signer=True, is_writable=True)],
        data=data,
    )
    return sol.craft_tx([instruction], sender)


def _craft_instruction_with_accounts(sol: SolanaClient, program_id: bytes, data: bytes,
                                     extra_accounts: list) -> bytes:
    """Build a message with one instruction carrying extra non-signer accounts."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    accounts = [AccountMeta(pubkey=sender, is_signer=True, is_writable=True)]
    for pubkey_bytes in extra_accounts:
        accounts.append(AccountMeta(pubkey=Pubkey.from_bytes(pubkey_bytes),
                                    is_signer=False, is_writable=True))
    instruction = Instruction(
        program_id=Pubkey.from_bytes(program_id),
        accounts=accounts,
        data=data,
    )
    return sol.craft_tx([instruction], sender)


def _craft_instruction_with_readonly_accounts(sol: SolanaClient, program_id: bytes, data: bytes,
                                              extra_accounts: list) -> bytes:
    """Build a message with one instruction carrying extra readonly non-signer accounts."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    accounts = [AccountMeta(pubkey=sender, is_signer=True, is_writable=True)]
    for pubkey_bytes in extra_accounts:
        accounts.append(AccountMeta(pubkey=Pubkey.from_bytes(pubkey_bytes),
                                    is_signer=False, is_writable=False))
    instruction = Instruction(
        program_id=Pubkey.from_bytes(program_id),
        accounts=accounts,
        data=data,
    )
    return sol.craft_tx([instruction], sender)


def _craft_multi_instruction_message(sol: SolanaClient, program_id: bytes, data: bytes,
                                     count: int) -> bytes:
    """Build a message repeating one identical instruction `count` times. All
    instances share a single (program_id, discriminator) template."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    instruction = Instruction(
        program_id=Pubkey.from_bytes(program_id),
        accounts=[AccountMeta(pubkey=sender, is_signer=True, is_writable=True)],
        data=data,
    )
    return sol.craft_tx([instruction] * count, sender)


def _build_display_field(argument_path: bytes) -> bytes:
    """A minimal DISPLAY_FIELD (PARAM_RAW) pointing at one ARGUMENT_PATH leaf."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param_raw = (format_tlv(PARAM_TAG_VERSION, 1)
                 + format_tlv(PARAM_TAG_VALUE, value_tlv))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, "Amount")
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_RAW)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_raw))


def _build_display_field_named(argument_path: bytes, name: str) -> bytes:
    """A DISPLAY_FIELD (PARAM_RAW) pointing at one ARGUMENT_PATH leaf with a custom name."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param_raw = (format_tlv(PARAM_TAG_VERSION, 1)
                 + format_tlv(PARAM_TAG_VALUE, value_tlv))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_RAW)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_raw))


def _build_account_display_field(account_index: int, name: str) -> bytes:
    """A DISPLAY_FIELD (PARAM_RAW) pointing at one ACCOUNT_PATH."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, bytes([account_index])))
    param_raw = (format_tlv(PARAM_TAG_VERSION, 1)
                 + format_tlv(PARAM_TAG_VALUE, value_tlv))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_RAW)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_raw))


def _build_param_account_constant_field(address: bytes, name: str) -> bytes:
    """A DISPLAY_FIELD with PARAM_ACCOUNT over an address embedded in the descriptor."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                 + format_tlv(ValueTag.PAYLOAD, address))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_ACCOUNT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_param_account_slot_field(account_index: int, name: str, *,
                                    optional_account_strategy: int = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_ACCOUNT naming one slot of the accounts array."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, bytes([account_index])))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    if optional_account_strategy is not None:
        param += format_tlv(PARAM_ACCOUNT_TAG_STRATEGY, optional_account_strategy)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_ACCOUNT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_amount_display_field(argument_path: bytes, decimals: int, name: str, *,
                                max_label: str = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_AMOUNT: numeric value with fixed decimal scaling.
    An optional MAX_LABEL is rendered when the raw leaf is at its type maximum."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param_amount = (format_tlv(PARAM_TAG_VERSION, 1)
                    + format_tlv(PARAM_TAG_VALUE, value_tlv)
                    + format_tlv(PARAM_TAG_DECIMALS, decimals))
    if max_label is not None:
        param_amount += format_tlv(PARAM_AMOUNT_TAG_MAX_LABEL, max_label)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_AMOUNT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_amount))


def _build_token_amount_display_field(argument_path: bytes, is_native: bool, name: str, *,
                                      max_label: str = None, decimals_source: int = None,
                                      decimals_payload: bytes = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_TOKEN_AMOUNT: native SOL or unknown token.
    An optional MAX_LABEL is rendered when the raw leaf is at its type maximum.
    An optional DECIMALS VALUE gives the scale."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param_token = (format_tlv(PARAM_TAG_VERSION, 1)
                   + format_tlv(PARAM_TAG_VALUE, value_tlv))
    if is_native:
        param_token += format_tlv(PARAM_TAG_IS_NATIVE, 1)
    if decimals_source is not None:
        decimals_value = (format_tlv(ValueTag.SOURCE, decimals_source)
                          + format_tlv(ValueTag.PAYLOAD, decimals_payload))
        param_token += format_tlv(PARAM_TOKEN_TAG_DECIMALS, decimals_value)
    if max_label is not None:
        param_token += format_tlv(PARAM_TOKEN_TAG_MAX_LABEL, max_label)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_TOKEN_AMOUNT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_token))


def _build_token_amount_field_with_token(argument_path: bytes, name: str, *,
                                         token_source: int, token_payload: bytes,
                                         decimals: int = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_TOKEN_AMOUNT carrying a TOKEN reference (and an
    optional DECIMALS override). The amount is an ARGUMENT_PATH; the TOKEN is a
    VALUE resolving to the token account or mint that identifies the token."""
    amount_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                    + format_tlv(ValueTag.PAYLOAD, argument_path))
    token_value = (format_tlv(ValueTag.SOURCE, token_source)
                   + format_tlv(ValueTag.PAYLOAD, token_payload))
    param_token = (format_tlv(PARAM_TAG_VERSION, 1)
                   + format_tlv(PARAM_TAG_VALUE, amount_value)
                   + format_tlv(PARAM_TOKEN_TAG_TOKEN, token_value))
    if decimals is not None:
        decimals_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                          + format_tlv(ValueTag.PAYLOAD, bytes([decimals])))
        param_token += format_tlv(PARAM_TOKEN_TAG_DECIMALS, decimals_value)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_TOKEN_AMOUNT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_token))


def _build_enum_display_field(argument_path: bytes, name: str, *,
                              skip_inner: bytes = None) -> bytes:
    """A DISPLAY_FIELD (PARAM_ENUM) pointing at one ARGUMENT_PATH enum leaf.
    The walker resolves the leaf to the selected variant's display name. An
    optional SKIP_INNER byte marks the inner payload as display-suppressed."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param_enum = (format_tlv(PARAM_TAG_VERSION, 1)
                  + format_tlv(PARAM_TAG_VALUE, value_tlv))
    if skip_inner is not None:
        param_enum += format_tlv(PARAM_ENUM_TAG_SKIP_INNER, skip_inner)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_ENUM)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_enum))


def _build_datetime_display_field(argument_path: bytes, name: str, *,
                                  ticks_per_second: int = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_DATETIME: a numeric leaf rendered as a date/time.
    An optional TICKS_PER_SECOND (BE uint) scales the raw ticks to seconds."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    if ticks_per_second is not None:
        param += format_tlv(PARAM_DATETIME_TAG_TICKS, ticks_per_second)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_DATETIME)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_duration_display_field(argument_path: bytes, name: str) -> bytes:
    """A DISPLAY_FIELD with PARAM_DURATION: a numeric leaf of seconds rendered HH:MM:SS."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_DURATION)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_unit_display_field(argument_path: bytes, name: str, *,
                              symbol: str, decimals: int = None, prefix: bool = False) -> bytes:
    """A DISPLAY_FIELD with PARAM_UNIT: a scaled numeric value with a symbol affix."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + format_tlv(PARAM_UNIT_TAG_SYMBOL, symbol))
    if decimals is not None:
        param += format_tlv(PARAM_UNIT_TAG_DECIMALS, decimals)
    if prefix:
        param += format_tlv(PARAM_UNIT_TAG_PREFIX, 1)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_UNIT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_account_argument_display_field(argument_path: bytes, name: str) -> bytes:
    """A DISPLAY_FIELD with PARAM_ACCOUNT: a 32-byte argument leaf rendered as a
    base58 short-form address."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_ACCOUNT)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_string_display_field(argument_path: bytes, name: str, *,
                                encoding: int = None,
                                slice_kind: int = None,
                                slice_start: int = None,
                                slice_end: int = None,
                                slice_size: int = None,
                                slice_reversed: bool = False,
                                slice_applies_to: int = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_STRING: a byte leaf rendered through an encoding,
    optionally sliced (before or after encoding)."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    if encoding is not None:
        param += format_tlv(PARAM_STRING_TAG_ENCODING, encoding)
    if slice_kind is not None:
        param += format_tlv(PARAM_STRING_TAG_SLICE_KIND, slice_kind)
        if slice_start is not None:
            param += format_tlv(PARAM_STRING_TAG_SLICE_START, slice_start)
        if slice_end is not None:
            param += format_tlv(PARAM_STRING_TAG_SLICE_END, slice_end)
        if slice_size is not None:
            param += format_tlv(PARAM_STRING_TAG_SLICE_SIZE, slice_size)
        if slice_reversed:
            param += format_tlv(PARAM_STRING_TAG_SLICE_REVERSED, 1)
    if slice_applies_to is not None:
        param += format_tlv(PARAM_STRING_TAG_SLICE_APPLIES_TO, slice_applies_to)
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_STRING)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_trusted_name_account_display_field(account_index: int, name: str, *,
                                              allowed_types: list,
                                              allowed_sources: list = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_TRUSTED_NAME over an ACCOUNT_PATH value: the address
    comes from the instruction accounts, under the same allow-lists."""
    if allowed_sources is None:
        allowed_sources = [TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST]
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, bytes([account_index])))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + format_tlv(PARAM_TRUSTED_NAME_TAG_TYPES, bytes(allowed_types))
             + format_tlv(PARAM_TRUSTED_NAME_TAG_SOURCES, bytes(allowed_sources)))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_TRUSTED_NAME)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _build_trusted_name_display_field(argument_path: bytes, name: str, *,
                                      allowed_types: list,
                                      allowed_sources: list = None) -> bytes:
    """A DISPLAY_FIELD with PARAM_TRUSTED_NAME: a 32-byte address argument leaf
    rendered as the cached trusted name, constrained to the type and source
    allow-lists. The VALUE must be an ARGUMENT_PATH source (enforced on device)."""
    if allowed_sources is None:
        allowed_sources = [TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST]
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, argument_path))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + format_tlv(PARAM_TRUSTED_NAME_TAG_TYPES, bytes(allowed_types))
             + format_tlv(PARAM_TRUSTED_NAME_TAG_SOURCES, bytes(allowed_sources)))
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_TRUSTED_NAME)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def test_substructure_without_session_rejected(backend):
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD,
                                             _build_display_field(b'\x01\x00'))
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE



# ── TOKEN_ACCOUNT_STATE ──────────────────────────────────────────────────────

def test_token_account_state_without_session_rejected(backend):
    sol = SolanaClient(backend)
    challenge = sol.get_challenge()
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_token_account_state(
            challenge=challenge,
            account_address=b'\x11' * 32,
            mint=b'\x22' * 32,
            owner=b'\x33' * 32,
            pre_balance=1_000_000,
        )
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_token_account_state_valid(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    sol.provide_token_account_state(
        challenge=challenge,
        account_address=b'\x11' * 32,
        mint=b'\x22' * 32,
        owner=b'\x33' * 32,
        pre_balance=1_000_000,
    )
    _wipe_session(sol)


def test_token_account_state_optional_fields_accepted(backend):
    """The mint and the owner are optional, and neither constrains the native balance. An
    address the chain holds no token state for reports no mint: it may await its create, or
    hold only lamports someone sent ahead of it, which the native balance still attests."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    accepted = [
        # No token state at all, and no lamports either.
        (b'\x11' * 32, None, None, 0, 0),
        # The pre-funded ATA: no mint, and lamports a SyncNative could wrap.
        (b'\x12' * 32, None, None, 0, 42),
        # An owner without a mint leaves the native balance just as free.
        (b'\x13' * 32, None, b'\x33' * 32, 0, 42),
        # A mint without an owner constrains no balance at all.
        (b'\x14' * 32, b'\x22' * 32, None, 1_000_000, 42),
    ]
    for account_address, mint, owner, pre_balance, native_pre_balance in accepted:
        sol.provide_token_account_state(
            challenge=sol.get_challenge(),
            account_address=account_address,
            mint=mint,
            owner=owner,
            pre_balance=pre_balance,
            native_pre_balance=native_pre_balance,
        )
    _wipe_session(sol)


@pytest.mark.parametrize("owner", [None, b'\x33' * 32])
def test_token_account_state_mintless_needs_zero_pre_balance(backend, owner):
    """A token balance naming no mint belongs to no domain, so a descriptor carrying one is
    malformed. The owner does not change the rule."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_token_account_state(
            challenge=sol.get_challenge(),
            account_address=b'\x11' * 32,
            owner=owner,
            pre_balance=1,
        )
    assert exc_info.value.status == ErrorType.INVALID_TOKEN_ACCOUNT_STATE


def test_token_account_state_bad_challenge(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.get_challenge()
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_token_account_state(
            challenge=b'\x00\x00\x00\x00',  # wrong challenge
            account_address=b'\x11' * 32,
            mint=b'\x22' * 32,
            owner=b'\x33' * 32,
            pre_balance=0,
        )
    assert exc_info.value.status == ErrorType.INVALID_TOKEN_ACCOUNT_STATE


def test_token_account_state_wrong_struct_type(backend):
    """Sending wrong struct type should fail."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    # Build manually with wrong struct type (0x99 instead of 0x15)
    payload = format_tlv(TokenAccountStateTag.STRUCT_TYPE, 0x99)
    payload += format_tlv(TokenAccountStateTag.STRUCT_VERSION, 1)
    payload += format_tlv(TokenAccountStateTag.CHALLENGE, challenge)
    payload += format_tlv(TokenAccountStateTag.ACCOUNT_ADDRESS, b'\x11' * 32)
    payload += format_tlv(TokenAccountStateTag.MINT, b'\x22' * 32)
    payload += format_tlv(TokenAccountStateTag.OWNER, b'\x33' * 32)
    payload += format_tlv(TokenAccountStateTag.PRE_BALANCE, 0)
    payload += format_tlv(TokenAccountStateTag.NATIVE_PRE_BALANCE, 0)
    payload += format_tlv(TokenAccountStateTag.SIGNATURE, GENERIC_CLEAR_SIGNING_PARTNER.sign(payload))

    sol.send_pki_certificate(GENERIC_CLEAR_SIGNING_PARTNER)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol._exchange_split(CLA, INS.INS_TOKEN_ACCOUNT_STATE, P1_NON_CONFIRM, payload)
    assert exc_info.value.status == ErrorType.INVALID_TOKEN_ACCOUNT_STATE


def test_token_account_state_wrong_version(backend):
    """Sending unsupported version should fail."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    payload = format_tlv(TokenAccountStateTag.STRUCT_TYPE, 0x15)
    payload += format_tlv(TokenAccountStateTag.STRUCT_VERSION, 99)
    payload += format_tlv(TokenAccountStateTag.CHALLENGE, challenge)
    payload += format_tlv(TokenAccountStateTag.ACCOUNT_ADDRESS, b'\x11' * 32)
    payload += format_tlv(TokenAccountStateTag.MINT, b'\x22' * 32)
    payload += format_tlv(TokenAccountStateTag.OWNER, b'\x33' * 32)
    payload += format_tlv(TokenAccountStateTag.PRE_BALANCE, 0)
    payload += format_tlv(TokenAccountStateTag.NATIVE_PRE_BALANCE, 0)
    payload += format_tlv(TokenAccountStateTag.SIGNATURE, GENERIC_CLEAR_SIGNING_PARTNER.sign(payload))

    sol.send_pki_certificate(GENERIC_CLEAR_SIGNING_PARTNER)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol._exchange_split(CLA, INS.INS_TOKEN_ACCOUNT_STATE, P1_NON_CONFIRM, payload)
    assert exc_info.value.status == ErrorType.INVALID_TOKEN_ACCOUNT_STATE


def test_token_account_state_challenge_consumed(backend):
    """After a successful TOKEN_ACCOUNT_STATE, the challenge should be rolled.
    Reusing the same challenge should fail."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    sol.provide_token_account_state(
        challenge=challenge,
        account_address=b'\x11' * 32,
        mint=b'\x22' * 32,
        owner=b'\x33' * 32,
        pre_balance=0,
    )
    # Second call with the same challenge should fail (challenge was rolled)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_token_account_state(
            challenge=challenge,
            account_address=b'\x11' * 32,
            mint=b'\x22' * 32,
            owner=b'\x33' * 32,
            pre_balance=0,
        )
    assert exc_info.value.status == ErrorType.INVALID_TOKEN_ACCOUNT_STATE


def test_token_account_state_challenge_rolled_on_session_reset(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    _wipe_session(sol)

    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_token_account_state(
            challenge=challenge,
            account_address=b'\x11' * 32,
            mint=b'\x22' * 32,
            owner=b'\x33' * 32,
            pre_balance=0,
        )
    assert exc_info.value.status == ErrorType.INVALID_TOKEN_ACCOUNT_STATE


# ── ALT_RESOLUTION ───────────────────────────────────────────────────────────

def test_alt_resolution_valid(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    sol.provide_alt_resolution(
        challenge=challenge,
        alt_address=b'\xaa' * 32,
        entry_index=5,
        resolved_address=b'\xbb' * 32,
    )
    _wipe_session(sol)


def test_alt_resolution_without_session_rejected(backend):
    sol = SolanaClient(backend)
    challenge = sol.get_challenge()
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_alt_resolution(
            challenge=challenge,
            alt_address=b'\xaa' * 32,
            entry_index=0,
            resolved_address=b'\xbb' * 32,
        )
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_alt_resolution_bad_challenge(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.get_challenge()
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_alt_resolution(
            challenge=b'\x00\x00\x00\x00',
            alt_address=b'\xaa' * 32,
            entry_index=0,
            resolved_address=b'\xbb' * 32,
        )
    assert exc_info.value.status == ErrorType.INVALID_ALT_RESOLUTION


def test_alt_resolution_challenge_consumed(backend):
    """After a successful ALT_RESOLUTION, the challenge should be rolled."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    sol.provide_alt_resolution(
        challenge=challenge,
        alt_address=b'\xaa' * 32,
        entry_index=0,
        resolved_address=b'\xbb' * 32,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_alt_resolution(
            challenge=challenge,
            alt_address=b'\xaa' * 32,
            entry_index=0,
            resolved_address=b'\xbb' * 32,
        )
    assert exc_info.value.status == ErrorType.INVALID_ALT_RESOLUTION


def test_alt_resolution_duplicate_rejected(backend):
    """Providing the same (alt_address, entry_index) twice is refused as a duplicate."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    challenge = sol.get_challenge()
    sol.provide_alt_resolution(
        challenge=challenge,
        alt_address=b'\xaa' * 32,
        entry_index=7,
        resolved_address=b'\xbb' * 32,
    )
    # A fresh challenge, same key: the cache must reject the duplicate.
    challenge = sol.get_challenge()
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_alt_resolution(
            challenge=challenge,
            alt_address=b'\xaa' * 32,
            entry_index=7,
            resolved_address=b'\xcc' * 32,
        )
    assert exc_info.value.status == ErrorType.INVALID_ALT_RESOLUTION


# ── ENUM_VARIANT ─────────────────────────────────────────────────────────────

def test_enum_variant_without_session_rejected(backend):
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_enum_variant(
            program_id=b'\x01' * 32,
            enum_id="SwapRoute",
            variant_index=0,
            variant_name="Raydium",
            payload_kind=0x00,  # EMPTY
        )
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_enum_variant_empty_payload(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_enum_variant(
        program_id=b'\x01' * 32,
        enum_id="SwapRoute",
        variant_index=0,
        variant_name="Raydium",
        payload_kind=0x00,  # EMPTY
    )
    _wipe_session(sol)


def test_enum_variant_inline_payload(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_enum_variant(
        program_id=b'\x01' * 32,
        enum_id="SwapRoute",
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x02,  # INLINE
        variant_payload=b'\x05\x01\x02',
    )
    _wipe_session(sol)


def test_enum_variant_long_id_and_name_accepted(backend):
    """ENUM_ID and VARIANT_NAME longer than 64 bytes are stored: both fields are sized to their
    input."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_enum_variant(
        program_id=b'\x01' * 32,
        enum_id="E" * 200,
        variant_index=0,
        variant_name="N" * 200,
        payload_kind=0x00,  # EMPTY
    )
    _wipe_session(sol)


@pytest.mark.parametrize("field", ["enum_id", "variant_name"])
def test_enum_variant_char_field_embedded_nul_rejected(backend, field):
    """ENUM_ID and VARIANT_NAME are spec char[] fields: an embedded NUL is
    malformed and rejected at ingest, not stored truncated."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    args = dict(
        program_id=b'\x01' * 32,
        enum_id="SwapRoute",
        variant_index=0,
        variant_name="Raydium",
        payload_kind=0x00,  # EMPTY
    )
    args[field] = b"ab\x00cd"  # embedded NUL, sent as raw bytes
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_enum_variant(**args)
    assert exc_info.value.status == ErrorType.INVALID_ENUM_VARIANT


def test_enum_variant_large_inline_payload_accepted(backend):
    """An INLINE payload longer than 128 bytes is stored: the spec uint8[] descriptor is sized
    to its input and bounded only by the pool."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_enum_variant(
        program_id=b'\x01' * 32,
        enum_id="SwapRoute",
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x02,  # INLINE
        variant_payload=b'\x05' * 512,
    )
    _wipe_session(sol)


def test_enum_variant_raw_size_payload(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_enum_variant(
        program_id=b'\x01' * 32,
        enum_id="SwapRoute",
        variant_index=2,
        variant_name="Jupiter",
        payload_kind=0x03,  # RAW_SIZE
        variant_payload=b'\x00\x10',  # skips 16 bytes (BE u16)
    )
    _wipe_session(sol)


def test_enum_variant_bad_payload_kind(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_enum_variant(
            program_id=b'\x01' * 32,
            enum_id="SwapRoute",
            variant_index=0,
            variant_name="Bad",
            payload_kind=0xFF,  # unknown
        )
    assert exc_info.value.status == ErrorType.INVALID_ENUM_VARIANT


def test_enum_variant_empty_with_payload_rejected(backend):
    """EMPTY payload_kind must not have a PAYLOAD tag."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_enum_variant(
            program_id=b'\x01' * 32,
            enum_id="SwapRoute",
            variant_index=0,
            variant_name="Bad",
            payload_kind=0x00,  # EMPTY
            variant_payload=b'\x01\x02\x03',
        )
    assert exc_info.value.status == ErrorType.INVALID_ENUM_VARIANT


def test_enum_variant_inline_without_payload_rejected(backend):
    """INLINE payload_kind requires a PAYLOAD tag."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_enum_variant(
            program_id=b'\x01' * 32,
            enum_id="SwapRoute",
            variant_index=0,
            variant_name="Bad",
            payload_kind=0x02,  # INLINE
            # no variant_payload
        )
    assert exc_info.value.status == ErrorType.INVALID_ENUM_VARIANT


def test_enum_variant_raw_size_wrong_length_rejected(backend):
    """RAW_SIZE payload must be exactly 2 bytes."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_enum_variant(
            program_id=b'\x01' * 32,
            enum_id="SwapRoute",
            variant_index=0,
            variant_name="Bad",
            payload_kind=0x03,  # RAW_SIZE
            variant_payload=b'\x00\x10\x20',  # 3 bytes instead of 2
        )
    assert exc_info.value.status == ErrorType.INVALID_ENUM_VARIANT


# ── INSTRUCTION_INFO ─────────────────────────────────────────────────────────

def test_instruction_info_valid_minimal(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_instruction_info(
        program_id=b'\x01' * 32,
        discriminator=b'\xab\xcd\xef\x01',
        operation_type="Transfer",
        substructures_hash=b'\x00' * 32,
        idl_type_pool=b'\x01\x02\x03',
        idl_root_type=0,
    )
    _wipe_session(sol)


def test_instruction_info_long_names_accepted(backend):
    """OPERATION_TYPE and PROGRAM_NAME are stored in heap buffers sized to their input, so names
    longer than 31 characters are accepted verbatim."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_instruction_info(
        program_id=b'\x01' * 32,
        discriminator=b'\xab\xcd\xef\x01',
        operation_type="O" * 100,
        program_name="P" * 100,
        substructures_hash=b'\x00' * 32,
        idl_type_pool=b'\x01\x02\x03',
        idl_root_type=0,
    )
    _wipe_session(sol)


def test_instruction_info_with_mint_assoc(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    sol.provide_instruction_info(
        program_id=b'\x02' * 32,
        discriminator=b'\x01\x02',
        operation_type="Swap",
        program_name="Jupiter",
        substructures_hash=b'\xaa' * 32,
        idl_type_pool=b'\x01',
        idl_root_type=0,
        mint_assoc_account=3,
        mint_assoc_mint=4,
    )
    _wipe_session(sol)


def test_instruction_info_mint_assoc_incomplete(backend):
    """MINT_ASSOC_ACCOUNT without MINT_ASSOC_MINT should fail.
    Without an active CS session, the state machine rejects the APDU first."""
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_info(
            program_id=b'\x02' * 32,
            operation_type="Bad",
            substructures_hash=b'\x00' * 32,
            idl_type_pool=b'\x01',
            idl_root_type=0,
            mint_assoc_account=3,
            # mint_assoc_mint intentionally omitted
        )
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_instruction_info_owner_assoc_incomplete(backend):
    """OWNER_ASSOC_ACCOUNT without OWNER_ASSOC_OWNER should fail.
    Without an active CS session, the state machine rejects the APDU first."""
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_info(
            program_id=b'\x02' * 32,
            operation_type="Bad",
            substructures_hash=b'\x00' * 32,
            idl_type_pool=b'\x01',
            idl_root_type=0,
            owner_assoc_account=5,
            # owner_assoc_owner_value intentionally omitted
        )
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_instruction_info_with_owner_assoc(backend):
    """OWNER_ASSOC_ACCOUNT + OWNER_ASSOC_OWNER (VALUE sub-TLV)."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    # Build a VALUE sub-TLV: ACCOUNT_PATH source, account index 2
    value_sub_tlv = format_tlv(ValueTag.SOURCE, 0x01) + format_tlv(ValueTag.PAYLOAD, b'\x02')
    sol.provide_instruction_info(
        program_id=b'\x03' * 32,
        operation_type="Transfer",
        substructures_hash=b'\x00' * 32,
        idl_type_pool=b'\x01',
        idl_root_type=0,
        owner_assoc_account=5,
        owner_assoc_owner_value=value_sub_tlv,
    )
    _wipe_session(sol)


# ── ACCOUNT_SCHEMA INGEST ────────────────────────────────────────────────────

# The spec worked example, spl_token.transfer: two writable slots then a slot
# under no constraint, with an unbounded tail.
_EITHER_EITHER = pack_account_constraint(AccountConstraint.EITHER, AccountConstraint.EITHER)
_EITHER_WRITABLE = pack_account_constraint(AccountConstraint.EITHER, AccountConstraint.REQUIRED)
_SIGNER_EITHER = pack_account_constraint(AccountConstraint.REQUIRED, AccountConstraint.EITHER)
_FORBIDDEN_SIGNER = pack_account_constraint(AccountConstraint.FORBIDDEN, AccountConstraint.EITHER)
TRANSFER_ACCOUNT_SCHEMA = build_account_schema(
    count_min=3,
    slots=[_EITHER_WRITABLE, _EITHER_WRITABLE, _EITHER_EITHER],
    remaining_policy=_EITHER_EITHER,
)


def test_instruction_info_with_account_schema(backend):
    """The optional ACCOUNT_SCHEMA payload of the spec worked example is accepted."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    assert TRANSFER_ACCOUNT_SCHEMA == bytes.fromhex("03ff03059905")
    sol.provide_instruction_info(
        program_id=b'\x01' * 32,
        discriminator=b'\xab\xcd\xef\x01',
        operation_type="Transfer",
        substructures_hash=b'\x00' * 32,
        idl_type_pool=b'\x01\x02\x03',
        idl_root_type=0,
        account_schema=TRANSFER_ACCOUNT_SCHEMA,
    )
    _wipe_session(sol)


@pytest.mark.parametrize("payload,reason", [
    (bytes([0x00, 0xFF, 0x00]), "payload shorter than the four-byte header"),
    (bytes([0x03, 0xFF, 0x03, 0x05, 0x99]), "SLOT_MASK one byte short"),
    (bytes([0x03, 0xFF, 0x03, 0x05, 0x99, 0x05, 0x00]), "SLOT_MASK one byte long"),
    (bytes([0x03, 0xFF, 0x03, 0x05, 0x99, 0x15]), "trailing SLOT_MASK nibble not zero"),
    (bytes([0x01, 0xFF, 0x01, 0x15, 0x05]), "REMAINING_POLICY high nibble not zero"),
])
def test_instruction_info_malformed_account_schema_rejected(backend, payload, reason):
    """A payload that does not match its own SLOT_COUNT is refused at ingest."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_info(
            program_id=b'\x01' * 32,
            discriminator=b'\xab\xcd\xef\x01',
            operation_type="Transfer",
            substructures_hash=b'\x00' * 32,
            idl_type_pool=b'\x01\x02\x03',
            idl_root_type=0,
            account_schema=payload,
        )
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_INFO
    _wipe_session(sol)


@pytest.mark.parametrize("payload", [
    # Reserved on the SIGNER axis of slot 0.
    bytes([0x01, 0xFF, 0x01, 0x05, 0x07]),
    # Reserved on the WRITABLE axis of slot 0.
    bytes([0x01, 0xFF, 0x01, 0x05, 0x0D]),
    # Reserved inside REMAINING_POLICY.
    bytes([0x01, 0xFF, 0x01, 0x0D, 0x05]),
])
def test_instruction_info_reserved_constraint_rejected(backend, payload):
    """The reserved constraint value has no meaning, so the descriptor is refused
    rather than read as "no constraint" on that slot."""
    sol = SolanaClient(backend)
    _begin_session(sol, _craft_single_instruction_message(sol, b'\x05' * 32, b'\x00'))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_info(
            program_id=b'\x01' * 32,
            discriminator=b'\xab\xcd\xef\x01',
            operation_type="Transfer",
            substructures_hash=b'\x00' * 32,
            idl_type_pool=b'\x01\x02\x03',
            idl_root_type=0,
            account_schema=payload,
        )
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_INFO
    _wipe_session(sol)


# ── BRIDGE: GENERIC PREVIEW → INFO → SUBSTRUCTURE → PROMPT UI DISPLAY ─────────

# Synthetic program whose single instruction argument struct is {u32, u64},
# preceded by a 1-byte discriminator consumed by a BYTES_FIXED root field.
BRIDGE_PROGRAM_ID = b'\x07' * 32
BRIDGE_DISCRIMINATOR = b'\x07'

# IDL type pool: u8 count || entries.
#   [0] STRUCT(0x20) field_count=3 refs=[1,2,3]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] U32(0x03)
#   [3] U64(0x04)
BRIDGE_POOL = bytes([4, 0x20, 3, 1, 2, 3, 0x12, 0x00, 0x01, 0x03, 0x04])

# Packed argument paths (u8 step_count || packed steps); STRUCT steps are 1 byte.
BRIDGE_PATH_DISC = b'\x01\x00'
BRIDGE_PATH_U32 = b'\x01\x01'
BRIDGE_PATH_U64 = b'\x01\x02'


def _bridge_instruction_data(u32_value: int, u64_value: int) -> bytes:
    return BRIDGE_DISCRIMINATOR + struct.pack("<I", u32_value) + struct.pack("<Q", u64_value)


# Same shape as BRIDGE_POOL, with the trailing u64 replaced by a u64-prefixed array of
# u8 so the element count comes from the instruction data.
#   [0] STRUCT(0x20) field_count=3 refs=[1,2,3]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] U32(0x03)
#   [3] ARRAY_PREFIXED(0x26) len_kind=U64 ref=4
#   [4] U8(0x01)
BRIDGE_ARRAY_POOL = bytes([
    5,
    IDL_KIND_STRUCT, 3, 1, 2, 3,
    IDL_KIND_BYTES_FIXED, 0x00, 0x01,
    IDL_KIND_U32,
    IDL_KIND_ARRAY_PREFIXED, IDL_KIND_U64, 4,
    IDL_KIND_U8,
])


def _bridge_array_instruction_data(u32_value: int, element_count: int) -> bytes:
    return (BRIDGE_DISCRIMINATOR + struct.pack("<I", u32_value) +
            struct.pack("<Q", element_count))


def test_bridge_walks_instruction(backend, sol, scenario_navigator, root_pytest_dir):
    """End-to-end MVP bridge: the walker decodes the synthetic instruction,
    the display renderer formats the u32 leaf, and NBGL review is navigated."""

    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


SOLANA_MAINNET_CHAIN_ID = 900


@pytest.mark.parametrize('risk', ["benign", "threat"])
def test_bridge_transaction_check(backend, sol, scenario_navigator, navigation_helper,
                                  root_pytest_dir, test_name, risk):
    """The Transaction Check verdict reaches the generic clear signing review: a benign
    report shows the no threat indication, a malicious one opens the warning page first."""
    if backend.device.is_nano:
        pytest.skip("Transaction Check not supported on Nano devices")

    navigation_helper.test_name = test_name + f"_{risk}"
    navigation_helper.enable_transaction_check()

    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    sol.provide_transaction_check(address=base58.b58encode(
                                      sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)),
                                  tx_hash=hashlib.sha256(message).digest(),
                                  chain_id=SOLANA_MAINNET_CHAIN_ID,
                                  risk=0 if risk == "benign" else 2,
                                  category=0,
                                  tiny_url="https://ledger.com/tx")

    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert sol.finalize_generic_clear_signing().status == 0x9000

    with sol.send_prompt_ui_display():
        if risk == "benign":
            scenario_navigator.review_approve_with_spinner(
                spinner_text="Signing",
                path=root_pytest_dir,
                test_name=navigation_helper.snapshots_dir_name)
        else:
            navigation_helper.dismiss_warning_and_approve_with_spinner(spinner_text="Signing")

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── ACCOUNT_SCHEMA ENFORCEMENT AT FINALIZE ───────────────────────────────────

def _finalize_bridge_with_account_schema(sol: SolanaClient, message: bytes,
                                         account_schema) -> None:
    """Stream a bridge session carrying `account_schema` and finalize it.

    Raises ExceptionRAPDU when the device refuses the shape.
    """
    _begin_session(sol, message)
    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
        account_schema=account_schema,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert sol.finalize_generic_clear_signing().status == 0x9000


def _bridge_message_with_writable_accounts(sol: SolanaClient) -> bytes:
    """Three slots: the signing fee payer, then two writable non-signers."""
    return _craft_instruction_with_accounts(sol, BRIDGE_PROGRAM_ID,
                                            _bridge_instruction_data(1000, 5_000_000),
                                            [b'\x21' * 32, b'\x22' * 32])


def _bridge_message_with_readonly_accounts(sol: SolanaClient) -> bytes:
    """Three slots: the signing fee payer, then two readonly non-signers."""
    return _craft_instruction_with_readonly_accounts(sol, BRIDGE_PROGRAM_ID,
                                                     _bridge_instruction_data(1000, 5_000_000),
                                                     [b'\x21' * 32, b'\x22' * 32])


def test_cs_account_schema_shape_fits(backend, sol):
    """Three writable slots satisfy the worked-example commitment, so the session
    finalizes exactly as it does without the field."""
    _finalize_bridge_with_account_schema(sol,
                                         _bridge_message_with_writable_accounts(sol),
                                         TRANSFER_ACCOUNT_SCHEMA)
    _wipe_session(sol)


def test_cs_account_schema_absent_leaves_shape_unconstrained(backend, sol):
    """ACCOUNT_SCHEMA is optional: a template without it accepts any account list,
    including one that the worked-example commitment would refuse."""
    _finalize_bridge_with_account_schema(sol,
                                         _craft_single_instruction_message(
                                             sol, BRIDGE_PROGRAM_ID,
                                             _bridge_instruction_data(1000, 5_000_000)),
                                         None)
    _wipe_session(sol)


def test_cs_account_schema_count_below_minimum_refused(backend, sol):
    """A one-account instruction cannot carry the three slots the template names,
    so its ACCOUNT_PATH indices would point at accounts it never described."""
    message = _craft_single_instruction_message(sol, BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _finalize_bridge_with_account_schema(sol, message, TRANSFER_ACCOUNT_SCHEMA)
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_cs_account_schema_count_above_maximum_refused(backend, sol):
    """COUNT_MAX is enforced when a descriptor pins one."""
    schema = build_account_schema(count_min=1,
                                  slots=[_EITHER_EITHER],
                                  remaining_policy=_EITHER_EITHER,
                                  count_max=1)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _finalize_bridge_with_account_schema(sol,
                                             _bridge_message_with_writable_accounts(sol),
                                             schema)
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_cs_account_schema_unbounded_tail_accepted(backend, sol):
    """COUNT_MAX 0xFF admits an undeclared tail, which REMAINING_POLICY then judges."""
    schema = build_account_schema(count_min=1,
                                  slots=[_EITHER_EITHER],
                                  remaining_policy=_EITHER_EITHER)
    _finalize_bridge_with_account_schema(sol,
                                         _bridge_message_with_writable_accounts(sol),
                                         schema)
    _wipe_session(sol)


def test_cs_account_schema_writable_required_unmet_refused(backend, sol):
    """A slot the template needs writable is readonly in the message."""
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _finalize_bridge_with_account_schema(sol,
                                             _bridge_message_with_readonly_accounts(sol),
                                             TRANSFER_ACCOUNT_SCHEMA)
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_cs_account_schema_signer_required_unmet_refused(backend, sol):
    """A slot the template needs signed holds a non-signer."""
    schema = build_account_schema(count_min=2,
                                  slots=[_EITHER_EITHER, _SIGNER_EITHER],
                                  remaining_policy=_EITHER_EITHER)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _finalize_bridge_with_account_schema(sol,
                                             _bridge_message_with_writable_accounts(sol),
                                             schema)
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_cs_account_schema_signer_forbidden_violated_refused(backend, sol):
    """A slot the template refuses to see signed holds the signing fee payer."""
    schema = build_account_schema(count_min=1,
                                  slots=[_FORBIDDEN_SIGNER],
                                  remaining_policy=_EITHER_EITHER)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _finalize_bridge_with_account_schema(sol,
                                             _bridge_message_with_writable_accounts(sol),
                                             schema)
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_cs_account_schema_remaining_policy_enforced(backend, sol):
    """Slots past SLOT_COUNT are judged by REMAINING_POLICY, not left unchecked."""
    schema = build_account_schema(count_min=1,
                                  slots=[_EITHER_EITHER],
                                  remaining_policy=_EITHER_WRITABLE)
    # The two readonly tail slots break the policy.
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _finalize_bridge_with_account_schema(sol,
                                             _bridge_message_with_readonly_accounts(sol),
                                             schema)
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)

    # The same policy over a writable tail finalizes.
    _finalize_bridge_with_account_schema(sol,
                                         _bridge_message_with_writable_accounts(sol),
                                         schema)
    _wipe_session(sol)


def test_bridge_amount_max_label_accepted(backend, sol):
    """A PARAM_AMOUNT descriptor carrying the optional MAX_LABEL tag is accepted by
    the substructure parser and the session finalizes with the u64 leaf at its type maximum."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 0xFFFFFFFFFFFFFFFF))
    _begin_session(sol, message)

    display_field = _build_amount_display_field(BRIDGE_PATH_U64, 9, "Amount",
                                                max_label="Unlimited")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Approve",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def test_bridge_token_amount_max_label_accepted(backend, sol):
    """A PARAM_TOKEN_AMOUNT descriptor carrying the optional MAX_LABEL tag is
    accepted by the substructure parser and the session finalizes."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 0xFFFFFFFFFFFFFFFF))
    _begin_session(sol, message)

    display_field = _build_token_amount_display_field(BRIDGE_PATH_U64, True, "Amount",
                                                      max_label="Unlimited")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Approve",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def _build_native_token_value() -> bytes:
    """The TOKEN_VALUE a lamport port declares. A native port states its token as native,
    which the device reads as the wrapped-SOL mint, so a junction can tell lamports from
    an unrelated SPL token."""
    return format_tlv(TOKEN_VALUE_TAG_KIND, TOKEN_KIND_NATIVE)


def _build_value_flow_port(*, account_index, amount_path: bytes,
                           value_kind: int = PORT_VALUE_KIND_NATIVE,
                           direction: int = PORT_DIRECTION_OUTPUT,
                           optional_account_strategy: int = None) -> bytes:
    """A VALUE_FLOW_PORT: a NUMERIC amount read from an ARGUMENT_PATH leaf and a native
    value kind naming lamports. `account_index` is one slot or an ordered candidate list."""
    candidates = account_index if isinstance(account_index, list) else [account_index]
    amount_value = (format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_NUMERIC)
                    + format_tlv(AMOUNT_VALUE_TAG_VALUE,
                                 format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                                 + format_tlv(ValueTag.PAYLOAD, amount_path)))
    payload = (format_tlv(VFP_TAG_VERSION, 1)
               + format_tlv(VFP_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT)
               + format_tlv(VFP_TAG_DIRECTION, direction))
    for candidate in candidates:
        payload += format_tlv(VFP_TAG_ACCOUNT_INDEX, candidate)
    payload += (format_tlv(VFP_TAG_VALUE_KIND, value_kind)
                + format_tlv(VFP_TAG_AMOUNT_VALUE, amount_value))
    if value_kind == PORT_VALUE_KIND_NATIVE:
        payload += format_tlv(VFP_TAG_TOKEN_VALUE, _build_native_token_value())
    if optional_account_strategy is not None:
        payload += format_tlv(VFP_TAG_STRATEGY, optional_account_strategy)
    return payload


def _build_balance_port(*, account_index: int, value_kind: int, direction: int,
                        token_account_index: int = None) -> bytes:
    """A VALUE_FLOW_PORT whose amount is the symbolic whole balance of the account,
    optionally carrying a DIRECT token whose mint is read from the accounts array."""
    amount_value = format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_BALANCE)
    payload = (format_tlv(VFP_TAG_VERSION, 1)
               + format_tlv(VFP_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT)
               + format_tlv(VFP_TAG_DIRECTION, direction)
               + format_tlv(VFP_TAG_ACCOUNT_INDEX, account_index)
               + format_tlv(VFP_TAG_VALUE_KIND, value_kind)
               + format_tlv(VFP_TAG_AMOUNT_VALUE, amount_value))
    if token_account_index is not None:
        token_value = (format_tlv(TOKEN_VALUE_TAG_KIND, TOKEN_KIND_DIRECT)
                       + format_tlv(TOKEN_VALUE_TAG_VALUE,
                                    format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                                    + format_tlv(ValueTag.PAYLOAD,
                                                 bytes([token_account_index]))))
        payload += format_tlv(VFP_TAG_TOKEN_VALUE, token_value)
    elif value_kind == PORT_VALUE_KIND_NATIVE:
        payload += format_tlv(VFP_TAG_TOKEN_VALUE, _build_native_token_value())
    return payload


def _build_constant_amount_port(*, account_index: int, amount: int, direction: int) -> bytes:
    """A VALUE_FLOW_PORT carrying a literal little-endian u64 amount and no token,
    the shape a descriptor uses to declare an account coming into existence."""
    amount_value = (format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_NUMERIC)
                    + format_tlv(AMOUNT_VALUE_TAG_VALUE,
                                 format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                                 + format_tlv(ValueTag.PAYLOAD, struct.pack("<Q", amount))))
    return (format_tlv(VFP_TAG_VERSION, 1)
            + format_tlv(VFP_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT)
            + format_tlv(VFP_TAG_DIRECTION, direction)
            + format_tlv(VFP_TAG_ACCOUNT_INDEX, account_index)
            + format_tlv(VFP_TAG_VALUE_KIND, PORT_VALUE_KIND_NATIVE)
            + format_tlv(VFP_TAG_AMOUNT_VALUE, amount_value))


def _build_resolve_token_port(*, account_index: int, amount_path: bytes,
                              token_account_index: int = None,
                              direction: int = PORT_DIRECTION_OUTPUT,
                              optional_account_strategy: int = None) -> bytes:
    """A VALUE_FLOW_PORT whose SPL-token mint is RESOLVE-kind: read from an account
    index and mapped through the transaction's binding map at finalize. Without ACCOUNT the
    token reference is the port's own account."""
    amount_value = (format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_NUMERIC)
                    + format_tlv(AMOUNT_VALUE_TAG_VALUE,
                                 format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                                 + format_tlv(ValueTag.PAYLOAD, amount_path)))
    token_value = format_tlv(TOKEN_VALUE_TAG_KIND, TOKEN_KIND_RESOLVE)
    if token_account_index is not None:
        token_value += format_tlv(TOKEN_VALUE_TAG_ACCOUNT, token_account_index)
    payload = (format_tlv(VFP_TAG_VERSION, 1)
               + format_tlv(VFP_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT)
               + format_tlv(VFP_TAG_DIRECTION, direction)
               + format_tlv(VFP_TAG_ACCOUNT_INDEX, account_index)
               + format_tlv(VFP_TAG_VALUE_KIND, PORT_VALUE_KIND_SPL_TOKEN)
               + format_tlv(VFP_TAG_AMOUNT_VALUE, amount_value)
               + format_tlv(VFP_TAG_TOKEN_VALUE, token_value))
    if optional_account_strategy is not None:
        payload += format_tlv(VFP_TAG_STRATEGY, optional_account_strategy)
    return payload


def _build_hide_rule(*, target_account_index: int, condition: int = HIDE_CONDITION_IS_SIGNER,
                     rule_set_index: int = 0) -> bytes:
    """A HIDE_RULE whose target is a pubkey-resolving ACCOUNT_PATH VALUE."""
    target = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
              + format_tlv(ValueTag.PAYLOAD, bytes([target_account_index])))
    return (format_tlv(HIDE_RULE_TAG_VERSION, 1)
            + format_tlv(HIDE_RULE_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_HIDE_RULE)
            + format_tlv(HIDE_RULE_TAG_RULE_SET_INDEX, rule_set_index)
            + format_tlv(HIDE_RULE_TAG_TARGET, target)
            + format_tlv(HIDE_RULE_TAG_CONDITION, condition))


def _build_account_reset(*, account_index: int, require_zero: bool = True,
                         value_kind: int = PORT_VALUE_KIND_NATIVE,
                         token_mint: bytes = None, token_mint_path: bytes = None,
                         reset_constant: bytes = None, reset_path: bytes = None,
                         scope_program_id: bytes = None,
                         scope_discriminators: list = None,
                         witness_reset_index: int = None,
                         witness_consumers: list = None) -> bytes:
    """An ACCOUNT_RESET in one balance domain, with an optional reset value and RESET_SCOPE.
    The mint and the reset value are CONSTANT, or ARGUMENT_PATH with the matching `_path`
    argument. `witness_consumers` lists (consumer ledger slot, discriminator prefix) pairs."""
    payload = (format_tlv(ACCOUNT_RESET_TAG_VERSION, 1)
               + format_tlv(ACCOUNT_RESET_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_ACCOUNT_RESET)
               + format_tlv(ACCOUNT_RESET_TAG_ACCOUNT_INDEX, account_index)
               + format_tlv(ACCOUNT_RESET_TAG_VALUE_KIND, value_kind))
    if value_kind == PORT_VALUE_KIND_NATIVE:
        payload += format_tlv(ACCOUNT_RESET_TAG_REQUIRE_NATIVE_ZERO, 1 if require_zero else 0)
    else:
        payload += format_tlv(ACCOUNT_RESET_TAG_REQUIRE_ZERO, 1 if require_zero else 0)
        if token_mint_path is not None:
            mint_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                          + format_tlv(ValueTag.PAYLOAD, token_mint_path))
        else:
            mint_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                          + format_tlv(ValueTag.PAYLOAD, token_mint))
        token_value = (format_tlv(TOKEN_VALUE_TAG_KIND, TOKEN_KIND_DIRECT)
                       + format_tlv(TOKEN_VALUE_TAG_VALUE, mint_value))
        payload += format_tlv(ACCOUNT_RESET_TAG_TOKEN, token_value)
    if reset_path is not None:
        reset_value = (format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_NUMERIC)
                       + format_tlv(AMOUNT_VALUE_TAG_VALUE,
                                    format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                                    + format_tlv(ValueTag.PAYLOAD, reset_path)))
        payload += format_tlv(ACCOUNT_RESET_TAG_RESET_VALUE, reset_value)
    elif reset_constant is not None:
        reset_value = (format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_NUMERIC)
                       + format_tlv(AMOUNT_VALUE_TAG_VALUE,
                                    format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                                    + format_tlv(ValueTag.PAYLOAD, reset_constant)))
        payload += format_tlv(ACCOUNT_RESET_TAG_RESET_VALUE, reset_value)
    if scope_program_id is not None:
        scope = format_tlv(RESET_SCOPE_TAG_PROGRAM_ID, scope_program_id)
        for disc in (scope_discriminators or []):
            scope += format_tlv(RESET_SCOPE_TAG_DISCRIMINATOR, disc)
        if witness_reset_index is not None:
            scope += format_tlv(RESET_SCOPE_TAG_WITNESS_RESET_INDEX, witness_reset_index)
        for consumer_index, disc in (witness_consumers or []):
            scope += format_tlv(RESET_SCOPE_TAG_WITNESS_CONSUMER, bytes([consumer_index]) + disc)
        payload += format_tlv(ACCOUNT_RESET_TAG_RESET_SCOPE, scope)
    return payload


def test_cs_value_flow_port_forwarded(backend, sol):
    """A DISPLAY_FIELD plus a VALUE_FLOW_PORT: the port is decoded and its account
    and ARGUMENT_PATH amount resolve during the walk/render. A lone instruction has
    no counterpart to form a junction with, so it is displayed as is."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    port = _build_value_flow_port(account_index=0, amount_path=BRIDGE_PATH_U64)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


# ── SUBSTRUCTURE FRAMING ─────────────────────────────────────────────────────

ACTIVE_WHEN_IS_SIGNER = bytes([0x01])


def _stream_two_ports(sol, first_port: bytes, second_port: bytes, substructures_hash: bytes):
    """Announce `substructures_hash`, then stream two VALUE_FLOW_PORTs and finalize."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    assert sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                                                first_port).status == 0x9000
    assert sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                                                second_port).status == 0x9000
    return sol.finalize_generic_clear_signing()


def test_cs_authored_port_cut_accepted(backend, sol):
    """The two ports as their author cut them: the first carries the ACTIVE_WHEN guard,
    the second does not. This cut reaches the committed digest and finalize succeeds."""
    guarded = _build_value_flow_port(account_index=0, amount_path=BRIDGE_PATH_U64,
                                     direction=PORT_DIRECTION_INPUT)
    guard = format_tlv(VFP_TAG_ACTIVE_WHEN, ACTIVE_WHEN_IS_SIGNER)
    unguarded = _build_value_flow_port(account_index=0, amount_path=BRIDGE_PATH_U64,
                                       direction=PORT_DIRECTION_OUTPUT)
    authored_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, guarded + guard),
                                         (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, unguarded)])

    assert _stream_two_ports(sol, guarded + guard, unguarded, authored_hash).status == 0x9000
    _wipe_session(sol)


def test_cs_recut_port_boundary_never_completes(backend, sol):
    """The host moves the trailing ACTIVE_WHEN guard off the first port and onto the
    front of the second one. Not one byte of the stream changes, and both APDUs parse,
    but the digest commits to each substructure's length: the template never commits
    and finalize refuses as incomplete."""
    guarded = _build_value_flow_port(account_index=0, amount_path=BRIDGE_PATH_U64,
                                     direction=PORT_DIRECTION_INPUT)
    guard = format_tlv(VFP_TAG_ACTIVE_WHEN, ACTIVE_WHEN_IS_SIGNER)
    unguarded = _build_value_flow_port(account_index=0, amount_path=BRIDGE_PATH_U64,
                                       direction=PORT_DIRECTION_OUTPUT)
    authored_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, guarded + guard),
                                         (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, unguarded)])
    # The stream sent below is guarded ‖ guard ‖ unguarded either way: only the
    # boundary between the two APDUs moves, three bytes to the left.
    with pytest.raises(ExceptionRAPDU) as exc_info:
        _stream_two_ports(sol, guarded, guard + unguarded, authored_hash)
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE


def test_cs_hide_rule_hides_instruction(backend, sol):
    """A HIDE_RULE whose isSigner condition holds for its target hides the instruction
    post-merge. Account 0 is the device signer, so the rule fires; with the sole
    instruction hidden the review has nothing to show and PROMPT UI DISPLAY reports
    CLEAR_SIGNING_INCOMPLETE."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    hide_rule = _build_hide_rule(target_account_index=0)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE
    _wipe_session(sol)


def test_cs_hide_rule_not_triggered_shows_instruction(backend, sol, scenario_navigator,
                                                      root_pytest_dir):
    """The same isSigner HIDE_RULE aimed at a non-signer account does not fire, so the
    instruction survives and PROMPT UI DISPLAY produces its review instead of reporting
    CLEAR_SIGNING_INCOMPLETE."""
    other_account = bytes(Pubkey.from_string("4K2V1kpVycZ6qSFsNdz2FtpNxnJs17eBNzf9rdCMcKoe"))
    message = _craft_instruction_with_accounts(sol,
                                               BRIDGE_PROGRAM_ID,
                                               _bridge_instruction_data(1000, 5_000_000),
                                               [other_account])
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    # Account 1 is the extra non-signer, so isSigner fails and the instruction stays visible.
    hide_rule = _build_hide_rule(target_account_index=1)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── Attested owner bindings and the canonical ATA requirement ─────────────────
#
# An attested OWNER says who owns a token account, not who may close it, so the device admits
# an attested binding only for the canonical ATA of the attested owner.
# The binding is observed through an ACTIVE_WHEN isSigner port: an admitted binding activates
# the port, a dropped one leaves it unresolved, which pins the instruction to the review.


def _build_signer_owned_port(account_index: int) -> bytes:
    """A native port on `account_index`, active only when that account belongs to the device
    signer."""
    return (_build_value_flow_port(account_index=account_index, amount_path=BRIDGE_PATH_U64)
            + format_tlv(VFP_TAG_ACTIVE_WHEN, ACTIVE_WHEN_IS_SIGNER))


def _provide_signer_owned_port_descriptor(sol: SolanaClient, **assoc_kwargs) -> None:
    """The bridge descriptor with a signer-owned port on account 1, the account under test, and
    an isSigner HIDE_RULE on account 0, the device signer, which always holds."""
    display_field = _build_display_field(BRIDGE_PATH_U32)
    port = _build_signer_owned_port(1)
    hide_rule = _build_hide_rule(target_account_index=0)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port),
                                              (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
        **assoc_kwargs,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)


def _begin_token_account_session(sol: SolanaClient, token_account: bytes) -> None:
    """Open a session on a one-instruction message whose account 1 is the token account."""
    message = _craft_instruction_with_accounts(sol,
                                               BRIDGE_PROGRAM_ID,
                                               _bridge_instruction_data(1000, 5_000_000),
                                               [token_account])
    _begin_session(sol, message)


def test_cs_attested_owner_canonical_ata_hides(backend, sol):
    """The attested account is the canonical ATA of the device signer for the attested mint,
    so the binding is admitted, the signer-owned port is active and the sole instruction is
    hidden."""
    signer = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    ata = bytes(get_associated_token_address(signer, Pubkey.from_bytes(CHAIN_MINT)))
    _begin_token_account_session(sol, ata)
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=ata,
                                    mint=CHAIN_MINT,
                                    owner=bytes(signer),
                                    pre_balance=0)
    _provide_signer_owned_port_descriptor(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE
    _wipe_session(sol)


def test_cs_attested_owner_canonical_token_2022_ata_hides(backend, sol):
    """The same account derived under the Token-2022 program: the descriptor never says which
    token program holds the account, so the device tries both and the binding is admitted."""
    signer = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    ata = bytes(get_associated_token_address(signer, Pubkey.from_bytes(CHAIN_MINT),
                                             token_program_id=TOKEN_2022_PROGRAM_ID))
    _begin_token_account_session(sol, ata)
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=ata,
                                    mint=CHAIN_MINT,
                                    owner=bytes(signer),
                                    pre_balance=0)
    _provide_signer_owned_port_descriptor(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE
    _wipe_session(sol)


def test_cs_attested_owner_non_ata_shows_instruction(backend, sol, scenario_navigator,
                                                     root_pytest_dir):
    """The attack case: a keypair token account the device signer genuinely owns, while a third
    party keeps its close authority. The address is not the canonical ATA of the attested
    owner, so the binding is dropped, the signer-owned port is unresolved and the instruction
    stays on screen."""
    signer = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    keypair_account = bytes(Pubkey.from_string("4K2V1kpVycZ6qSFsNdz2FtpNxnJs17eBNzf9rdCMcKoe"))
    _begin_token_account_session(sol, keypair_account)
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=keypair_account,
                                    mint=CHAIN_MINT,
                                    owner=signer,
                                    pre_balance=0)
    _provide_signer_owned_port_descriptor(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_attested_owner_without_mint_shows_instruction(backend, sol, scenario_navigator,
                                                          root_pytest_dir):
    """The account is the canonical ATA of the attested owner, but the descriptor omits MINT.
    The device cannot derive the address without it, so the binding is dropped and the
    instruction stays on screen."""
    signer = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    ata = bytes(get_associated_token_address(signer, Pubkey.from_bytes(CHAIN_MINT)))
    _begin_token_account_session(sol, ata)
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=ata,
                                    owner=bytes(signer),
                                    pre_balance=0)
    _provide_signer_owned_port_descriptor(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def _reset_ingest_rejected(sol, reset: bytes) -> None:
    """Open a bridge template announcing `reset` and expect the device to refuse it."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_substructures_hash([(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)]),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_account_reset_domain_rules_enforced(backend, sol):
    """A reset with a missing or unknown domain, or with fields of the other domain, is refused
    at ingest: the device cannot use a balance that it cannot place in a domain."""
    base = (format_tlv(ACCOUNT_RESET_TAG_VERSION, 1)
            + format_tlv(ACCOUNT_RESET_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_ACCOUNT_RESET)
            + format_tlv(ACCOUNT_RESET_TAG_ACCOUNT_INDEX, 0))
    native_token = (format_tlv(TOKEN_VALUE_TAG_KIND, TOKEN_KIND_DIRECT)
                    + format_tlv(TOKEN_VALUE_TAG_VALUE,
                                 format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                                 + format_tlv(ValueTag.PAYLOAD, CHAIN_MINT)))

    # No VALUE_KIND at all.
    _reset_ingest_rejected(sol, base)
    # A VALUE_KIND outside the enum.
    _reset_ingest_rejected(sol, base + format_tlv(ACCOUNT_RESET_TAG_VALUE_KIND, 0x42))
    # An SPL_TOKEN reset naming no mint.
    _reset_ingest_rejected(sol, base + format_tlv(ACCOUNT_RESET_TAG_VALUE_KIND,
                                                  PORT_VALUE_KIND_SPL_TOKEN))
    # A native reset carrying a mint.
    _reset_ingest_rejected(sol, base
                           + format_tlv(ACCOUNT_RESET_TAG_VALUE_KIND, PORT_VALUE_KIND_NATIVE)
                           + format_tlv(ACCOUNT_RESET_TAG_TOKEN, native_token))
    # A native reset asking for the token domain's corroboration.
    _reset_ingest_rejected(sol, base
                           + format_tlv(ACCOUNT_RESET_TAG_VALUE_KIND, PORT_VALUE_KIND_NATIVE)
                           + format_tlv(ACCOUNT_RESET_TAG_REQUIRE_ZERO, 1))
    # An SPL_TOKEN reset asking for the native domain's corroboration.
    _reset_ingest_rejected(sol, base
                           + format_tlv(ACCOUNT_RESET_TAG_VALUE_KIND, PORT_VALUE_KIND_SPL_TOKEN)
                           + format_tlv(ACCOUNT_RESET_TAG_TOKEN, native_token)
                           + format_tlv(ACCOUNT_RESET_TAG_REQUIRE_NATIVE_ZERO, 1))


def test_cs_account_reset_forwarded(backend, sol):
    """An ACCOUNT_RESET with a CONSTANT reset value and a RESET_SCOPE (program id +
    discriminator) is decoded, its account resolves, and the session finalizes."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    account_reset = _build_account_reset(account_index=0,
                                         value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                         token_mint=CHAIN_MINT,
                                         reset_constant=struct.pack("<Q", 0),
                                         scope_program_id=BRIDGE_PROGRAM_ID,
                                         scope_discriminators=[BRIDGE_DISCRIMINATOR])
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def test_cs_reset_scope_witness_malformed_rejected(backend, sol):
    """A RESET_SCOPE is plain or witnessed. A partial witness, a witness mixed with
    SCOPE_DISCRIMINATOR, or a WITNESS_CONSUMER of the wrong size is refused at ingest."""
    base = _build_account_reset(account_index=0)
    program = format_tlv(RESET_SCOPE_TAG_PROGRAM_ID, BRIDGE_PROGRAM_ID)
    reset_index = format_tlv(RESET_SCOPE_TAG_WITNESS_RESET_INDEX, 0)
    consumer = format_tlv(RESET_SCOPE_TAG_WITNESS_CONSUMER, bytes([0]) + BRIDGE_DISCRIMINATOR)
    malformed_scopes = [
        program + reset_index,
        program + consumer,
        program + reset_index + consumer
        + format_tlv(RESET_SCOPE_TAG_DISCRIMINATOR, BRIDGE_DISCRIMINATOR),
        program + reset_index + format_tlv(RESET_SCOPE_TAG_WITNESS_CONSUMER, b''),
        program + reset_index + format_tlv(RESET_SCOPE_TAG_WITNESS_CONSUMER, bytes(10)),
        program + reset_index + reset_index + consumer,
    ]
    for scope in malformed_scopes:
        _reset_ingest_rejected(sol, base + format_tlv(ACCOUNT_RESET_TAG_RESET_SCOPE, scope))


def test_cs_reset_scope_witness_index_out_of_range_refused(backend, sol):
    """A WITNESS_RESET_INDEX past the accounts of the declaring instruction means the
    descriptor does not describe that instruction, so finalize refuses the transaction."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    account_reset = _build_account_reset(account_index=0,
                                         scope_program_id=BRIDGE_PROGRAM_ID,
                                         witness_reset_index=1,
                                         witness_consumers=[(0, BRIDGE_DISCRIMINATOR)])
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)])
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


# Two SPL_TOKEN resets that each read both their amount and their mint from the arguments.
#   [0] STRUCT(0x20) field_count=5 refs=[1,2,3,2,3]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] U64(0x04)
#   [3] PUBKEY_32(0x11)
RESET_PATHS_POOL = bytes([4, IDL_KIND_STRUCT, 5, 1, 2, 3, 2, 3,
                          IDL_KIND_BYTES_FIXED, 0x00, 0x01, IDL_KIND_U64, IDL_KIND_PUBKEY_32])
RESET_PATHS_PATH_FIRST_AMOUNT = b'\x01\x01'
RESET_PATHS_PATH_FIRST_MINT = b'\x01\x02'
RESET_PATHS_PATH_SECOND_AMOUNT = b'\x01\x03'
RESET_PATHS_PATH_SECOND_MINT = b'\x01\x04'
RESET_PATHS_FIRST_ACCOUNT = b'\x51' * 32
RESET_PATHS_SECOND_ACCOUNT = b'\x52' * 32


def test_cs_account_reset_amount_and_mint_paths_walked(backend, sol):
    """Each reset registers two ARGUMENT_PATHs with the walk, its amount and its DIRECT mint.
    Every one of them is resolved and the session finalizes."""
    data = (BRIDGE_DISCRIMINATOR
            + struct.pack("<Q", 0) + CHAIN_MINT
            + struct.pack("<Q", 5_000_000) + CHAIN_MINT)
    message = _craft_instruction_with_accounts(sol, BRIDGE_PROGRAM_ID, data,
                                               [RESET_PATHS_FIRST_ACCOUNT,
                                                RESET_PATHS_SECOND_ACCOUNT])
    _begin_session(sol, message)

    display_field = _build_display_field(RESET_PATHS_PATH_SECOND_AMOUNT)
    first_reset = _build_account_reset(account_index=1,
                                       require_zero=False,
                                       value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                       token_mint_path=RESET_PATHS_PATH_FIRST_MINT,
                                       reset_path=RESET_PATHS_PATH_FIRST_AMOUNT)
    second_reset = _build_account_reset(account_index=2,
                                        require_zero=False,
                                        value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                        token_mint_path=RESET_PATHS_PATH_SECOND_MINT,
                                        reset_path=RESET_PATHS_PATH_SECOND_AMOUNT)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_ACCOUNT_RESET, first_reset),
                                              (SUBSTRUCTURE_TYPE_ACCOUNT_RESET, second_reset)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=RESET_PATHS_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, first_reset)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, second_reset)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


# ── Instructions with no intent ───────────────────────────────────────────────
#
# An empty OPERATION_TYPE means the instruction is never shown: a bridge tracker, an oracle
# refresh. It is still walked and still feeds the merge guards.

NO_INTENT_PROGRAM_ID = b'\x41' * 32
NO_INTENT_DISCRIMINATOR = b'\x41'

# IDL type pool for an instruction whose data is only its discriminator:
#   [0] STRUCT(0x20) field_count=1 refs=[1]
#   [1] BYTES_FIXED(0x12) fixed_size=1
NO_INTENT_POOL = bytes([2, 0x20, 1, 1, 0x12, 0x00, 0x01])


def _craft_no_intent_message(sol: SolanaClient, *, with_visible: bool) -> bytes:
    """The intent-less instruction, optionally preceded by a bridge instruction that shows,
    so the review has something left to display."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    instructions = []
    if with_visible:
        instructions.append(Instruction(
            program_id=Pubkey.from_bytes(BRIDGE_PROGRAM_ID),
            accounts=[signer_meta],
            data=_bridge_instruction_data(1000, 5_000_000),
        ))
    instructions.append(Instruction(
        program_id=Pubkey.from_bytes(NO_INTENT_PROGRAM_ID),
        accounts=[signer_meta],
        data=NO_INTENT_DISCRIMINATOR,
    ))
    return sol.craft_tx(instructions, sender)


def _provide_bridge_visible(sol: SolanaClient) -> None:
    """The bridge instruction with one raw display field, as the surviving screen."""
    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)


def _provide_no_intent(sol: SolanaClient) -> None:
    """The instruction with an empty OPERATION_TYPE. It announces the digest of an empty
    substructure stream, so the INSTRUCTION_INFO commits the template and nothing follows."""
    sol.provide_instruction_info(
        program_id=NO_INTENT_PROGRAM_ID,
        discriminator=NO_INTENT_DISCRIMINATOR,
        operation_type="",
        program_name="Tracker",
        substructures_hash=_substructures_hash([]),
        idl_type_pool=NO_INTENT_POOL,
        idl_root_type=0,
    )


def test_cs_no_intent_without_substructures_is_not_displayed(backend, sol, scenario_navigator,
                                                             root_pytest_dir):
    """A descriptor that sends no substructure commits its template on the INSTRUCTION_INFO,
    and the instruction is dropped just the same."""
    _begin_session(sol, _craft_no_intent_message(sol, with_visible=True))
    _provide_bridge_visible(sol)
    _provide_no_intent(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_no_intent_alone_leaves_nothing_to_review(backend, sol):
    """With nothing else in the transaction, every item is dropped and PROMPT UI DISPLAY has
    no review to build."""
    _begin_session(sol, _craft_no_intent_message(sol, with_visible=False))
    _provide_no_intent(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE
    _wipe_session(sol)


@pytest.mark.parametrize("substructure_type", [SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT,
                                               SUBSTRUCTURE_TYPE_DISPLAY_FIELD,
                                               SUBSTRUCTURE_TYPE_HIDE_RULE],
                         ids=["port", "display_field", "hide_rule"])
def test_cs_no_intent_rejects_every_substructure_but_a_reset(backend, sol, substructure_type):
    """The device removes an instruction with an empty OPERATION_TYPE before it builds any
    screen. A port, a display field and a hide rule all need a screen, so the device refuses
    the descriptor when the substructure stream completes."""
    _begin_session(sol, _craft_no_intent_message(sol, with_visible=False))
    tlv = {
        SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT: _build_constant_amount_port(
            account_index=0, amount=1, direction=PORT_DIRECTION_OUTPUT),
        SUBSTRUCTURE_TYPE_DISPLAY_FIELD: _build_account_display_field(0, "Signer"),
        SUBSTRUCTURE_TYPE_HIDE_RULE: _build_hide_rule(target_account_index=0),
    }[substructure_type]

    sol.provide_instruction_info(
        program_id=NO_INTENT_PROGRAM_ID,
        discriminator=NO_INTENT_DISCRIMINATOR,
        operation_type="",
        program_name="Tracker",
        substructures_hash=_substructures_hash([(substructure_type, tlv)]),
        idl_type_pool=NO_INTENT_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(substructure_type, tlv)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_no_intent_substructure_after_empty_digest_rejected(backend, sol):
    """The template was committed on the INSTRUCTION_INFO, so a substructure arriving after
    it finds no template open and is refused."""
    _begin_session(sol, _craft_no_intent_message(sol, with_visible=False))
    _provide_no_intent(sol)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD,
                                             _build_account_display_field(0, "Signer"))
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE
    _wipe_session(sol)


# ── Merge engine end-to-end: a symbolic-junction chain ────────────────────────
#
# Three programs standing in for the wrap pattern that dominates real Solana
# transactions:
#
#   create    declares the junction account coming into existence, empty
#   transfer  moves a concrete amount from the signer into the junction
#   wrap      drains the junction's whole balance and re-declares it as a token
#
# The wrap names no amount, so the device may only fold it into the transfer when
# the create's ACCOUNT_RESET vouches for the junction having started empty. Each
# test below removes one part of that proof and checks the review follows.

CHAIN_CREATE_PROGRAM_ID = b'\x31' * 32
CHAIN_CREATE_DISCRIMINATOR = b'\x31'
CHAIN_TRANSFER_PROGRAM_ID = b'\x32' * 32
CHAIN_TRANSFER_DISCRIMINATOR = b'\x32'
CHAIN_WRAP_PROGRAM_ID = b'\x33' * 32
CHAIN_WRAP_DISCRIMINATOR = b'\x33'

# IDL type pool for an instruction whose data is only its discriminator:
#   [0] STRUCT(0x20) field_count=1 refs=[1]
#   [1] BYTES_FIXED(0x12) fixed_size=1
CHAIN_DISCRIMINATOR_ONLY_POOL = bytes([2, 0x20, 1, 1, 0x12, 0x00, 0x01])

# IDL type pool for discriminator || u64 amount.
#   [0] STRUCT(0x20) field_count=2 refs=[1,2]
#   [1] BYTES_FIXED(0x12) fixed_size=1
#   [2] U64(0x04)
CHAIN_TRANSFER_POOL = bytes([3, 0x20, 2, 1, 2, 0x12, 0x00, 0x01, 0x04])
CHAIN_TRANSFER_PATH_AMOUNT = b'\x01\x01'

CHAIN_TRANSFER_AMOUNT = 5_000_000
CHAIN_JUNCTION = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
CHAIN_MINT = bytes(Pubkey.from_string("So11111111111111111111111111111111111111112"))
# Owner attested alongside the junction's pre-balance. Only the pre-balance bears on
# the merge, so this is any address; it must not be fetched from the device, since an
# unrelated instruction mid-session abandons the clear-signing session.
CHAIN_OWNER = bytes(Pubkey.from_string("4K2V1kpVycZ6qSFsNdz2FtpNxnJs17eBNzf9rdCMcKoe"))

# Slot layout shared by the three instructions: the signer, then the junction, then
# the mint. Every instruction lists the slots it references, in this order.
CHAIN_SLOT_SIGNER = 0
CHAIN_SLOT_JUNCTION = 1
CHAIN_SLOT_MINT = 2


def _craft_chain_message(sol: SolanaClient) -> bytes:
    """The three-instruction message the merge-chain tests share."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    junction_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_JUNCTION),
                                is_signer=False, is_writable=True)
    mint_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_MINT),
                            is_signer=False, is_writable=False)

    create = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_CREATE_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=CHAIN_CREATE_DISCRIMINATOR,
    )
    transfer = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_TRANSFER_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=CHAIN_TRANSFER_DISCRIMINATOR + struct.pack("<Q", CHAIN_TRANSFER_AMOUNT),
    )
    wrap = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_WRAP_PROGRAM_ID),
        accounts=[signer_meta, junction_meta, mint_meta],
        data=CHAIN_WRAP_DISCRIMINATOR,
    )
    return sol.craft_tx([create, transfer, wrap], sender)


def _provide_chain_create(sol: SolanaClient, *, reset: bytes = None) -> None:
    """The create instruction: an output port declaring the junction empty, plus the
    ACCOUNT_RESET that vouches for it. `reset` omitted means no reset is declared."""
    port = _build_constant_amount_port(account_index=CHAIN_SLOT_JUNCTION, amount=0,
                                       direction=PORT_DIRECTION_OUTPUT)
    account_field = _build_account_display_field(CHAIN_SLOT_JUNCTION, "Account")
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)]
    if reset is not None:
        substructures.append((SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset))

    sol.provide_instruction_info(
        program_id=CHAIN_CREATE_PROGRAM_ID,
        discriminator=CHAIN_CREATE_DISCRIMINATOR,
        operation_type="Create account",
        program_name="Chain",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_DISCRIMINATOR_ONLY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)
    if reset is not None:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)


def _provide_chain_transfer(sol: SolanaClient, *, reset: bytes = None) -> None:
    """The transfer instruction: its first account in, its second account out, both at the
    amount its instruction data carries, and a "To" field on its second account. `reset` given
    is declared as its ACCOUNT_RESET."""
    amount_field = _build_amount_display_field(CHAIN_TRANSFER_PATH_AMOUNT, 9, "Amount")
    destination_field = _build_account_display_field(CHAIN_SLOT_JUNCTION, "To")
    input_port = _build_value_flow_port(account_index=CHAIN_SLOT_SIGNER,
                                       amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                       direction=PORT_DIRECTION_INPUT)
    output_port = _build_value_flow_port(account_index=CHAIN_SLOT_JUNCTION,
                                        amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                        direction=PORT_DIRECTION_OUTPUT)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field),
                     (SUBSTRUCTURE_TYPE_DISPLAY_FIELD, destination_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)]
    if reset is not None:
        substructures.append((SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset))

    sol.provide_instruction_info(
        program_id=CHAIN_TRANSFER_PROGRAM_ID,
        discriminator=CHAIN_TRANSFER_DISCRIMINATOR,
        operation_type="Send",
        program_name="Chain",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_TRANSFER_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, destination_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)
    if reset is not None:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)


def _provide_chain_wrap(sol: SolanaClient) -> None:
    """The wrap instruction: it drains and refills the junction's whole balance,
    changing the form of the value without naming an amount."""
    account_field = _build_account_display_field(CHAIN_SLOT_JUNCTION, "Account")
    input_port = _build_balance_port(account_index=CHAIN_SLOT_JUNCTION,
                                     value_kind=PORT_VALUE_KIND_NATIVE,
                                     direction=PORT_DIRECTION_INPUT)
    output_port = _build_balance_port(account_index=CHAIN_SLOT_JUNCTION,
                                      value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                      direction=PORT_DIRECTION_OUTPUT,
                                      token_account_index=CHAIN_SLOT_MINT)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)]

    sol.provide_instruction_info(
        program_id=CHAIN_WRAP_PROGRAM_ID,
        discriminator=CHAIN_WRAP_DISCRIMINATOR,
        operation_type="Wrap",
        program_name="Chain",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_DISCRIMINATOR_ONLY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)


def _provide_chain(sol: SolanaClient, *, reset: bytes = None) -> None:
    _provide_chain_create(sol, reset=reset)
    _provide_chain_transfer(sol)
    _provide_chain_wrap(sol)


def _craft_transfer_wrap_message(sol: SolanaClient) -> bytes:
    """The same chain without its create step, so no instruction outside the junction
    pair writes the junction. What vouches for the junction balance is then the only
    thing deciding the collapse."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    junction_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_JUNCTION),
                                is_signer=False, is_writable=True)
    mint_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_MINT),
                            is_signer=False, is_writable=False)

    transfer = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_TRANSFER_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=CHAIN_TRANSFER_DISCRIMINATOR + struct.pack("<Q", CHAIN_TRANSFER_AMOUNT),
    )
    wrap = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_WRAP_PROGRAM_ID),
        accounts=[signer_meta, junction_meta, mint_meta],
        data=CHAIN_WRAP_DISCRIMINATOR,
    )
    return sol.craft_tx([transfer, wrap], sender)


def _provide_transfer_wrap(sol: SolanaClient) -> None:
    _provide_chain_transfer(sol)
    _provide_chain_wrap(sol)


def test_cs_symbolic_junction_collapses(backend, sol, scenario_navigator, root_pytest_dir):
    """The create's ACCOUNT_RESET vouches for the junction starting empty, so the
    whole balance the wrap moves is exactly what the transfer put there. The wrap is
    folded into the transfer and the review shows two screens instead of three."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=False))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def _provide_chain_create_no_intent(sol: SolanaClient, reset: bytes) -> None:
    """The create with an empty OPERATION_TYPE and no port. It keeps only the ACCOUNT_RESET
    for the junction, which is the one substructure such a descriptor can declare."""
    substructures = [(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)]

    sol.provide_instruction_info(
        program_id=CHAIN_CREATE_PROGRAM_ID,
        discriminator=CHAIN_CREATE_DISCRIMINATOR,
        operation_type="",
        program_name="Chain",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_DISCRIMINATOR_ONLY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)


def test_cs_no_intent_reset_still_admits_collapse(backend, sol, scenario_navigator,
                                                  root_pytest_dir):
    """The create is dropped, but its ACCOUNT_RESET still vouches for the junction starting
    empty, so the wrap folds into the transfer as it does behind a create that shows."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain_create_no_intent(sol, _build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                              require_zero=False))
    _provide_chain_transfer(sol)
    _provide_chain_wrap(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_reset_vouches_only_in_its_own_domain(backend, sol, scenario_navigator,
                                                root_pytest_dir):
    """The create declares the token balance of the junction, but the wrap takes lamports. An
    account holds one balance per domain and the domains are separate: a token account with no
    tokens still holds lamports. Nothing vouches for the wrap leg, so both instructions keep a
    screen, where a native reset merges them."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=False,
                                                  value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                                  token_mint=CHAIN_MINT))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_without_reset_shows_both(backend, sol, scenario_navigator,
                                                       root_pytest_dir):
    """Without an ACCOUNT_RESET nothing states what the junction held before the
    transfer, so the amount the wrap moves is unknown and both instructions are
    reviewed on their own screens."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def _provide_chain_wrap_foreign_token(sol: SolanaClient) -> None:
    """The wrap declaring the leg it takes in as an unrelated token rather than as
    lamports. Its mint is read from the junction's own address, which is any mint that is
    not wrapped SOL."""
    account_field = _build_account_display_field(CHAIN_SLOT_JUNCTION, "Account")
    input_port = _build_balance_port(account_index=CHAIN_SLOT_JUNCTION,
                                     value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                     direction=PORT_DIRECTION_INPUT,
                                     token_account_index=CHAIN_SLOT_JUNCTION)
    output_port = _build_balance_port(account_index=CHAIN_SLOT_JUNCTION,
                                      value_kind=PORT_VALUE_KIND_SPL_TOKEN,
                                      direction=PORT_DIRECTION_OUTPUT,
                                      token_account_index=CHAIN_SLOT_MINT)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)]

    sol.provide_instruction_info(
        program_id=CHAIN_WRAP_PROGRAM_ID,
        discriminator=CHAIN_WRAP_DISCRIMINATOR,
        operation_type="Wrap",
        program_name="Chain",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_DISCRIMINATOR_ONLY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)


def test_cs_junction_token_mismatch_shows_both(backend, sol, scenario_navigator,
                                               root_pytest_dir):
    """Lamports and an unrelated token meeting on one account are not the same value. The
    ACCOUNT_RESET vouches for the junction balance here, so the token identity is the only
    thing left to decide the collapse, and it refuses: the transfer keeps the screen naming
    the account its lamports went to, and the wrap keeps its own."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain_create(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                         require_zero=False))
    _provide_chain_transfer(sol)
    _provide_chain_wrap_foreign_token(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_reset_scope_mismatch_shows_both(backend, sol, scenario_navigator,
                                                              root_pytest_dir):
    """A RESET_SCOPE naming another program does not vouch for the wrap, so the
    collapse is refused and both instructions are reviewed."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=False,
                                                  scope_program_id=CHAIN_TRANSFER_PROGRAM_ID))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_reset_scope_match_collapses(backend, sol, scenario_navigator,
                                                          root_pytest_dir):
    """A RESET_SCOPE naming the wrap's program and discriminator prefix vouches for
    it, so the collapse stands."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(
        account_index=CHAIN_SLOT_JUNCTION,
        require_zero=False,
        scope_program_id=CHAIN_WRAP_PROGRAM_ID,
        scope_discriminators=[CHAIN_WRAP_DISCRIMINATOR]))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# The token ledger the create writes its snapshot to, another ledger, and their slots: the create
# lists the ledger after the junction, the wrap lists its ledger after the mint.
WITNESS_LEDGER = b'\x61' * 32
WITNESS_OTHER_LEDGER = b'\x62' * 32
WITNESS_CREATE_SLOT_LEDGER = 2
WITNESS_WRAP_SLOT_LEDGER = 3


def _craft_witness_chain_message(sol: SolanaClient, wrap_ledger: bytes) -> bytes:
    """The merge-chain message where the create writes WITNESS_LEDGER and the wrap reads
    `wrap_ledger`. The transfer between them does not list any ledger."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    junction_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_JUNCTION),
                                is_signer=False, is_writable=True)
    mint_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_MINT),
                            is_signer=False, is_writable=False)

    create = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_CREATE_PROGRAM_ID),
        accounts=[signer_meta, junction_meta,
                  AccountMeta(pubkey=Pubkey.from_bytes(WITNESS_LEDGER),
                              is_signer=False, is_writable=True)],
        data=CHAIN_CREATE_DISCRIMINATOR,
    )
    transfer = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_TRANSFER_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=CHAIN_TRANSFER_DISCRIMINATOR + struct.pack("<Q", CHAIN_TRANSFER_AMOUNT),
    )
    wrap = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_WRAP_PROGRAM_ID),
        accounts=[signer_meta, junction_meta, mint_meta,
                  AccountMeta(pubkey=Pubkey.from_bytes(wrap_ledger),
                              is_signer=False, is_writable=False)],
        data=CHAIN_WRAP_DISCRIMINATOR,
    )
    return sol.craft_tx([create, transfer, wrap], sender)


def _review_witness_chain(sol: SolanaClient, scenario_navigator, root_pytest_dir,
                          wrap_ledger: bytes) -> None:
    """Stream the chain with a create reset witnessed on its ledger, then review and sign."""
    _begin_session(sol, _craft_witness_chain_message(sol, wrap_ledger))
    _provide_chain(sol, reset=_build_account_reset(
        account_index=CHAIN_SLOT_JUNCTION,
        require_zero=False,
        scope_program_id=CHAIN_WRAP_PROGRAM_ID,
        witness_reset_index=WITNESS_CREATE_SLOT_LEDGER,
        witness_consumers=[(WITNESS_WRAP_SLOT_LEDGER, CHAIN_WRAP_DISCRIMINATOR)]))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_reset_scope_witness_same_ledger_collapses(backend, sol, scenario_navigator,
                                                      root_pytest_dir):
    """The wrap reads the ledger the create wrote, so the witnessed scope vouches for it
    and the collapse stands."""
    _review_witness_chain(sol, scenario_navigator, root_pytest_dir, WITNESS_LEDGER)


def test_cs_reset_scope_witness_other_ledger_shows_both(backend, sol, scenario_navigator,
                                                        root_pytest_dir):
    """The wrap reads another ledger, which holds a snapshot this transaction did not take.
    The witness refuses the collapse and both instructions are reviewed."""
    _review_witness_chain(sol, scenario_navigator, root_pytest_dir, WITNESS_OTHER_LEDGER)


def test_cs_scoped_reset_seeds_no_known_balance(backend, sol, scenario_navigator,
                                                root_pytest_dir):
    """The transfer fills the junction and declares, in the same instruction, what it then
    holds, so no write comes between the declaration and the wrap. The declaration has a
    RESET_SCOPE on a program that this transaction does not carry. A scoped reset states what one
    program records, not what the account holds, so it gives no known balance: the wrap leg stays
    symbolic, the guard reads the scope and refuses, and both instructions show, the wrap with the
    account it empties. If the device used the value, the leg equals the transfer amount, the
    junction is an exact relay and the device never reads the scope."""
    _begin_session(sol, _craft_transfer_wrap_message(sol))
    _provide_chain_transfer(sol, reset=_build_account_reset(
        account_index=CHAIN_SLOT_JUNCTION,
        require_zero=False,
        reset_constant=struct.pack("<Q", CHAIN_TRANSFER_AMOUNT),
        scope_program_id=CHAIN_CREATE_PROGRAM_ID))
    _provide_chain_wrap(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── A known balance and the writes that end it ────────────────────────────────
#
# A stale figure needs four instructions to show itself. One declares what an account holds,
# one writes that account without declaring a port on it, and a relay then hands the account's
# whole balance to a sink. The first two carry no intent and are dropped from the review, so
# what the user sees is the relay and the sink, collapsed into one screen or kept as two.

STALE_DECLARER_PROGRAM_ID = b'\x34' * 32
STALE_DECLARER_DISCRIMINATOR = b'\x34'
STALE_WRITER_PROGRAM_ID = b'\x35' * 32
STALE_WRITER_DISCRIMINATOR = b'\x35'
STALE_RELAY_PROGRAM_ID = b'\x36' * 32
STALE_RELAY_DISCRIMINATOR = b'\x36'
STALE_SINK_PROGRAM_ID = b'\x37' * 32
STALE_SINK_DISCRIMINATOR = b'\x37'

STALE_AMOUNT = 7_000_000
STALE_DEST = b'\x51' * 32
STALE_OTHER = b'\x52' * 32


def _craft_stale_balance_message(sol: SolanaClient, *, junction_writable: bool) -> bytes:
    """The four-instruction message. A Solana message header marks writability once for the
    whole transaction, so an account is either written by every instruction listing it or by
    none of them, and that single flag is what the two tests differ by."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    junction_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_JUNCTION),
                                is_signer=False, is_writable=junction_writable)
    dest_meta = AccountMeta(pubkey=Pubkey.from_bytes(STALE_DEST),
                            is_signer=False, is_writable=True)
    other_meta = AccountMeta(pubkey=Pubkey.from_bytes(STALE_OTHER),
                             is_signer=False, is_writable=True)
    amount = struct.pack("<Q", STALE_AMOUNT)

    declarer = Instruction(
        program_id=Pubkey.from_bytes(STALE_DECLARER_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=STALE_DECLARER_DISCRIMINATOR,
    )
    writer = Instruction(
        program_id=Pubkey.from_bytes(STALE_WRITER_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=STALE_WRITER_DISCRIMINATOR,
    )
    relay = Instruction(
        program_id=Pubkey.from_bytes(STALE_RELAY_PROGRAM_ID),
        accounts=[signer_meta, junction_meta, dest_meta],
        data=STALE_RELAY_DISCRIMINATOR + amount,
    )
    sink = Instruction(
        program_id=Pubkey.from_bytes(STALE_SINK_PROGRAM_ID),
        accounts=[signer_meta, dest_meta, other_meta],
        data=STALE_SINK_DISCRIMINATOR + amount,
    )
    return sol.craft_tx([declarer, writer, relay, sink], sender)


def _provide_stale_balance_chain(sol: SolanaClient) -> None:
    """The four descriptors. The declarer states what the junction holds, the writer states
    nothing at all, and the relay reads the junction's whole balance."""
    reset = _build_account_reset(account_index=1, require_zero=False,
                                 reset_constant=struct.pack("<Q", STALE_AMOUNT))
    sol.provide_instruction_info(
        program_id=STALE_DECLARER_PROGRAM_ID,
        discriminator=STALE_DECLARER_DISCRIMINATOR,
        operation_type="",
        program_name="Chain",
        substructures_hash=_substructures_hash([(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)]),
        idl_type_pool=CHAIN_DISCRIMINATOR_ONLY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, reset)

    # No substructure at all: the writer declares no port, no field and no reset, and the
    # only thing it contributes is the account list the message itself carries.
    sol.provide_instruction_info(
        program_id=STALE_WRITER_PROGRAM_ID,
        discriminator=STALE_WRITER_DISCRIMINATOR,
        operation_type="",
        program_name="Chain",
        substructures_hash=_substructures_hash([]),
        idl_type_pool=CHAIN_DISCRIMINATOR_ONLY_POOL,
        idl_root_type=0,
    )

    relay_amount_field = _build_amount_display_field(CHAIN_TRANSFER_PATH_AMOUNT, 9, "Amount")
    relay_source_field = _build_account_display_field(1, "From")
    relay_input = _build_balance_port(account_index=1, value_kind=PORT_VALUE_KIND_NATIVE,
                                      direction=PORT_DIRECTION_INPUT)
    relay_output = _build_value_flow_port(account_index=2,
                                          amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                          direction=PORT_DIRECTION_OUTPUT)
    relay_substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, relay_amount_field),
                           (SUBSTRUCTURE_TYPE_DISPLAY_FIELD, relay_source_field),
                           (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, relay_input),
                           (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, relay_output)]
    sol.provide_instruction_info(
        program_id=STALE_RELAY_PROGRAM_ID,
        discriminator=STALE_RELAY_DISCRIMINATOR,
        operation_type="Relay",
        program_name="Chain",
        substructures_hash=_substructures_hash(relay_substructures),
        idl_type_pool=CHAIN_TRANSFER_POOL,
        idl_root_type=0,
    )
    for substructure_type, tlv in relay_substructures:
        sol.provide_instruction_substructure(substructure_type, tlv)

    sink_amount_field = _build_amount_display_field(CHAIN_TRANSFER_PATH_AMOUNT, 9, "Amount")
    sink_destination_field = _build_account_display_field(2, "To")
    sink_input = _build_value_flow_port(account_index=1,
                                        amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                        direction=PORT_DIRECTION_INPUT)
    sink_output = _build_value_flow_port(account_index=2,
                                         amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                         direction=PORT_DIRECTION_OUTPUT)
    sink_substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, sink_amount_field),
                          (SUBSTRUCTURE_TYPE_DISPLAY_FIELD, sink_destination_field),
                          (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, sink_input),
                          (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, sink_output)]
    sol.provide_instruction_info(
        program_id=STALE_SINK_PROGRAM_ID,
        discriminator=STALE_SINK_DISCRIMINATOR,
        operation_type="Send",
        program_name="Chain",
        substructures_hash=_substructures_hash(sink_substructures),
        idl_type_pool=CHAIN_TRANSFER_POOL,
        idl_root_type=0,
    )
    for substructure_type, tlv in sink_substructures:
        sol.provide_instruction_substructure(substructure_type, tlv)


def test_cs_undeclared_write_drops_a_known_balance(backend, sol, scenario_navigator,
                                                   root_pytest_dir):
    """The writer lists the junction writable and declares no port on it, so the figure the
    declarer stated is no longer what the account holds. The relay's whole-balance leg stays
    symbolic, the guard asks what vouches for the junction, and a reset stating a non-zero
    balance vouches for nothing: the relay and the sink keep a screen each."""
    _begin_session(sol, _craft_stale_balance_message(sol, junction_writable=True))
    _provide_stale_balance_chain(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_read_only_reference_keeps_a_known_balance(backend, sol, scenario_navigator,
                                                      root_pytest_dir):
    """The same four instructions with the junction read-only for the whole transaction. No
    instruction can have changed the account, so the relay's leg resolves to the declared
    figure, the junction is an exact relay, and the relay folds into the sink."""
    _begin_session(sol, _craft_stale_balance_message(sol, junction_writable=False))
    _provide_stale_balance_chain(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_pre_balance_zero_needs_attestation(backend, sol,
                                                                 scenario_navigator,
                                                                 root_pytest_dir):
    """A reset carrying REQUIRE_NATIVE_PRE_BALANCE_ZERO obliges the device to read the
    account's attested pre-balance. With no TOKEN_ACCOUNT_STATE for the junction
    there is nothing to read, so the reset vouches for nothing and both
    instructions are reviewed."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=True))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_pre_balance_zero_attested_collapses(backend, sol,
                                                                  scenario_navigator,
                                                                  root_pytest_dir):
    """The same reset with an attested zero pre-balance for the junction: the
    precondition holds, so the collapse stands."""
    _begin_session(sol, _craft_chain_message(sol))
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=CHAIN_JUNCTION,
                                    mint=CHAIN_MINT,
                                    owner=sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH),
                                    pre_balance=0)
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=True))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_pre_balance_non_zero_shows_both(backend, sol,
                                                              scenario_navigator,
                                                              root_pytest_dir):
    """An attested non-zero lamport excess contradicts the native reset's
    REQUIRE_NATIVE_PRE_BALANCE_ZERO: the junction already held value the reset does not
    account for, so both instructions are reviewed."""
    _begin_session(sol, _craft_chain_message(sol))
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=CHAIN_JUNCTION,
                                    mint=CHAIN_MINT,
                                    owner=sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH),
                                    pre_balance=0,
                                    native_pre_balance=42)
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=True))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_non_existing_ata_collapses(backend, sol, scenario_navigator,
                                                         root_pytest_dir):
    """The junction account does not exist on chain yet, so its attested state carries
    neither mint nor owner. The zero pre-balance is all REQUIRE_NATIVE_PRE_BALANCE_ZERO needs,
    so the collapse stands."""
    _begin_session(sol, _craft_chain_message(sol))
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=CHAIN_JUNCTION,
                                    pre_balance=0)
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=True))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_attested_empty_collapses(backend, sol, scenario_navigator,
                                                      root_pytest_dir):
    """An attested zero pre-balance vouches for the junction on its own: the chain says
    the account held nothing before the transaction, which is what a reset would have had
    to establish. Nothing outside the pair writes the junction here, so the collapse
    stands with no ACCOUNT_RESET declared at all."""
    _begin_session(sol, _craft_transfer_wrap_message(sol))
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=CHAIN_JUNCTION,
                                    pre_balance=0)
    _provide_transfer_wrap(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_attested_non_empty_shows_both(backend, sol, scenario_navigator,
                                                            root_pytest_dir):
    """The same pair with a non-zero attested lamport excess. The wrap takes in lamports, so
    the native figure is the one that bears on its leg: the junction already held value no
    instruction accounts for, nothing vouches for it, and both instructions are reviewed. The
    token balance is attested empty and says nothing here, the two domains being separate."""
    _begin_session(sol, _craft_transfer_wrap_message(sol))
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=CHAIN_JUNCTION,
                                    mint=CHAIN_MINT,
                                    owner=sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH),
                                    pre_balance=0,
                                    native_pre_balance=42)
    _provide_transfer_wrap(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_no_attestation_shows_both(backend, sol, scenario_navigator,
                                                        root_pytest_dir):
    """The same pair with no TOKEN_ACCOUNT_STATE at all, which is what isolates the
    attestation as the reason the two tests above differ."""
    _begin_session(sol, _craft_transfer_wrap_message(sol))
    _provide_transfer_wrap(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_attestation_does_not_excuse_the_writer(backend, sol,
                                                                     scenario_navigator,
                                                                     root_pytest_dir):
    """The attestation vouches for the account, but the create instruction still writes
    it and only a reset an instruction declares itself excuses its own write. The create
    therefore remains an unaccounted depositor and all three instructions are reviewed."""
    _begin_session(sol, _craft_chain_message(sol))
    sol.provide_token_account_state(challenge=sol.get_challenge(),
                                    account_address=CHAIN_JUNCTION,
                                    pre_balance=0)
    _provide_chain(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_symbolic_junction_collapse_rejected(backend, sol, scenario_navigator,
                                                root_pytest_dir):
    """The collapsed review is rejected: the app refuses to sign."""
    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=False))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        with sol.send_prompt_ui_display():
            scenario_navigator.review_reject(path=root_pytest_dir)
    assert exc_info.value.status == ErrorType.USER_CANCEL
    _wipe_session(sol)


def test_cs_rejected_review_leaves_next_review_unchanged(backend, sol, navigator,
                                                         scenario_navigator, root_pytest_dir):
    """A clear-signing review rejected on its first separator page, then an off-chain message
    review that must show the screens of test_sign_offchain_message_v0_ascii_ok."""
    if backend.device.is_nano:
        pytest.skip("Nano review rejection is reachable only after the last pair")

    _begin_session(sol, _craft_transfer_wrap_message(sol))
    _provide_transfer_wrap(sol)
    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        with sol.send_prompt_ui_display():
            navigator.navigate([NavInsID.SWIPE_CENTER_TO_LEFT,
                                NavInsID.USE_CASE_REVIEW_REJECT,
                                NavInsID.USE_CASE_CHOICE_CONFIRM])
    assert exc_info.value.status == ErrorType.USER_CANCEL
    _wipe_session(sol)
    backend.wait_for_home_screen()

    from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    message = V0OffchainMessage(b"Test message", from_public_key).serialize()
    with sol.send_async_sign_offchain_message(SOL.SOL_PACKED_DERIVATION_PATH, message):
        scenario_navigator.review_approve(path=root_pytest_dir,
                                          test_name="test_sign_offchain_message_v0_ascii_ok")
    verify_signature(from_public_key, message, sol.get_async_response().data)


# ── Full instruction display ──────────────────────────────────────────────────
#
# The setting turns off the two stages that take instructions out of the review.
# Each test below is the same fixture as the test it mirrors, with the setting on.


def test_cs_full_instruction_display_shows_the_whole_chain(backend, sol, scenario_navigator,
                                                           navigation_helper, root_pytest_dir):
    """The fixture of test_cs_symbolic_junction_collapses, which folds the wrap into the
    transfer and reviews two instructions. With full instruction display the collapse does
    not run, so all three reach a screen and the transfer names the junction it pays rather
    than the token the wrap produced."""
    navigation_helper.enable_full_instruction_display()

    _begin_session(sol, _craft_chain_message(sol))
    _provide_chain(sol, reset=_build_account_reset(account_index=CHAIN_SLOT_JUNCTION,
                                                  require_zero=False))

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_full_instruction_display_shows_a_hidden_instruction(backend, sol, scenario_navigator,
                                                                navigation_helper,
                                                                root_pytest_dir):
    """The fixture of test_cs_hide_rule_hides_instruction, where the only instruction is
    hidden and PROMPT UI DISPLAY reports CLEAR_SIGNING_INCOMPLETE. With full instruction
    display the hide stage does not run, so the instruction keeps its screen and the review
    goes through."""
    navigation_helper.enable_full_instruction_display()

    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    hide_rule = _build_hide_rule(target_account_index=0)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── FEE RELAY: sRFC 41 "Port amount renderability" ───────────────────────────
#
#   fee relay  in (signer,   10_000_000) -> out (junction,    5_000_000)
#   transfer   in (junction,  5_000_000) -> out (destination, 5_000_000)
#
# The junction legs agree, so the fee relay folds into the transfer, and the transfer's input
# leg takes the 10_000_000 that leaves the signer. The other 5_000_000 goes to an account that
# no port declares. The transfer's input and output ports read one amount argument.

FEE_RELAY_PROGRAM_ID = b'\x38' * 32
FEE_RELAY_DISCRIMINATOR = b'\x38'
FEE_RELAY_AMOUNT_IN = 10_000_000
FEE_RELAY_DESTINATION = bytes(Pubkey.from_string("4K2V1kpVycZ6qSFsNdz2FtpNxnJs17eBNzf9rdCMcKoe"))

# IDL type pool for discriminator || u64 amount in || u64 amount out.
#   [0] STRUCT(0x20) field_count=3 refs=[1,2,2]
#   [1] BYTES_FIXED(0x12) fixed_size=1
#   [2] U64(0x04)
FEE_RELAY_POOL = bytes([3, 0x20, 3, 1, 2, 2, 0x12, 0x00, 0x01, 0x04])
FEE_RELAY_PATH_AMOUNT_IN = b'\x01\x01'
FEE_RELAY_PATH_AMOUNT_OUT = b'\x01\x02'

# Slot layout of both instructions: where the value leaves, then where it goes.
FEE_RELAY_SLOT_SOURCE = 0
FEE_RELAY_SLOT_TARGET = 1


def _craft_fee_relay_message(sol: SolanaClient) -> bytes:
    """The fee relay into the junction, then the chain transfer out of it."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    junction_meta = AccountMeta(pubkey=Pubkey.from_bytes(CHAIN_JUNCTION),
                                is_signer=False, is_writable=True)
    destination_meta = AccountMeta(pubkey=Pubkey.from_bytes(FEE_RELAY_DESTINATION),
                                   is_signer=False, is_writable=True)

    fee_relay = Instruction(
        program_id=Pubkey.from_bytes(FEE_RELAY_PROGRAM_ID),
        accounts=[signer_meta, junction_meta],
        data=FEE_RELAY_DISCRIMINATOR + struct.pack("<QQ", FEE_RELAY_AMOUNT_IN,
                                                   CHAIN_TRANSFER_AMOUNT),
    )
    transfer = Instruction(
        program_id=Pubkey.from_bytes(CHAIN_TRANSFER_PROGRAM_ID),
        accounts=[junction_meta, destination_meta],
        data=CHAIN_TRANSFER_DISCRIMINATOR + struct.pack("<Q", CHAIN_TRANSFER_AMOUNT),
    )
    return sol.craft_tx([fee_relay, transfer], sender)


def _provide_fee_relay(sol: SolanaClient) -> None:
    """The fee relay: its input port reads the amount in, its output port the amount out."""
    amount_field = _build_amount_display_field(FEE_RELAY_PATH_AMOUNT_IN, 9, "Amount")
    target_field = _build_account_display_field(FEE_RELAY_SLOT_TARGET, "To")
    input_port = _build_value_flow_port(account_index=FEE_RELAY_SLOT_SOURCE,
                                       amount_path=FEE_RELAY_PATH_AMOUNT_IN,
                                       direction=PORT_DIRECTION_INPUT)
    output_port = _build_value_flow_port(account_index=FEE_RELAY_SLOT_TARGET,
                                        amount_path=FEE_RELAY_PATH_AMOUNT_OUT,
                                        direction=PORT_DIRECTION_OUTPUT)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field),
                     (SUBSTRUCTURE_TYPE_DISPLAY_FIELD, target_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)]

    sol.provide_instruction_info(
        program_id=FEE_RELAY_PROGRAM_ID,
        discriminator=FEE_RELAY_DISCRIMINATOR,
        operation_type="Send",
        program_name="Fee relay",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=FEE_RELAY_POOL,
        idl_root_type=0,
    )
    for substructure_type, tlv in substructures:
        sol.provide_instruction_substructure(substructure_type, tlv)


def test_cs_fee_relay_shows_the_source_outflow(backend, sol, scenario_navigator,
                                               root_pytest_dir):
    """The transfer survives with two figures on its amount argument: 0.01 on its input port,
    0.005 on its output port. The review shows the 0.01 that leaves the signer."""
    _begin_session(sol, _craft_fee_relay_message(sol))
    _provide_fee_relay(sol)
    _provide_chain_transfer(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


@pytest.mark.parametrize("constant_width", [3, 5, 16])
def test_cs_amount_constant_odd_width_rejected(backend, sol, constant_width):
    """An AMOUNT_VALUE CONSTANT has no kind, so its byte count gives its width. A count that is
    not an integer width makes the descriptor malformed: the substructure is refused on arrival
    and not stored as an amount that nothing can read."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    account_reset = _build_account_reset(account_index=0,
                                         require_zero=False,
                                         reset_constant=bytes(constant_width))
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)])

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_amount_constant_integer_widths_accepted(backend, sol):
    """The four integer widths a constant amount may carry are all accepted."""
    for constant_width in (1, 2, 4, 8):
        message = _craft_single_instruction_message(sol,
                                                    BRIDGE_PROGRAM_ID,
                                                    _bridge_instruction_data(1000, 5_000_000))
        _begin_session(sol, message)

        display_field = _build_display_field(BRIDGE_PATH_U32)
        account_reset = _build_account_reset(account_index=0,
                                             require_zero=False,
                                             reset_constant=bytes(constant_width))
        substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                                  (SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)])

        sol.provide_instruction_info(
            program_id=BRIDGE_PROGRAM_ID,
            discriminator=BRIDGE_DISCRIMINATOR,
            operation_type="Transfer",
            program_name="Bridge",
            substructures_hash=substructures_hash,
            idl_type_pool=BRIDGE_POOL,
            idl_root_type=0,
        )
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_ACCOUNT_RESET, account_reset)

        assert sol.finalize_generic_clear_signing().status == 0x9000
        _wipe_session(sol)


def test_cs_twenty_instructions_finalize(backend, sol):
    """Twenty instructions sharing one template walk, merge and render. On Flex, the display
    renderer runs out of pool memory near the thirtieth instruction, before the merge engine
    scratch does. Twenty stays inside that limit, so a heavier per-instruction footprint shows."""
    message = _craft_multi_instruction_message(sol, ALT_PROGRAM_ID, ALT_DISCRIMINATOR, 20)
    _begin_session(sol, message)

    display_field = _build_account_display_field(0, "Account")
    sol.provide_instruction_info(
        program_id=ALT_PROGRAM_ID,
        discriminator=ALT_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="AltProg",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=ALT_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


# OWNER_ASSOC_OWNER read from ACCOUNT_PATH slot 0, the device signer.
DEVICE_SIGNER_OWNER_VALUE = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                             + format_tlv(ValueTag.PAYLOAD, bytes([0])))


def _begin_two_instructions_on_token_account_session(sol: SolanaClient) -> None:
    """Open a session on two instructions whose account 1 is the same keypair token account."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_two_instructions_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        first_extra=[token_account],
        second_extra=[token_account],
    )
    _begin_session(sol, message)


def test_owner_assoc_binding_does_not_satisfy_hide_is_signer(backend, sol, scenario_navigator,
                                                             root_pytest_dir):
    """Both instructions bind a token account to the device signer and hide on isSigner of
    that account. A token account bound to the device signer is not its key, so the second
    instruction is not hidden either and both stay on screen."""
    _begin_two_instructions_on_token_account_session(sol)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    hide_rule = _build_hide_rule(target_account_index=1)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)])
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
        owner_assoc_account=1,
        owner_assoc_owner_value=DEVICE_SIGNER_OWNER_VALUE,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_owner_assoc_binding_applies_after_declaring_instruction(backend, sol,
                                                                  scenario_navigator,
                                                                  root_pytest_dir):
    """Both instructions bind a token account to the device signer and carry a signer-owned
    port on it. The first instruction does not see its own binding, its port is unresolved and
    it stays on screen. The second sees the binding of the first, its port is active and it is
    hidden."""
    _begin_two_instructions_on_token_account_session(sol)
    _provide_signer_owned_port_descriptor(sol,
                                          owner_assoc_account=1,
                                          owner_assoc_owner_value=DEVICE_SIGNER_OWNER_VALUE)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_unknown_substructure_type_rejected(backend, sol):
    """An unknown substructure type byte is refused even though its bytes still
    fold into the substructure hash."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(0x7F, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_more_instructions_than_old_template_cap(backend, sol):
    """Five instructions sharing one template finalize: the walk buffers are sized to the
    instruction count."""
    data = _bridge_instruction_data(1000, 5_000_000)
    message = _craft_multi_instruction_message(sol, BRIDGE_PROGRAM_ID, data, 5)
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def test_cs_more_display_fields_than_old_cap(backend, sol):
    """A template with twelve display fields is assembled, walked and rendered: the field array
    and the walk buffers are sized to the field count."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    fields = [_build_display_field(BRIDGE_PATH_U32)]
    for i in range(11):
        fields.append(_build_display_field_named(BRIDGE_PATH_U32, f"Field{i}"))
    substructures_hash = _display_fields_hash(*fields)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    for field in fields:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def test_bridge_with_account_path_field(backend, sol, scenario_navigator, root_pytest_dir):
    """An instruction with both ARGUMENT_PATH and ACCOUNT_PATH display fields.
    The ACCOUNT_PATH field should resolve to the base58 pubkey of the referenced account."""

    destination_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[destination_pubkey],
    )
    _begin_session(sol, message)

    # Two display fields: first an ACCOUNT_PATH (account index 1 = destination),
    # then an ARGUMENT_PATH (the u32 value from instruction data).
    account_field = _build_account_display_field(1, "Destination")
    argument_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(account_field, argument_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, argument_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── ITERATE-ALL OVER A HOST-COUNTED ARRAY ────────────────────────────────────

# Same discriminator and program as the bridge fixtures, with an argument struct of
# {BYTES_FIXED(1), Vec<{u8 to, u8 amount}>} so the element count comes from the data.
#   [0] STRUCT(0x20) field_count=2 refs=[1,2]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] ARRAY_PREFIXED(0x26) len_kind=U32 ref=3
#   [3] STRUCT(0x20) field_count=2 refs=[4,4]
#   [4] U8(0x01)
BRIDGE_ITER_POOL = bytes([
    5,
    IDL_KIND_STRUCT, 2, 1, 2,
    IDL_KIND_BYTES_FIXED, 0x00, 0x01,
    IDL_KIND_ARRAY_PREFIXED, IDL_KIND_U32, 3,
    IDL_KIND_STRUCT, 2, 4, 4,
    IDL_KIND_U8,
])

# Struct steps are one byte, array steps two: 0xFFFF addresses every element.
BRIDGE_PATH_ITER_TO = b'\x03\x01\xff\xff\x00'
BRIDGE_PATH_ITER_AMOUNT = b'\x03\x01\xff\xff\x01'
BRIDGE_PATH_ELEMENT_ZERO_TO = b'\x03\x01\x00\x00\x00'


def _bridge_iter_instruction_data(recipients) -> bytes:
    """Discriminator, element count, then one (to, amount) pair per recipient."""
    data = BRIDGE_DISCRIMINATOR + struct.pack("<I", len(recipients))
    for to, amount in recipients:
        data += bytes([to, amount])
    return data


def _stream_iter_session(sol, recipients):
    """Stream one session whose descriptor displays every element of the array."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_iter_instruction_data(recipients))
    _begin_session(sol, message)

    to_field = _build_display_field_named(BRIDGE_PATH_ITER_TO, "Recipient")
    amount_field = _build_display_field_named(BRIDGE_PATH_ITER_AMOUNT, "Amount")
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(to_field, amount_field),
        idl_type_pool=BRIDGE_ITER_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, to_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field)
    assert sol.finalize_generic_clear_signing().status == 0x9000


def test_bridge_iterates_every_array_element(backend, sol, scenario_navigator, root_pytest_dir):
    """Two display fields over one array render one record per element, each numbered."""
    _stream_iter_session(sol, [(1, 30), (2, 40)])

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_bridge_iterates_an_appended_array_element(backend, sol, scenario_navigator,
                                                   root_pytest_dir):
    """The same signed descriptor covers a third recipient the host appended: the review
    shows it instead of signing it unseen."""
    _stream_iter_session(sol, [(1, 30), (2, 40), (3, 50)])

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_bridge_empty_array_displays_no_element(backend, sol, scenario_navigator,
                                                root_pytest_dir):
    """An array the transaction states is empty is an absence, not a disagreement: the
    fields are left out and the rest of the review still signs."""
    _stream_iter_session(sol, [])

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_substructure_element_index_under_host_counted_array_rejected(backend, sol):
    """The transaction picks the element count, so a path authored against element 0 says
    nothing about how many elements the host sends. The descriptor is refused at ingest."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_iter_instruction_data([(1, 30), (2, 40)]))
    _begin_session(sol, message)

    field = _build_display_field_named(BRIDGE_PATH_ELEMENT_ZERO_TO, "Recipient")
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(field),
        idl_type_pool=BRIDGE_ITER_POOL,
        idl_root_type=0,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_substructure_path_ending_on_a_container_rejected(backend, sol):
    """A path stopping on the array names no value at all, so the device refuses the
    descriptor rather than accept a field it could only drop."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_iter_instruction_data([(1, 30)]))
    _begin_session(sol, message)

    field = _build_display_field_named(b'\x01\x01', "Recipients")
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(field),
        idl_type_pool=BRIDGE_ITER_POOL,
        idl_root_type=0,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def _bridge_raw_param_field(param: bytes, name: str) -> bytes:
    """A DISPLAY_FIELD (PARAM_RAW) carrying a caller-built PARAM payload."""
    return (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
            + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
            + format_tlv(DISPLAY_FIELD_TAG_NAME, name)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_RAW)
            + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))


def _refuse_bridge_substructure(sol, field: bytes) -> None:
    """Stream a bridge session up to the substructure and expect it to be refused."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_param_raw_constant_source_rejected(backend, sol):
    """PARAM_RAW carries no IDL kind, so a literal embedded in the descriptor cannot be
    rendered. A CONSTANT source is refused at ingest."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_CONSTANT)
                 + format_tlv(ValueTag.PAYLOAD, struct.pack("<I", 99)))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    _refuse_bridge_substructure(sol, _bridge_raw_param_field(param, "Fee"))


def test_cs_param_missing_version_rejected(backend, sol):
    """VERSION is mandatory in every PARAM struct."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, BRIDGE_PATH_U32))
    param = format_tlv(PARAM_TAG_VALUE, value_tlv)
    _refuse_bridge_substructure(sol, _bridge_raw_param_field(param, "Amount"))


def test_cs_param_amount_missing_decimals_rejected(backend, sol):
    """DECIMALS is mandatory in PARAM_AMOUNT: without it the device would show the raw
    integer as a whole-unit amount."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, BRIDGE_PATH_U64))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv))
    field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
             + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
             + format_tlv(DISPLAY_FIELD_TAG_NAME, "Amount")
             + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_AMOUNT)
             + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))
    _refuse_bridge_substructure(sol, field)


def test_cs_param_trusted_name_missing_types_rejected(backend, sol):
    """TYPES is mandatory in PARAM_TRUSTED_NAME."""
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, BRIDGE_PATH_U32))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + format_tlv(PARAM_TRUSTED_NAME_TAG_SOURCES,
                          bytes([TRUSTED_NAME_SOURCE_CRYPTO_ASSET_LIST])))
    field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
             + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
             + format_tlv(DISPLAY_FIELD_TAG_NAME, "Token")
             + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_TRUSTED_NAME)
             + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))
    _refuse_bridge_substructure(sol, field)


# IDL type pool for every RAW scalar kind format_leaf must render.
#   [0] STRUCT(0x20) field_count=8 refs=[1..8]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] I64  [3] U128  [4] I128  [5] F32  [6] F64  [7] SHORT_U16  [8] BOOL_U16
SCALARS_POOL = bytes([9,
                      IDL_KIND_STRUCT, 8, 1, 2, 3, 4, 5, 6, 7, 8,
                      0x12, 0x00, 0x01,
                      IDL_KIND_I64,
                      IDL_KIND_U128,
                      IDL_KIND_I128,
                      IDL_KIND_F32,
                      IDL_KIND_F64,
                      IDL_KIND_SHORT_U16,
                      IDL_KIND_BOOL_U16])

SCALARS_VALUES = [
    ("I64", struct.pack("<q", -1234567)),
    ("U128", (2 ** 100).to_bytes(16, "little")),
    ("I128", (-(2 ** 100)).to_bytes(16, "little", signed=True)),
    ("F32", struct.pack("<f", -2.5)),
    ("F64", struct.pack("<d", 1.5)),
    ("ShortU16", b'\xac\x02'),
    ("BoolU16", b'\x00\x01'),
]


def test_bridge_raw_scalar_kinds(backend, sol, scenario_navigator, root_pytest_dir):
    """Every RAW scalar kind that format_leaf must render, read from the instruction
    data: signed integers, 128-bit integers, floats, a multi-byte compact-u16 and a
    multi-byte bool."""

    data = BRIDGE_DISCRIMINATOR + b"".join(value for _, value in SCALARS_VALUES)
    message = _craft_single_instruction_message(sol, BRIDGE_PROGRAM_ID, data)
    _begin_session(sol, message)

    fields = [_build_display_field_named(bytes([1, index + 1]), name)
              for index, (name, _) in enumerate(SCALARS_VALUES)]
    substructures_hash = _display_fields_hash(*fields)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=SCALARS_POOL,
        idl_root_type=0,
    )

    for field in fields:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_bridge_prompt_without_complete_substructures_rejected(backend):
    """FINALIZE before the substructure stream matches SUBSTRUCTURES_HASH
    must be refused."""
    sol = SolanaClient(backend)

    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    # No substructure provided: the template never completes.
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE


def test_bridge_prompt_without_session_rejected(backend):
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_finalize_without_session_rejected(backend):
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_prompt_without_finalize_rejected(backend):
    sol = SolanaClient(backend)

    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)  # noqa: F841

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    # Skip FINALIZE, go straight to PROMPT — must be rejected
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def test_substruct_type_mismatch_rejected(backend):
    """SUBSTRUCT_TYPE in the TLV must match the APDU type byte."""
    sol = SolanaClient(backend)

    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        substructures_hash=b'\x00' * 32,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    # Build a DISPLAY_FIELD with SUBSTRUCT_TYPE=0x01 (VALUE_FLOW_PORT) mismatch
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, BRIDGE_PATH_U32))
    param_raw = (format_tlv(PARAM_TAG_VERSION, 1)
                 + format_tlv(PARAM_TAG_VALUE, value_tlv))
    bad_display_field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
                         + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, 0x01)
                         + format_tlv(DISPLAY_FIELD_TAG_NAME, "Amount")
                         + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_RAW)
                         + format_tlv(DISPLAY_FIELD_TAG_PARAM, param_raw))

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, bad_display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


# ── PARAM_TYPE formatting tests ──────────────────────────────────────────────

def test_bridge_amount_with_decimals(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_AMOUNT: a u64 value with 9 decimals displays as scaled amount."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 1_000_000_000))
    _begin_session(sol, message)

    # Path to the u64 field (index 2 in the struct)
    display_field = _build_amount_display_field(BRIDGE_PATH_U64, 9, "Amount")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_bridge_token_amount_native(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_TOKEN_AMOUNT with is_native=1: displays as 'X SOL'."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 1_000_000_000))
    _begin_session(sol, message)

    display_field = _build_token_amount_display_field(BRIDGE_PATH_U64, True, "Amount")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_bridge_token_amount_unknown(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_TOKEN_AMOUNT with no mint reference (MINT_NONE): the amount is a
    plain number with no ticker, so it renders bare as 'X'."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 1_000_000))
    _begin_session(sol, message)

    display_field = _build_token_amount_display_field(BRIDGE_PATH_U64, False, "Amount")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── TOKEN_AMOUNT mint resolution (TOKEN_ACCOUNT_STATE consumption) ────────────

def test_token_amount_resolved_via_token_account_state(backend, sol, scenario_navigator,
                                                        root_pytest_dir):
    """A TOKEN_AMOUNT whose TOKEN is an ACCOUNT_PATH pointing at an SPL token
    account. The mint is not an in-transaction account, so it is resolved from
    the TOKEN_ACCOUNT_STATE cache, then formatted with the dynamic token's
    ticker/decimals: '1.5 GORK'."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 1_500_000),
        extra_accounts=[token_account],
    )
    _begin_session(sol, message)

    sol.provide_dynamic_token(ticker="GORK", magnitude=6, is_token_2022=False,
                              mint_address=SOL.GORK_MINT_ADDRESS)

    challenge = sol.get_challenge()
    sol.provide_token_account_state(
        challenge=challenge,
        account_address=token_account,
        mint=SOL.GORK_MINT_PUBLIC_KEY,
        owner=b'\x33' * 32,
        pre_balance=10_000_000,
    )

    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_ACCOUNT_PATH, token_payload=bytes([1]))
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_token_amount_constant_mint(backend, sol, scenario_navigator, root_pytest_dir):
    """A TOKEN_AMOUNT whose TOKEN is a CONSTANT 32-byte mint. No TOKEN_ACCOUNT_STATE
    is needed: the reference is itself the mint and resolves directly to the
    dynamic token's ticker/decimals."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 2_000_000))
    _begin_session(sol, message)

    sol.provide_dynamic_token(ticker="GORK", magnitude=6, is_token_2022=False,
                              mint_address=SOL.GORK_MINT_ADDRESS)

    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_CONSTANT, token_payload=SOL.GORK_MINT_PUBLIC_KEY)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_token_amount_decimals_override(backend, sol, scenario_navigator, root_pytest_dir):
    """A DECIMALS override replaces the dynamic token's magnitude (6) with 2, so
    a raw value of 150 renders as '1.5 GORK' instead of '0.00015 GORK'."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 150))
    _begin_session(sol, message)

    sol.provide_dynamic_token(ticker="GORK", magnitude=6, is_token_2022=False,
                              mint_address=SOL.GORK_MINT_ADDRESS)

    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_CONSTANT, token_payload=SOL.GORK_MINT_PUBLIC_KEY,
        decimals=2)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_mint_assoc_contradicting_attested_mint_refused(backend, sol):
    """The transaction binds a token account to the GORK mint while its attested state names
    USDC. The account cannot hold both, so the device refuses."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 1_500_000),
        extra_accounts=[token_account, SOL.GORK_MINT_PUBLIC_KEY],
    )
    _begin_session(sol, message)

    sol.provide_token_account_state(
        challenge=sol.get_challenge(),
        account_address=token_account,
        mint=SOL.USDC_MINT_PUBLIC_KEY,
        owner=b'\x33' * 32,
        pre_balance=0,
    )
    _provide_assoc_template(sol, _build_display_field(BRIDGE_PATH_U32),
                            mint_assoc_account=1, mint_assoc_mint=2)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_owner_assoc_contradicting_attested_owner_refused(backend, sol):
    """The transaction binds a token account to one owner while its attested state names
    another. The attested account is not the canonical ATA of its owner, and the device still
    refuses."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    bound_owner = b'\x33' * 32
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        extra_accounts=[token_account, bound_owner],
    )
    _begin_session(sol, message)

    sol.provide_token_account_state(
        challenge=sol.get_challenge(),
        account_address=token_account,
        mint=SOL.USDC_MINT_PUBLIC_KEY,
        owner=b'\x44' * 32,
        pre_balance=0,
    )
    # OWNER_ASSOC_ACCOUNT = slot 1, OWNER = ACCOUNT_PATH slot 2.
    owner_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                   + format_tlv(ValueTag.PAYLOAD, bytes([2])))
    _provide_assoc_template(sol, _build_display_field(BRIDGE_PATH_U32),
                            owner_assoc_account=1, owner_assoc_owner_value=owner_value)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_assoc_agreeing_with_attested_state_accepted(backend, sol, scenario_navigator,
                                                     root_pytest_dir):
    """The transaction binds a token account to the GORK mint and to the device signer, and its
    attested state names the same mint and owner. The device accepts the agreeing sources.
    The attested mint applies to the declaring instruction too, so '1.5 GORK' is shown."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    device_signer = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 1_500_000),
        extra_accounts=[token_account, SOL.GORK_MINT_PUBLIC_KEY],
    )
    _begin_session(sol, message)

    sol.provide_dynamic_token(ticker="GORK", magnitude=6, is_token_2022=False,
                              mint_address=SOL.GORK_MINT_ADDRESS)
    sol.provide_token_account_state(
        challenge=sol.get_challenge(),
        account_address=token_account,
        mint=SOL.GORK_MINT_PUBLIC_KEY,
        owner=device_signer,
        pre_balance=0,
    )
    # OWNER_ASSOC_ACCOUNT = slot 1, OWNER = ACCOUNT_PATH slot 0, the device signer.
    owner_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                   + format_tlv(ValueTag.PAYLOAD, bytes([0])))
    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_ACCOUNT_PATH, token_payload=bytes([1]))
    _provide_assoc_template(sol, display_field,
                            mint_assoc_account=1, mint_assoc_mint=2,
                            owner_assoc_account=1, owner_assoc_owner_value=owner_value)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_mint_assoc_attested_state_without_mint_accepted(backend, sol, scenario_navigator,
                                                         root_pytest_dir):
    """The token account does not exist on chain yet, so its attested state names no mint.
    The absent field does not contradict the MINT_ASSOC binding, so the device accepts.
    The declaring instruction does not see its own binding, so the amount shows raw."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 1_500_000),
        extra_accounts=[token_account, SOL.GORK_MINT_PUBLIC_KEY],
    )
    _begin_session(sol, message)

    sol.provide_token_account_state(
        challenge=sol.get_challenge(),
        account_address=token_account,
        pre_balance=0,
    )
    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_ACCOUNT_PATH, token_payload=bytes([1]))
    _provide_assoc_template(sol, display_field, mint_assoc_account=1, mint_assoc_mint=2)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def _craft_two_instructions_with_accounts(sol: SolanaClient, program_id: bytes, data: bytes,
                                          first_extra: list, second_extra: list) -> bytes:
    """Build a message with two instructions sharing one (program_id, discriminator)
    template, each carrying its own non-signer accounts."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    instructions = []
    for extra_accounts in (first_extra, second_extra):
        accounts = [AccountMeta(pubkey=sender, is_signer=True, is_writable=True)]
        for pubkey_bytes in extra_accounts:
            accounts.append(AccountMeta(pubkey=Pubkey.from_bytes(pubkey_bytes),
                                        is_signer=False, is_writable=True))
        instructions.append(Instruction(program_id=Pubkey.from_bytes(program_id),
                                        accounts=accounts,
                                        data=data))
    return sol.craft_tx(instructions, sender)


def _provide_assoc_template(sol: SolanaClient, display_field: bytes, **assoc_kwargs) -> None:
    """Provide the Bridge template with one display field plus the given
    MINT_ASSOC / OWNER_ASSOC pair."""
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
        **assoc_kwargs,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)


def test_mint_assoc_conflicting_mints_refused(backend, sol):
    """Two instructions bind the same token account to two different mints. Both claims
    cannot hold, so the device refuses."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_two_instructions_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        first_extra=[token_account, SOL.GORK_MINT_PUBLIC_KEY],
        second_extra=[token_account, SOL.USDC_MINT_PUBLIC_KEY],
    )
    _begin_session(sol, message)

    _provide_assoc_template(sol, _build_display_field(BRIDGE_PATH_U32),
                            mint_assoc_account=1, mint_assoc_mint=2)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_mint_assoc_repeated_identical_binding_accepted(backend, sol, scenario_navigator,
                                                        root_pytest_dir):
    """Two instructions bind the same token account to the same mint, as a repeated
    idempotent create does. The claims agree and the device accepts them. A binding applies
    only after its declaring instruction: the first amount shows raw, the second '5 GORK'."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_two_instructions_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        first_extra=[token_account, SOL.GORK_MINT_PUBLIC_KEY],
        second_extra=[token_account, SOL.GORK_MINT_PUBLIC_KEY],
    )
    _begin_session(sol, message)

    sol.provide_dynamic_token(ticker="GORK", magnitude=6, is_token_2022=False,
                              mint_address=SOL.GORK_MINT_ADDRESS)

    # The TOKEN reference is the bound account itself, so the binding is what carries the
    # ticker to the screen.
    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_ACCOUNT_PATH, token_payload=bytes([1]))
    _provide_assoc_template(sol, display_field, mint_assoc_account=1, mint_assoc_mint=2)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_owner_assoc_conflicting_owners_refused(backend, sol):
    """Two instructions bind the same token account to two different owners. Both claims
    cannot hold, so the device refuses."""
    token_account = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    first_owner = b'\x33' * 32
    second_owner = b'\x44' * 32
    message = _craft_two_instructions_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        first_extra=[token_account, first_owner],
        second_extra=[token_account, second_owner],
    )
    _begin_session(sol, message)

    # OWNER_ASSOC_ACCOUNT = slot 1, OWNER = ACCOUNT_PATH slot 2, which differs per instruction.
    owner_value = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                   + format_tlv(ValueTag.PAYLOAD, bytes([2])))
    _provide_assoc_template(sol, _build_display_field(BRIDGE_PATH_U32),
                            owner_assoc_account=1, owner_assoc_owner_value=owner_value)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_token_amount_argument_path_token_rejected(backend):
    """A TOKEN reference sourced from ARGUMENT_PATH is not supported and must be
    refused at ingest, when the substructure is provided."""
    sol = SolanaClient(backend)
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 1_500_000))
    _begin_session(sol, message)

    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_ARGUMENT_PATH, token_payload=BRIDGE_PATH_DISC)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_bridge_account_param_type(backend, sol, scenario_navigator, root_pytest_dir):
    """ACCOUNT_PATH source: displays the base58 address."""
    destination_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[destination_pubkey],
    )
    _begin_session(sol, message)

    display_field = _build_account_display_field(1, "Destination")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_bridge_amount_param_with_account_path(backend, sol):
    """PARAM_AMOUNT cannot format an account address, so an ACCOUNT_PATH VALUE under it is
    refused at ingest rather than quietly re-rendered as an address under an amount label."""
    destination_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol,
        BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[destination_pubkey],
    )
    _begin_session(sol, message)

    # PARAM_AMOUNT pointing at account index 1 with a decimals tag that must be ignored.
    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, bytes([1])))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + format_tlv(PARAM_TAG_DECIMALS, 6))
    display_field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
                     + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
                     + format_tlv(DISPLAY_FIELD_TAG_NAME, "Destination")
                     + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_AMOUNT)
                     + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


# ── ComputeBudget fee: excluded from the walk, shown as a trailing "Max priority fees" ─

COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111"
COMPUTE_BUDGET_SET_UNIT_LIMIT = 0x02
COMPUTE_BUDGET_SET_UNIT_PRICE = 0x03


def _compute_budget_unit_limit(units: int) -> Instruction:
    """A SetComputeUnitLimit ComputeBudget instruction (kind 2, u32 units)."""
    return Instruction(
        program_id=Pubkey.from_string(COMPUTE_BUDGET_PROGRAM_ID),
        accounts=[],
        data=bytes([COMPUTE_BUDGET_SET_UNIT_LIMIT]) + struct.pack("<I", units))


def _compute_budget_unit_price(micro_lamports: int) -> Instruction:
    """A SetComputeUnitPrice ComputeBudget instruction (kind 3, u64 microlamports/CU)."""
    return Instruction(
        program_id=Pubkey.from_string(COMPUTE_BUDGET_PROGRAM_ID),
        accounts=[],
        data=bytes([COMPUTE_BUDGET_SET_UNIT_PRICE]) + struct.pack("<Q", micro_lamports))


def _craft_bridge_with_compute_budget(sol: SolanaClient, cb_instructions: list, *,
                                      bridge_count: int = 1) -> bytes:
    """Build a message carrying `bridge_count` BRIDGE instructions followed by the
    given ComputeBudget instructions."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    instructions = []
    for _ in range(bridge_count):
        instructions.append(Instruction(
            program_id=Pubkey.from_bytes(BRIDGE_PROGRAM_ID),
            accounts=[AccountMeta(pubkey=sender, is_signer=True, is_writable=True)],
            data=_bridge_instruction_data(1000, 5_000_000)))
    instructions.extend(cb_instructions)
    return sol.craft_tx(instructions, sender)


def _provide_bridge_info(sol: SolanaClient, display_field: bytes) -> None:
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )


def test_compute_budget_fee_displayed(backend, sol, scenario_navigator, root_pytest_dir):
    """A ComputeBudget unit limit + price alongside two described instructions is
    excluded from the walk (no template needed) and surfaces after a 'Review priority fees'
    separator as a trailing 'Max priority fees' field rather than refusing the transaction."""
    message = _craft_bridge_with_compute_budget(
        sol,
        [_compute_budget_unit_limit(1_000_000), _compute_budget_unit_price(1_000)],
        bridge_count=2)
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    _provide_bridge_info(sol, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_v1_fee_from_message_config(backend, sol, scenario_navigator, root_pytest_dir):
    """A V1 message is walked like the other versions. Its ComputeBudget instructions have no
    effect, so 'Priority fees' shows the priority fee of the message config."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    bridge = Instruction(
        program_id=Pubkey.from_bytes(BRIDGE_PROGRAM_ID),
        accounts=[AccountMeta(pubkey=sender, is_signer=True, is_writable=True)],
        data=_bridge_instruction_data(1000, 5_000_000))
    message = sol.craft_v1_tx(
        [bridge, _compute_budget_unit_limit(1_000_000), _compute_budget_unit_price(1_000_000)],
        sender,
        priority_fee=20_000,
        compute_unit_limit=200_000)
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    _provide_bridge_info(sol, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_compute_budget_only_transaction_refused(backend):
    """A transaction whose only instruction is a ComputeBudget instruction has no
    signable intent: the fee field is not appended on its own, so the review is
    empty and PROMPT UI DISPLAY refuses."""
    sol = SolanaClient(backend)
    message = _craft_bridge_with_compute_budget(
        sol, [_compute_budget_unit_price(1_000)], bridge_count=0)
    _begin_session(sol, message)

    # A committed template exists but matches nothing in this ComputeBudget-only tx.
    display_field = _build_display_field(BRIDGE_PATH_U32)
    _provide_bridge_info(sol, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE
    _wipe_session(sol)


def test_compute_budget_fee_overflow_refused(backend):
    """A unit price that overflows the fee computation is refused at finalize; the
    transaction is not signed with a bogus fee."""
    sol = SolanaClient(backend)
    message = _craft_bridge_with_compute_budget(
        sol,
        [_compute_budget_unit_limit(200_000), _compute_budget_unit_price(0xFFFFFFFFFFFFFFFF)])
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    _provide_bridge_info(sol, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


@pytest.mark.parametrize("cb_first", [True, False], ids=["cb_first", "cb_last"])
def test_compute_budget_position_with_resolve_port(backend, sol, cb_first):
    """A described instruction declaring a RESOLVE-kind token port, alongside a ComputeBudget
    instruction placed either first (Solana's conventional layout) or last. The port mint pass
    re-walks the raw stream and must skip ComputeBudget so the RESOLVE port resolves against the
    bridge instruction's accounts and finalize succeeds regardless of ComputeBudget position."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    bridge = Instruction(
        program_id=Pubkey.from_bytes(BRIDGE_PROGRAM_ID),
        accounts=[AccountMeta(pubkey=sender, is_signer=True, is_writable=True)],
        data=_bridge_instruction_data(1000, 5_000_000))
    compute_budget = _compute_budget_unit_limit(1_000_000)
    ordered = [compute_budget, bridge] if cb_first else [bridge, compute_budget]
    message = sol.craft_tx(ordered, sender)
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    # RESOLVE token read from the bridge instruction's account 0 (the signer); with no
    # MINT_ASSOC binding, the mint resolves to that account itself.
    port = _build_resolve_token_port(account_index=0, amount_path=BRIDGE_PATH_U64,
                                     token_account_index=0)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)]
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


# ── ENUM end-to-end: variant name resolution and payload consumption ─────────

# Synthetic program whose single instruction argument struct starts with a
# 1-byte discriminator (BYTES_FIXED) followed by an ENUM field "sw" with 3
# variants (indices 0,1,2). The enum discriminator is a single u8 read from
# the instruction data.
ENUM_PROGRAM_ID = b'\x0e' * 32
ENUM_DISCRIMINATOR = b'\x0e'
ENUM_ID = "sw"

# Path steps: STRUCT steps are 1 byte (the child index).
#   ENUM_PATH → root STRUCT child 1 (the enum field itself)
ENUM_PATH = b'\x01\x01'


def _enum_pool_empty() -> bytes:
    """IDL pool: STRUCT{ BYTES_FIXED(1) disc, ENUM sw }."""
    return bytes([
        3,
        0x20, 0x02, 0x01, 0x02,          # [0] STRUCT field_count=2 refs=[1,2]
        0x12, 0x00, 0x01,                # [1] BYTES_FIXED fixed_size=1 (discriminator)
        0x28, 0x01, 0x00, 0x03, 0x02,    # [2] ENUM disc=U8 total_variants=3 id_len=2
        ord('s'), ord('w'),
    ])


def test_enum_empty_variant_displays_name(backend, sol, scenario_navigator, root_pytest_dir):
    """EMPTY payload: the walker resolves the enum leaf to its variant name and
    the renderer displays it (no payload bytes consumed)."""
    # data: discriminator byte, then enum discriminator = variant index 1.
    data = ENUM_DISCRIMINATOR + bytes([1])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    display_field = _build_enum_display_field(ENUM_PATH, "Route")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x00,  # EMPTY
    )

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_enum_missing_variant_refused(backend, sol):
    """No matching variant registered: the walker cannot resolve the enum leaf,
    so FINALIZE must return an error and store nothing."""
    data = ENUM_DISCRIMINATOR + bytes([1])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    display_field = _build_enum_display_field(ENUM_PATH, "Route")
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    # Deliberately do NOT provide the enum variant.

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


def test_enum_raw_size_variant_skips_payload(backend, sol, scenario_navigator, root_pytest_dir):
    """RAW_SIZE payload: the walker skips the fixed number of opaque payload
    bytes, so a trailing field after the enum decodes correctly."""
    #   [0] STRUCT field_count=3 refs=[1,2,3]
    #   [1] BYTES_FIXED(1) discriminator
    #   [2] ENUM sw
    #   [3] U8 trailing
    pool = bytes([
        4,
        0x20, 0x03, 0x01, 0x02, 0x03,
        0x12, 0x00, 0x01,
        0x28, 0x01, 0x00, 0x03, 0x02, ord('s'), ord('w'),
        0x01,
    ])
    tail_path = b'\x01\x02'

    # data: disc, variant index 2, 2 opaque payload bytes, trailing u8 = 0x7F.
    data = ENUM_DISCRIMINATOR + bytes([2]) + b'\xAA\xBB' + bytes([0x7F])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route")
    tail_field = _build_display_field_named(tail_path, "Tail")
    substructures_hash = _display_fields_hash(enum_field, tail_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=pool,
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, tail_field)
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=2,
        variant_name="Jupiter",
        payload_kind=0x03,  # RAW_SIZE
        variant_payload=b'\x00\x02',  # 2 opaque bytes
    )

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_enum_inline_variant_inner_field(backend, sol, scenario_navigator, root_pytest_dir):
    """INLINE payload: the variant carries a self-contained inline type
    descriptor whose inner fields become addressable leaves."""
    # Inline descriptor: STRUCT{ U8 } embedded in the variant.
    inline_desc = bytes([0x20, 0x01, 0x01])  # STRUCT child_count=1, child U8

    # data: disc, enum discriminator = variant index 1, inner u8 = 0x42.
    data = ENUM_DISCRIMINATOR + bytes([1]) + bytes([0x42])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route")
    # Path into the inline payload: root STRUCT child 1 (enum),
    # variant index 1, inline STRUCT child 0.
    inner_path = bytes([3, 1, 1, 0])
    inner_field = _build_display_field_named(inner_path, "Inner")
    substructures_hash = _display_fields_hash(enum_field, inner_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, inner_field)
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x02,  # INLINE
        variant_payload=inline_desc,
    )

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_enum_variant_inner_field_out_of_range_refused(backend, sol):
    """A path step past the fields that the variant descriptor declares is refused at finalize,
    and not dropped as an absent field."""
    inline_desc = bytes([0x20, 0x01, 0x01])  # STRUCT child_count=1, child U8

    data = ENUM_DISCRIMINATOR + bytes([1]) + bytes([0x42])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route")
    # Field 7 of the one-field inline payload struct.
    inner_path = bytes([3, 1, 1, 7])
    inner_field = _build_display_field_named(inner_path, "Inner")
    substructures_hash = _display_fields_hash(enum_field, inner_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )

    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, inner_field)
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x02,  # INLINE
        variant_payload=inline_desc,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_enum_variant_inner_field_out_of_range_refused_at_ingest(backend, sol):
    """The same path, with the variant descriptor already streamed: the substructure that
    carries it is refused as it is ingested."""
    inline_desc = bytes([0x20, 0x01, 0x01])  # STRUCT child_count=1, child U8

    data = ENUM_DISCRIMINATOR + bytes([1]) + bytes([0x42])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    inner_field = _build_display_field_named(bytes([3, 1, 1, 7]), "Inner")
    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=_display_fields_hash(inner_field),
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x02,  # INLINE
        variant_payload=inline_desc,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, inner_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_enum_skip_inner_true_accepted(backend, sol):
    """SKIP_INNER=1 on a PARAM_ENUM is accepted: the walker still consumes the
    INLINE payload bytes and, with no inner display field, only the variant name
    is displayable. The session finalizes."""
    inline_desc = bytes([0x20, 0x01, 0x01])  # STRUCT{ U8 }
    data = ENUM_DISCRIMINATOR + bytes([1]) + bytes([0x42])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route", skip_inner=b'\x01')
    substructures_hash = _display_fields_hash(enum_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x02,  # INLINE
        variant_payload=inline_desc,
    )

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def test_enum_skip_inner_false_accepted(backend, sol):
    """SKIP_INNER=0 (explicit) on a PARAM_ENUM is accepted and finalizes."""
    data = ENUM_DISCRIMINATOR + bytes([1])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route", skip_inner=b'\x00')
    substructures_hash = _display_fields_hash(enum_field)

    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=substructures_hash,
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    sol.provide_enum_variant(
        program_id=ENUM_PROGRAM_ID,
        enum_id=ENUM_ID,
        variant_index=1,
        variant_name="Orca",
        payload_kind=0x00,  # EMPTY
    )

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000
    _wipe_session(sol)


def test_enum_skip_inner_invalid_value_rejected(backend, sol):
    """A PARAM_ENUM SKIP_INNER byte outside {0, 1} is refused at ingest."""
    data = ENUM_DISCRIMINATOR + bytes([1])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route", skip_inner=b'\x02')
    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=_display_fields_hash(enum_field),
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_enum_skip_inner_invalid_size_rejected(backend, sol):
    """A multi-byte PARAM_ENUM SKIP_INNER is refused at ingest."""
    data = ENUM_DISCRIMINATOR + bytes([1])
    message = _craft_single_instruction_message(sol, ENUM_PROGRAM_ID, data)
    _begin_session(sol, message)

    enum_field = _build_enum_display_field(ENUM_PATH, "Route", skip_inner=b'\x00\x00')
    sol.provide_instruction_info(
        program_id=ENUM_PROGRAM_ID,
        discriminator=ENUM_DISCRIMINATOR,
        operation_type="Swap",
        program_name="SwapDex",
        substructures_hash=_display_fields_hash(enum_field),
        idl_type_pool=_enum_pool_empty(),
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, enum_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


# ─── End-to-end: clear signing + delayed signing ─────────────────────────────

def _craft_message_with_blockhash(sol: SolanaClient, program_id: bytes,
                                  data: bytes, blockhash: bytes,
                                  sender_pubkey: bytes) -> bytes:
    """Build a single-instruction message with a specific blockhash."""
    sender = Pubkey.from_bytes(sender_pubkey)
    instruction = Instruction(
        program_id=Pubkey.from_bytes(program_id),
        accounts=[AccountMeta(pubkey=sender, is_signer=True, is_writable=True)],
        data=data,
    )
    return sol.craft_tx([instruction], sender, blockhash=Hash.from_bytes(blockhash))


def test_clear_signing_delayed_sign_valid(backend, sol, navigator,
                                          scenario_navigator, root_pytest_dir):
    """Full end-to-end: generic preview → descriptors → finalize → UI approve →
    delayed sign. Verifies the Ed25519 signature over the final message."""

    from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

    # Build message with ZEROED blockhash (for preview fingerprint)
    preview_message = _craft_message_with_blockhash(
        sol, BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        blockhash=bytes(32),
        sender_pubkey=from_public_key,
    )

    # Phase 0: Open clear-signing session (INS 0x0A)
    _begin_session(sol, preview_message)

    # Phase B: Provide instruction template
    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    # Finalize (INS 0x0C) — validates descriptors
    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    # Prompt UI (INS 0x0B) — user approves, fingerprint armed
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000

    # Delayed sign (INS 0x09) — same message but with REAL blockhash
    real_blockhash = bytes([0xAB] * 32)
    final_message = _craft_message_with_blockhash(
        sol, BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        blockhash=real_blockhash,
        sender_pubkey=from_public_key,
    )

    signature = sol.sign_previewed_message(SOL.SOL_PACKED_DERIVATION_PATH, final_message).data
    assert len(signature) == 64
    verify_signature(from_public_key, final_message, signature)

    # Leave the "Transaction signed" status screen shown by delayed sign
    if backend.device.is_nano:
        dismiss_instructions = [NavInsID.BOTH_CLICK]
    else:
        dismiss_instructions = [NavInsID.WAIT_FOR_HOME_SCREEN]
    navigator.navigate_and_compare(
        path=root_pytest_dir,
        instructions=dismiss_instructions,
        test_case_name="delayed_sign_status",
        screen_change_before_first_instruction=False,
    )


def test_clear_signing_delayed_sign_rejected(backend, sol, navigator,
                                             scenario_navigator, root_pytest_dir):
    """Clear signing review rejected → delayed sign fails with no-preview error."""

    from_public_key = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)

    # Build message with zeroed blockhash
    preview_message = _craft_message_with_blockhash(
        sol, BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        blockhash=bytes(32),
        sender_pubkey=from_public_key,
    )

    _begin_session(sol, preview_message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    substructures_hash = _display_fields_hash(display_field)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    rapdu = sol.finalize_generic_clear_signing()
    assert rapdu.status == 0x9000

    # User REJECTS the review → fingerprint discarded
    with pytest.raises(ExceptionRAPDU) as exc_info:
        with sol.send_prompt_ui_display():
            scenario_navigator.review_reject(path=root_pytest_dir)
    assert exc_info.value.status == ErrorType.USER_CANCEL

    # Delayed sign should fail — no armed fingerprint
    real_blockhash = bytes([0xAB] * 32)
    final_message = _craft_message_with_blockhash(
        sol, BRIDGE_PROGRAM_ID,
        _bridge_instruction_data(1000, 5_000_000),
        blockhash=real_blockhash,
        sender_pubkey=from_public_key,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.sign_previewed_message(SOL.SOL_PACKED_DERIVATION_PATH, final_message)
    assert exc_info.value.status == ErrorType.SOLANA_DELAYED_PREVIEW_NOT_FOUND


# ── CS SESSION STATE MACHINE ─────────────────────────────────────────────────

# Helper: craft a valid message suitable for opening a CS session.
def _dummy_cs_message(sol: SolanaClient) -> bytes:
    program_id = b'\x01' * 32
    data = b'\xDE\xAD' + b'\x00' * 4
    return _craft_single_instruction_message(sol, program_id, data)


# APDUs that require STREAMING but are sent from IDLE (no session opened).
@pytest.mark.parametrize("apdu_name, send_fn", [
    ("INSTRUCTION_INFO", lambda sol: sol._client.exchange(
        CLA, INS.INS_INSTRUCTION_INFO, P1_NON_CONFIRM, P2_NONE, b"\x00")),
    ("INSTRUCTION_SUBSTRUCTURE", lambda sol: sol._client.exchange(
        CLA, INS.INS_INSTRUCTION_SUBSTRUCTURE, P1_NON_CONFIRM, P2_NONE, b"\x00")),
    ("FINALIZE", lambda sol: sol.finalize_generic_clear_signing()),
])
def test_cs_streaming_apdu_rejected_from_idle(backend, apdu_name, send_fn):
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        send_fn(sol)
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


# PROMPT_UI_DISPLAY requires FINALIZED but is sent from IDLE.
def test_cs_prompt_rejected_from_idle(backend):
    sol = SolanaClient(backend)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


# PROMPT_UI_DISPLAY sent from STREAMING (session opened, not finalized).
def test_cs_prompt_rejected_from_streaming(backend):
    sol = SolanaClient(backend)
    message = _dummy_cs_message(sol)
    _begin_session(sol, message)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


# START SESSION drops whatever a live session had buffered and opens a fresh one, so a host
# abandoning a stream mid-way restarts with a single APDU rather than needing two.
def test_cs_start_session_restarts_a_live_session(backend, sol):
    message = _dummy_cs_message(sol)
    _begin_session(sol, message)

    # Stream a template so the session holds state the restart has to discard.
    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    # The restart succeeds, and the session that follows behaves like a brand new one:
    # the template streamed above is gone, so FINALIZE has nothing to work from.
    _begin_session(sol, message)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE


# FINALIZE sent from FINALIZED (double finalize after a session was finalized).
# Reaching FINALIZED requires a fully valid session, so we use IDLE instead —
# state was reset by the first failing FINALIZE attempt.
# Instead, test that FINALIZE from IDLE is rejected (covered above).

# APDUs that require STREAMING sent from FINALIZED — not easily testable without
# a full end-to-end session. Test that a non-CS APDU resets the session instead.

# A rejected garbage APDU wipes a STREAMING session (any error abandons the session).
def test_cs_false_apdu_resets_streaming_session(backend):
    sol = SolanaClient(backend)
    _begin_session(sol, _dummy_cs_message(sol))
    _wipe_session(sol)
    # Session is gone: FINALIZE now fails as if none were open.
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE


def _status_dismiss_instructions(backend) -> list:
    if backend.device.is_nano:
        instructions = [NavInsID.BOTH_CLICK]
    else:
        instructions = [NavInsID.WAIT_FOR_HOME_SCREEN]
    return instructions


# An error reply during a session replaces the processing spinner with a rejection.
def test_cs_abandoned_on_error(backend, navigator, root_pytest_dir):
    sol = SolanaClient(backend)
    _begin_session(sol, _dummy_cs_message(sol))
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.prompt_ui_display()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INVALID_STATE
    navigator.navigate_and_compare(path=root_pytest_dir,
                                   instructions=_status_dismiss_instructions(backend),
                                   test_case_name="cs_abandoned_on_error",
                                   screen_change_before_first_instruction=False)


# An unrelated APDU during a session replaces the processing spinner with a cancellation.
def test_cs_abandoned_on_unrelated_apdu(backend, navigator, root_pytest_dir):
    sol = SolanaClient(backend)
    message = _dummy_cs_message(sol)
    _begin_session(sol, message)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.sign_previewed_message(SOL.SOL_PACKED_DERIVATION_PATH, message)
    assert exc_info.value.status == ErrorType.SOLANA_DELAYED_PREVIEW_NOT_FOUND
    navigator.navigate_and_compare(path=root_pytest_dir,
                                   instructions=_status_dismiss_instructions(backend),
                                   test_case_name="cs_abandoned_on_unrelated_apdu",
                                   screen_change_before_first_instruction=False)


# Stateless APDUs do NOT reset a STREAMING session. They answer from the seed or from
# settings and touch no signing state, so a host is free to interleave them while it
# streams descriptors.
@pytest.mark.parametrize("stateless_fn", [
    lambda sol: sol.get_challenge(),
    lambda sol: sol.get_app_configuration(),
    lambda sol: sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH),
])
def test_cs_stateless_apdu_preserves_streaming_session(backend, stateless_fn):
    sol = SolanaClient(backend)
    message = _dummy_cs_message(sol)
    _begin_session(sol, message)
    # Send a stateless APDU — should succeed without resetting the session
    stateless_fn(sol)
    # FINALIZE should still be reachable (state is still STREAMING)
    # It will fail for content reasons (no templates), not for state reasons
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE


# ── TYPED PARAM formatting: DATETIME / DURATION / UNIT / ACCOUNT / STRING ─────

# A synthetic program whose argument struct is
#   {pubkey, u64, u32, string(u8-prefixed utf8)}
# preceded by a 1-byte discriminator consumed by a BYTES_FIXED root field.
TYPED_PROGRAM_ID = b'\x09' * 32
TYPED_DISCRIMINATOR = b'\x09'

# IDL type pool: u8 count || entries.
#   [0] STRUCT(0x20) field_count=5 refs=[1,2,3,4,5]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] PUBKEY_32(0x11)
#   [3] U64(0x04)
#   [4] U32(0x03)
#   [5] STRING_PREFIXED(0x14) prefix_kind=U8 encoding=UTF8
TYPED_POOL = bytes([6,
                    0x20, 5, 1, 2, 3, 4, 5,
                    0x12, 0x00, 0x01,
                    0x11,
                    0x04,
                    0x03,
                    0x14, 0x01, 0x00])

# Packed argument paths (u8 step_count || packed steps); STRUCT steps are 1 byte.
TYPED_PATH_PUBKEY = b'\x01\x01'
TYPED_PATH_U64 = b'\x01\x02'
TYPED_PATH_U32 = b'\x01\x03'
TYPED_PATH_STRING = b'\x01\x04'


def _typed_instruction_data(pubkey: bytes, u64_value: int, u32_value: int, text: bytes) -> bytes:
    return (TYPED_DISCRIMINATOR
            + pubkey
            + struct.pack("<Q", u64_value)
            + struct.pack("<I", u32_value)
            + bytes([len(text)]) + text)


def _provide_typed_info(sol: SolanaClient, substructures_hash: bytes) -> None:
    sol.provide_instruction_info(
        program_id=TYPED_PROGRAM_ID,
        discriminator=TYPED_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Typed",
        substructures_hash=substructures_hash,
        idl_type_pool=TYPED_POOL,
        idl_root_type=0,
    )


def test_typed_datetime(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_DATETIME with default ticks: a u64 of Unix seconds renders as a date."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 1_700_000_000, 0, b"x"))
    _begin_session(sol, message)

    display_field = _build_datetime_display_field(TYPED_PATH_U64, "When")
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_datetime_millisecond_ticks(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_DATETIME with ticks_per_second=1000 scales milliseconds to seconds."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 1_700_000_000_000, 0, b"x"))
    _begin_session(sol, message)

    display_field = _build_datetime_display_field(TYPED_PATH_U64, "When", ticks_per_second=1000)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_datetime_signed_i64(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_DATETIME over a signed i64 leaf. Solana's UnixTimestamp is i64, so a
    DATETIME field pointing at a signed leaf must render, not be refused."""
    program_id = b'\x0a' * 32
    discriminator = b'\x0a'
    # Pool: STRUCT(2 fields) = [BYTES_FIXED(disc), I64].
    pool = bytes([3, 0x20, 2, 1, 2, 0x12, 0x00, 0x01, IDL_KIND_I64])
    path_i64 = b'\x01\x01'

    message = _craft_single_instruction_message(
        sol, program_id, discriminator + struct.pack("<q", 1_700_000_000))
    _begin_session(sol, message)

    display_field = _build_datetime_display_field(path_i64, "When")
    sol.provide_instruction_info(
        program_id=program_id,
        discriminator=discriminator,
        operation_type="Transfer",
        program_name="Typed",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=pool,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_duration(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_DURATION: a u32 of seconds renders as HH:MM:SS (3661 -> 01:01:01)."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 3661, b"x"))
    _begin_session(sol, message)

    display_field = _build_duration_display_field(TYPED_PATH_U32, "Lockup")
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_unit_suffix(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_UNIT with a suffix symbol: 1250 scaled by 2 decimals -> '12.5 %'."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 1250, b"x"))
    _begin_session(sol, message)

    display_field = _build_unit_display_field(TYPED_PATH_U32, "Rate", symbol="%", decimals=2)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_unit_signed_negative(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_UNIT over a signed i32 leaf: -1250 scaled by 2 decimals -> '-12.5 %'."""
    program_id = b'\x0b' * 32
    discriminator = b'\x0b'
    # Pool: STRUCT(2 fields) = [BYTES_FIXED(disc), I32].
    pool = bytes([3, 0x20, 2, 1, 2, 0x12, 0x00, 0x01, IDL_KIND_I32])
    path_i32 = b'\x01\x01'

    message = _craft_single_instruction_message(
        sol, program_id, discriminator + struct.pack("<i", -1250))
    _begin_session(sol, message)

    display_field = _build_unit_display_field(path_i32, "Rate", symbol="%", decimals=2)
    sol.provide_instruction_info(
        program_id=program_id,
        discriminator=discriminator,
        operation_type="Transfer",
        program_name="Typed",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=pool,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_unit_signed_negative_prefix(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_UNIT with a prefixed symbol keeps the symbol ahead of the sign: '$ -42'."""
    program_id = b'\x0c' * 32
    discriminator = b'\x0c'
    # Pool: STRUCT(2 fields) = [BYTES_FIXED(disc), I64].
    pool = bytes([3, 0x20, 2, 1, 2, 0x12, 0x00, 0x01, IDL_KIND_I64])
    path_i64 = b'\x01\x01'

    message = _craft_single_instruction_message(
        sol, program_id, discriminator + struct.pack("<q", -42))
    _begin_session(sol, message)

    display_field = _build_unit_display_field(path_i64, "Price", symbol="$", prefix=True)
    sol.provide_instruction_info(
        program_id=program_id,
        discriminator=discriminator,
        operation_type="Transfer",
        program_name="Typed",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=pool,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_account_argument(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_ACCOUNT over a 32-byte argument leaf shows the same address form as a slot of
    the accounts array."""
    pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(pubkey, 0, 0, b"x"))
    _begin_session(sol, message)

    display_field = _build_account_argument_display_field(TYPED_PATH_PUBKEY, "Owner")
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_string_ascii(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_STRING with ASCII encoding renders the leaf bytes through the host repertoire.

    The value is 86 characters long. Its accented character has no glyph on the screen and
    shows the substitute instead, which the snapshots carry.
    """
    memo = "This memo is deliberately longer than sixty-five characters to exercise the caf\u00e9 path.".encode("utf-8")
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, memo))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Memo",
                                                encoding=STRING_ENCODING_ASCII)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_string_hex(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_STRING with HEX encoding renders the leaf bytes as lowercase hex."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, b"\xde\xad\xbe\xef"))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Data",
                                                encoding=STRING_ENCODING_HEX)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_string_slice_source_bounded(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_STRING slicing the source bytes [1,4) before ASCII encoding -> 'bcd'."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, b"abcdef"))
    _begin_session(sol, message)

    display_field = _build_string_display_field(
        TYPED_PATH_STRING, "Slice",
        encoding=STRING_ENCODING_ASCII,
        slice_kind=SLICE_KIND_BOUNDED, slice_start=1, slice_end=4,
        slice_applies_to=SLICE_APPLIES_TO_SOURCE)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_string_utf8_valid(backend, sol):
    """PARAM_STRING with UTF-8 encoding renders a well-formed multibyte string. The
    renderer runs at finalize, so a successful finalize proves the value was accepted."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, "żółć".encode("utf-8")))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Memo",
                                                encoding=STRING_ENCODING_UTF8)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


@pytest.mark.parametrize("bad_bytes", [b"\x00", b"\x80"], ids=["embedded_nul", "malformed_utf8"])
def test_typed_string_utf8_invalid_rejected(backend, sol, bad_bytes):
    """A UTF-8 PARAM_STRING must be well-formed UTF-8 with no embedded NUL: an embedded NUL
    would truncate the displayed C-string, and a bare continuation byte is not valid UTF-8.
    Both make the value un-renderable, so finalize refuses."""
    text = b"ab" + bad_bytes + b"cd"
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, text))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Memo",
                                                encoding=STRING_ENCODING_UTF8)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_typed_string_leaf_through_param_raw_rejected(backend, sol):
    """PARAM_RAW renders scalars only. A text leaf carries its encoding in the type pool,
    which the resolved leaf does not hold, so PARAM_RAW cannot validate it: it would draw the
    text up to the first NUL and hide every byte the host put after it. The device refuses
    the preview, and the descriptor must use PARAM_STRING for such a leaf."""
    text = b"approved\x00 then DRAIN 999 SOL"
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, text))
    _begin_session(sol, message)

    display_field = _build_display_field_named(TYPED_PATH_STRING, "Memo")
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


@pytest.mark.parametrize("control_bytes", [b"\x0a", b"\x7f", b"\xc2\x85"],
                         ids=["newline", "del", "c1_nel"])
def test_typed_string_control_char_substituted(backend, sol, control_bytes):
    """A control code point (C0 newline, DEL, C1) is outside the repertoire the screen draws.
    The device replaces it with the substitute and renders the row, rather than refusing a
    transaction over one character it cannot draw."""
    text = b"ab" + control_bytes + b"cd"
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, text))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Memo",
                                                encoding=STRING_ENCODING_UTF8)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


# ── TYPED PARAM ingest error paths (rejected before any UI) ──────────────────

def test_typed_datetime_zero_ticks_rejected(backend, sol):
    """A PARAM_DATETIME with TICKS_PER_SECOND=0 is refused at ingest."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 1_700_000_000, 0, b"x"))
    _begin_session(sol, message)

    display_field = _build_datetime_display_field(TYPED_PATH_U64, "When", ticks_per_second=0)
    _provide_typed_info(sol, _display_fields_hash(display_field))

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_typed_string_unknown_encoding_rejected(backend, sol):
    """A PARAM_STRING with an unrecognized encoding is refused at ingest."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, b"hi"))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Memo", encoding=0x7F)
    _provide_typed_info(sol, _display_fields_hash(display_field))

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_typed_string_bounded_with_size_rejected(backend, sol):
    """A BOUNDED slice carrying a SLICE_SIZE tag is contradictory and refused."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, b"abcdef"))
    _begin_session(sol, message)

    display_field = _build_string_display_field(
        TYPED_PATH_STRING, "Slice",
        encoding=STRING_ENCODING_ASCII,
        slice_kind=SLICE_KIND_BOUNDED, slice_start=1, slice_size=3)
    _provide_typed_info(sol, _display_fields_hash(display_field))

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_typed_string_base64(backend, sol, scenario_navigator, root_pytest_dir):
    """PARAM_STRING with BASE64 encoding renders the leaf bytes as base64."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, b"\x01\x02\x03"))
    _begin_session(sol, message)

    display_field = _build_string_display_field(TYPED_PATH_STRING, "Data",
                                                encoding=STRING_ENCODING_BASE64)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_typed_string_slice_formatted_sized_reversed(backend, sol, scenario_navigator,
                                                     root_pytest_dir):
    """PARAM_STRING taking the trailing 3 units of the ASCII-formatted string
    (SIZED + REVERSED, applied to the formatted output) -> 'def' from 'abcdef'."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 0, 0, b"abcdef"))
    _begin_session(sol, message)

    display_field = _build_string_display_field(
        TYPED_PATH_STRING, "Tail",
        encoding=STRING_ENCODING_ASCII,
        slice_kind=SLICE_KIND_SIZED, slice_size=3, slice_reversed=True,
        slice_applies_to=SLICE_APPLIES_TO_FORMATTED)
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── TRUSTED_NAME end-to-end (PARAM_TRUSTED_NAME + INS 0x29) ───────────────────

def test_trusted_name_resolves_and_displays(backend, sol, scenario_navigator, root_pytest_dir):
    """A PARAM_TRUSTED_NAME field over a 32-byte pubkey argument resolves to the
    name carried by a TRUSTED_NAME descriptor (INS 0x29) and displays it."""
    named_address = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(named_address, 0, 0, b"x"))
    _begin_session(sol, message)

    # Phase A: the CAL-signed trusted name for the address (no challenge needed).
    sol.provide_cs_trusted_name(address=named_address, name="MyToken",
                                name_type=TRUSTED_NAME_TYPE_TOKEN)

    display_field = _build_trusted_name_display_field(
        TYPED_PATH_PUBKEY, "Token", allowed_types=[TRUSTED_NAME_TYPE_TOKEN])
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_trusted_name_type_not_allowed_shows_address(backend, sol, scenario_navigator,
                                                     root_pytest_dir):
    """When the cached name's type is outside the field's allow-list, the device shows the
    base58 address rather than the name."""
    named_address = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(named_address, 0, 0, b"x"))
    _begin_session(sol, message)

    # The name is a TOKEN, but the field only permits SMART_CONTRACT.
    sol.provide_cs_trusted_name(address=named_address, name="MyToken",
                                name_type=TRUSTED_NAME_TYPE_TOKEN)

    display_field = _build_trusted_name_display_field(
        TYPED_PATH_PUBKEY, "Token", allowed_types=[TRUSTED_NAME_TYPE_SMART_CONTRACT])
    _provide_typed_info(sol, _display_fields_hash(display_field))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_trusted_name_account_path_type_not_allowed_shows_address(backend, sol,
                                                                  scenario_navigator,
                                                                  root_pytest_dir):
    """The allow-lists bind to an ACCOUNT_PATH value exactly as to an argument leaf: the
    cached TOKEN name is outside the field's list, so the base58 address is shown."""
    named_address = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000), [named_address])
    _begin_session(sol, message)

    sol.provide_cs_trusted_name(address=named_address, name="MyToken",
                                name_type=TRUSTED_NAME_TYPE_TOKEN)

    display_field = _build_trusted_name_account_display_field(
        1, "Token", allowed_types=[TRUSTED_NAME_TYPE_SMART_CONTRACT])
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── FINALIZE failure: descriptors do not match the streamed transaction ───────

def test_finalize_substructure_hash_mismatch_incomplete(backend, sol):
    """A DISPLAY_FIELD whose hash never matches the INSTRUCTION_INFO's committed
    SUBSTRUCTURES_HASH leaves the template uncommitted; finalize refuses as
    incomplete rather than signing an unauthenticated descriptor set."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=b'\x00' * 32,  # never matches the streamed substructure
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.CLEAR_SIGNING_INCOMPLETE


def test_finalize_descriptor_program_mismatch_rejected(backend, sol):
    """A committed template whose PROGRAM_ID does not match the streamed
    instruction leaves the walk unable to resolve a template: finalize refuses."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=b'\x7e' * 32,  # not the transaction's program
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Wrong",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


def test_finalize_array_count_wider_than_addressable_rejected(backend, sol):
    """An element count of 2**32 exceeds what a 32-bit device can index. Narrowing it
    would walk an array of a different length than the data states, so finalize refuses.
    The count is the whole array body, so a narrowed count would otherwise leave the
    cursor exactly at the end of the data and the walk would report success."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_array_instruction_data(1000, 1 << 32))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_ARRAY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


def test_finalize_array_count_beyond_data_rejected(backend, sol):
    """A count the data cannot back is refused: the first element reads past the end."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_array_instruction_data(1000, 4))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_ARRAY_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


def test_finalize_descriptor_discriminator_mismatch_rejected(backend, sol):
    """A committed template for the right program but a discriminator that is not
    a prefix of the instruction data matches nothing: finalize refuses."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=b'\xff',  # transaction data starts with 0x07, not 0xff
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


# ── ALT resolution end-to-end (v0 versioned transaction) ──────────────────────

# A program whose single instruction references an ALT-loaded account.
ALT_PROGRAM_ID = b'\x0c' * 32
ALT_DISCRIMINATOR = b'\x0c'
# IDL type pool: STRUCT(1 field) = [BYTES_FIXED(1)] consuming the 1-byte discriminator.
ALT_POOL = bytes([2, 0x20, 1, 1, 0x12, 0x00, 0x01])
ALT_TABLE_ADDRESS = b'\xa0' * 32
ALT_ENTRY_INDEX = 7


def _craft_v0_message_with_alt(sender_pubkey: bytes, program_id: bytes,
                               instruction_data: bytes, *,
                               instruction_account_indexes: bytes,
                               alt_table_address: bytes,
                               alt_writable_entries: list,
                               alt_readonly_entries: list) -> bytes:
    """Build a v0 message with one ALT. Static keys are [sender, program].

    Each compact-u16 count stays below 128, so it is one byte."""
    static_keys = [sender_pubkey, program_id]
    body = bytes([0x80])              # version prefix: versioned, version 0
    body += bytes([1, 0, 1])         # num_required_sigs, ro_signed, ro_unsigned (program)
    body += bytes([len(static_keys)])
    for key in static_keys:
        body += key
    body += bytes(32)                # blockhash (zeroed, as for the preview fingerprint)
    body += bytes([1])               # instructions_length
    # single instruction: program is static key 1
    body += bytes([1])
    body += bytes([len(instruction_account_indexes)]) + instruction_account_indexes
    body += bytes([len(instruction_data)]) + instruction_data
    # address-table-lookup section: one table
    body += bytes([1])               # num_tables
    body += alt_table_address
    body += bytes([len(alt_writable_entries)]) + bytes(alt_writable_entries)
    body += bytes([len(alt_readonly_entries)]) + bytes(alt_readonly_entries)
    return body


def test_alt_loaded_account_resolved_and_displayed(backend, sol, scenario_navigator,
                                                   root_pytest_dir):
    """A v0 transaction references an ALT-loaded account (global index beyond the
    static keys). Finalize maps it back to (alt_address, entry_index), resolves it
    through a signed ALT_RESOLUTION descriptor, and displays the concrete address."""
    sender = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    resolved_address = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))

    # Static keys are indexes 0..1; global index 2 is the first ALT writable entry.
    message = _craft_v0_message_with_alt(
        sender, ALT_PROGRAM_ID, ALT_DISCRIMINATOR,
        instruction_account_indexes=bytes([2]),
        alt_table_address=ALT_TABLE_ADDRESS,
        alt_writable_entries=[ALT_ENTRY_INDEX],
        alt_readonly_entries=[],
    )
    _begin_session(sol, message)

    challenge = sol.get_challenge()
    sol.provide_alt_resolution(
        challenge=challenge,
        alt_address=ALT_TABLE_ADDRESS,
        entry_index=ALT_ENTRY_INDEX,
        resolved_address=resolved_address,
    )

    display_field = _build_account_display_field(0, "Delegate")
    sol.provide_instruction_info(
        program_id=ALT_PROGRAM_ID,
        discriminator=ALT_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="AltProg",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=ALT_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_alt_loaded_account_without_resolution_refused(backend, sol):
    """Without a matching ALT_RESOLUTION descriptor, an ALT-loaded account cannot
    be resolved to a concrete key and finalize refuses to sign."""
    sender = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    message = _craft_v0_message_with_alt(
        sender, ALT_PROGRAM_ID, ALT_DISCRIMINATOR,
        instruction_account_indexes=bytes([2]),
        alt_table_address=ALT_TABLE_ADDRESS,
        alt_writable_entries=[ALT_ENTRY_INDEX],
        alt_readonly_entries=[],
    )
    _begin_session(sol, message)

    display_field = _build_account_display_field(0, "Delegate")
    sol.provide_instruction_info(
        program_id=ALT_PROGRAM_ID,
        discriminator=ALT_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="AltProg",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=ALT_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


@pytest.mark.parametrize("strategy", [OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID,
                                      OPTIONAL_ACCOUNT_STRATEGY_OMITTED])
def test_alt_loaded_optional_slot_without_resolution_refused(backend, sol, strategy):
    """An unattested ALT-loaded slot holds an unknown address, not an absent one. Declaring
    it optional must not make it unset, under either strategy."""
    sender = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    message = _craft_v0_message_with_alt(
        sender, ALT_PROGRAM_ID, ALT_DISCRIMINATOR,
        instruction_account_indexes=bytes([2]),
        alt_table_address=ALT_TABLE_ADDRESS,
        alt_writable_entries=[ALT_ENTRY_INDEX],
        alt_readonly_entries=[],
    )
    _begin_session(sol, message)

    display_field = _build_param_account_slot_field(0, "Delegate",
                                                    optional_account_strategy=strategy)
    sol.provide_instruction_info(
        program_id=ALT_PROGRAM_ID,
        discriminator=ALT_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="AltProg",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=ALT_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_alt_truncated_section_refused(backend, sol):
    """A v0 message with a truncated ALT section is refused at finalize, even when its
    instruction uses only static keys: the merge guards need the writable flags of the ALT
    accounts. Session start validates only the header, so the message gets to finalize."""
    sender = sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH)
    message = _craft_v0_message_with_alt(
        sender, ALT_PROGRAM_ID, ALT_DISCRIMINATOR,
        instruction_account_indexes=bytes([0]),
        alt_table_address=ALT_TABLE_ADDRESS,
        alt_writable_entries=[ALT_ENTRY_INDEX],
        alt_readonly_entries=[],
    )
    # Drop the tail of the lookup section: the table's index lists no longer parse.
    _begin_session(sol, message[:-2])

    display_field = _build_account_display_field(0, "Signer")
    sol.provide_instruction_info(
        program_id=ALT_PROGRAM_ID,
        discriminator=ALT_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="AltProg",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=ALT_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW


def test_cs_amount_account_path_source_rejected(backend, sol):
    """An AMOUNT_VALUE must resolve to a number. An ACCOUNT_PATH resolves to a 32-byte
    address, which is no amount, so the substructure carrying it is refused on arrival
    rather than stored as a port whose amount nothing can compare."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    amount_value = (format_tlv(AMOUNT_VALUE_TAG_KIND, AMOUNT_KIND_NUMERIC)
                    + format_tlv(AMOUNT_VALUE_TAG_VALUE,
                                 format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                                 + format_tlv(ValueTag.PAYLOAD, bytes([0]))))
    port = (format_tlv(VFP_TAG_VERSION, 1)
            + format_tlv(VFP_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT)
            + format_tlv(VFP_TAG_DIRECTION, PORT_DIRECTION_OUTPUT)
            + format_tlv(VFP_TAG_ACCOUNT_INDEX, 0)
            + format_tlv(VFP_TAG_VALUE_KIND, PORT_VALUE_KIND_NATIVE)
            + format_tlv(VFP_TAG_AMOUNT_VALUE, amount_value))
    display_field = _build_display_field(BRIDGE_PATH_U32)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                                (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)]),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_amount_path_to_pubkey_leaf_unresolves_the_port(backend, sol, scenario_navigator,
                                                           root_pytest_dir):
    """A port amount whose ARGUMENT_PATH reaches a public-key leaf yields bytes no
    comparison can read. The device holds no figure and no bound, so the port carries no
    leg and pins its instruction to the review instead of being read as a zero."""
    message = _craft_single_instruction_message(
        sol, TYPED_PROGRAM_ID,
        _typed_instruction_data(b'\x11' * 32, 5_000_000, 7, b"hi"))
    _begin_session(sol, message)

    display_field = _build_display_field(TYPED_PATH_U32)
    port = _build_value_flow_port(account_index=0, amount_path=TYPED_PATH_PUBKEY)
    _provide_typed_info(sol, _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                                  (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)]))
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)

    assert sol.finalize_generic_clear_signing().status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_two_fields_same_argument_path(backend, sol, scenario_navigator, root_pytest_dir):
    """Two display fields may read the same argument, each with its own label. Both
    slots receive the leaf, so both render."""
    message = _craft_single_instruction_message(sol,
                                                BRIDGE_PROGRAM_ID,
                                                _bridge_instruction_data(1000, 5_000_000))
    _begin_session(sol, message)

    first = _build_display_field_named(BRIDGE_PATH_U32, "Count")
    second = _build_display_field_named(BRIDGE_PATH_U32, "Same count")
    substructures_hash = _display_fields_hash(first, second)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, first)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, second)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# accountEffectsDisplayedElsewhere hides an instruction only when a non-hidden survivor
# re-displays every effect it has on the target account. The first instruction credits the
# target and names the hide condition on it. The second spends the target and the signer, so its
# two inputs face one output and no junction merges them. The spend is a hand-off of the credit,
# so the first is hidden when the amounts match and shown when they diverge.
COVER_HIDDEN_PROGRAM_ID = b'\x41' * 32
COVER_HIDDEN_DISCRIMINATOR = b'\x41'
COVER_SURVIVOR_PROGRAM_ID = b'\x42' * 32
COVER_SURVIVOR_DISCRIMINATOR = b'\x42'
COVER_TARGET = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
COVER_AMOUNT = 5_000_000
COVER_SLOT_SIGNER = 0
COVER_SLOT_TARGET = 1


def _craft_cover_message(sol: SolanaClient, *, survivor_amount: int) -> bytes:
    """Two instructions sharing the signer and the target slot; the survivor's data carries the
    amount it re-displays for the target."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    target_meta = AccountMeta(pubkey=Pubkey.from_bytes(COVER_TARGET),
                              is_signer=False, is_writable=True)
    hidden = Instruction(
        program_id=Pubkey.from_bytes(COVER_HIDDEN_PROGRAM_ID),
        accounts=[signer_meta, target_meta],
        data=COVER_HIDDEN_DISCRIMINATOR + struct.pack("<Q", COVER_AMOUNT),
    )
    survivor = Instruction(
        program_id=Pubkey.from_bytes(COVER_SURVIVOR_PROGRAM_ID),
        accounts=[signer_meta, target_meta],
        data=COVER_SURVIVOR_DISCRIMINATOR + struct.pack("<Q", survivor_amount),
    )
    return sol.craft_tx([hidden, survivor], sender)


def _provide_cover_hidden(sol: SolanaClient) -> None:
    """The instruction to hide: an output port on the target and an accountEffectsDisplayed-
    Elsewhere rule aimed at it."""
    account_field = _build_account_display_field(COVER_SLOT_TARGET, "Account")
    port = _build_value_flow_port(account_index=COVER_SLOT_TARGET,
                                  amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                  direction=PORT_DIRECTION_OUTPUT)
    hide_rule = _build_hide_rule(
        target_account_index=COVER_SLOT_TARGET,
        condition=HIDE_CONDITION_ACCOUNT_EFFECTS_DISPLAYED_ELSEWHERE)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port),
                     (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)]

    sol.provide_instruction_info(
        program_id=COVER_HIDDEN_PROGRAM_ID,
        discriminator=COVER_HIDDEN_DISCRIMINATOR,
        operation_type="Setup",
        program_name="Cover",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_TRANSFER_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)


def _provide_cover_survivor(sol: SolanaClient) -> None:
    """The survivor: input ports on the target and the signer plus the amount and account fields
    that re-display the target's effect."""
    account_field = _build_account_display_field(COVER_SLOT_TARGET, "Account")
    amount_field = _build_amount_display_field(CHAIN_TRANSFER_PATH_AMOUNT, 9, "Amount")
    port = _build_value_flow_port(account_index=COVER_SLOT_TARGET,
                                  amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                  direction=PORT_DIRECTION_INPUT)
    signer_port = _build_value_flow_port(account_index=COVER_SLOT_SIGNER,
                                         amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                         direction=PORT_DIRECTION_INPUT)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field),
                     (SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, signer_port)]

    sol.provide_instruction_info(
        program_id=COVER_SURVIVOR_PROGRAM_ID,
        discriminator=COVER_SURVIVOR_DISCRIMINATOR,
        operation_type="Send",
        program_name="Cover",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_TRANSFER_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, account_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, signer_port)


def test_cs_account_effects_hides_covered_instruction(backend, sol, scenario_navigator,
                                                      root_pytest_dir):
    """The survivor re-displays the target's amount, so the first instruction's effects are
    displayed elsewhere and it is hidden: only the survivor is reviewed."""
    _begin_session(sol, _craft_cover_message(sol, survivor_amount=COVER_AMOUNT))
    _provide_cover_hidden(sol)
    _provide_cover_survivor(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_account_effects_uncovered_shows_both(backend, sol, scenario_navigator,
                                                 root_pytest_dir):
    """The survivor shows a different amount, so the first instruction's value-flow effect is
    not re-displayed and it stays visible: both instructions are reviewed."""
    _begin_session(sol, _craft_cover_message(sol, survivor_amount=COVER_AMOUNT + 1_000_000))
    _provide_cover_hidden(sol)
    _provide_cover_survivor(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── PORT ACTIVATION: a predicate the device could not evaluate ───────────────
#
# Two transfers of one program, chained on a token account:
#
#   guarded  in (signer token account, 5_000_000) -> out (junction, 5_000_000)
#   relay    in (junction,             5_000_000) -> out (destination, 5_000_000)
#
# Every port reads its mint from the junction's attested state, and both ports carry a
# MINT_PREDICATE naming that mint. The host withholds that state, so the device reads no
# mint and the predicate decides nothing. The ports are excluded as unread, and the
# instruction is pinned to the review rather than emptied of its movements.
#
# The template also carries a HIDE_RULE on the account the value reaches, which is what
# makes the pin visible. The rule passes on the first instruction, whose target is the
# junction the second one names, and fails on the second, whose target is named nowhere
# else. An engine reading the unread ports as inactive hides the first instruction and
# shows one; pinning keeps it and shows two.

GUARD_PROGRAM_ID = b'\x37' * 32
GUARD_DISCRIMINATOR = b'\x37'
GUARD_AMOUNT = 5_000_000
GUARD_JUNCTION = bytes(Pubkey.from_string("9vpsmXhZYMpvhCKiWpXvnJyRhmZgxrKAJYvMRcJJ8Rhw"))
GUARD_DESTINATION = bytes(Pubkey.from_string("4K2V1kpVycZ6qSFsNdz2FtpNxnJs17eBNzf9rdCMcKoe"))
GUARD_MINT = bytes(Pubkey.from_string("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"))

# Slot layout both instructions share: what the value leaves, what it reaches, and the
# token account whose mint the ports resolve through.
GUARD_SLOT_SOURCE = 0
GUARD_SLOT_TARGET = 1
GUARD_SLOT_TOKEN = 2

MINT_PREDICATE_OPCODE = 0x03


def _build_mint_guarded_port(*, account_index: int, direction: int, mint: bytes) -> bytes:
    """A RESOLVE-token port active only while its mint reads as `mint`."""
    return (_build_resolve_token_port(account_index=account_index,
                                      amount_path=CHAIN_TRANSFER_PATH_AMOUNT,
                                      token_account_index=GUARD_SLOT_TOKEN,
                                      direction=direction)
            + format_tlv(VFP_TAG_ACTIVE_WHEN, bytes([MINT_PREDICATE_OPCODE]) + mint))


def _craft_guard_message(sol: SolanaClient) -> bytes:
    """Two transfers meeting on the junction, both of the same program."""
    sender = Pubkey.from_bytes(sol.get_public_key(SOL.SOL_PACKED_DERIVATION_PATH))
    signer_meta = AccountMeta(pubkey=sender, is_signer=True, is_writable=True)
    junction_meta = AccountMeta(pubkey=Pubkey.from_bytes(GUARD_JUNCTION),
                                is_signer=False, is_writable=True)
    destination_meta = AccountMeta(pubkey=Pubkey.from_bytes(GUARD_DESTINATION),
                                   is_signer=False, is_writable=True)
    data = GUARD_DISCRIMINATOR + struct.pack("<Q", GUARD_AMOUNT)

    guarded = Instruction(
        program_id=Pubkey.from_bytes(GUARD_PROGRAM_ID),
        accounts=[signer_meta, junction_meta, junction_meta],
        data=data,
    )
    relay = Instruction(
        program_id=Pubkey.from_bytes(GUARD_PROGRAM_ID),
        accounts=[junction_meta, destination_meta, junction_meta],
        data=data,
    )
    return sol.craft_tx([guarded, relay], sender)


def _provide_guard_template(sol: SolanaClient) -> None:
    """The template both instructions match: an amount, the account the value reaches, the
    two guarded ports, and a HIDE_RULE on that same account."""
    amount_field = _build_amount_display_field(CHAIN_TRANSFER_PATH_AMOUNT, 9, "Amount")
    target_field = _build_account_display_field(GUARD_SLOT_TARGET, "To")
    input_port = _build_mint_guarded_port(account_index=GUARD_SLOT_SOURCE,
                                          direction=PORT_DIRECTION_INPUT,
                                          mint=GUARD_MINT)
    output_port = _build_mint_guarded_port(account_index=GUARD_SLOT_TARGET,
                                           direction=PORT_DIRECTION_OUTPUT,
                                           mint=GUARD_MINT)
    hide_rule = _build_hide_rule(target_account_index=GUARD_SLOT_TARGET,
                                 condition=HIDE_CONDITION_ACCOUNT_USED_ELSEWHERE)
    substructures = [(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field),
                     (SUBSTRUCTURE_TYPE_DISPLAY_FIELD, target_field),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port),
                     (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port),
                     (SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)]

    sol.provide_instruction_info(
        program_id=GUARD_PROGRAM_ID,
        discriminator=GUARD_DISCRIMINATOR,
        operation_type="Send",
        program_name="Guarded",
        substructures_hash=_substructures_hash(substructures),
        idl_type_pool=CHAIN_TRANSFER_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, amount_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, target_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, input_port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, output_port)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_HIDE_RULE, hide_rule)


def test_cs_unread_mint_predicate_pins_the_instruction(backend, sol, scenario_navigator,
                                                       root_pytest_dir):
    """The host withholds the junction's state and changes nothing else. The device reads no
    mint, so the predicate tests nothing: the ports are excluded as unread rather than as
    inactive, and the instruction is pinned. Its HIDE_RULE passes and does not remove it.
    The review is two instructions, and the withholding may not buy a shorter one."""
    _begin_session(sol, _craft_guard_message(sol))
    _provide_guard_template(sol)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# ── Descriptor and session validation ─────────────────────────────────────────


def test_cs_start_session_refuses_a_message_the_device_does_not_sign(backend, sol):
    """The device only reviews transactions it is a party to. A message whose required
    signers do not include the derived key is refused at 0x0A, exactly as InsSignMessage
    refuses it, so the descriptor stream never starts."""
    other_signer = Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz")
    instruction = Instruction(
        program_id=Pubkey.from_bytes(BRIDGE_PROGRAM_ID),
        accounts=[AccountMeta(pubkey=other_signer, is_signer=True, is_writable=True)],
        data=_bridge_instruction_data(1000, 5_000_000),
    )
    message = sol.craft_tx([instruction], other_signer)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        _begin_session(sol, message)
    assert exc_info.value.status == ErrorType.SOLANA_INVALID_MESSAGE_HEADER


def test_cs_token_2022_metadata_resolves(backend, sol, scenario_navigator, root_pytest_dir):
    """A TOKEN_INFO carrying TOKEN_TYPE_FLAG=1 (Token-2022) answers a TOKEN_AMOUNT keyed on
    its mint. A descriptor names the mint, never the token program, so the lookup must not
    demand the SPL-legacy kind: the amount renders as '1.5 GORK', not '1500000 ???'."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 1_500_000))
    _begin_session(sol, message)

    sol.provide_dynamic_token(ticker="GORK", magnitude=6, is_token_2022=True,
                              mint_address=SOL.GORK_MINT_ADDRESS)

    display_field = _build_token_amount_field_with_token(
        BRIDGE_PATH_U64, "Amount",
        token_source=VALUE_SOURCE_CONSTANT, token_payload=SOL.GORK_MINT_PUBLIC_KEY)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


@pytest.mark.parametrize("param_type, param_tags", [
    ("AMOUNT", (PARAM_TYPE_AMOUNT, format_tlv(PARAM_TAG_DECIMALS, 6))),
    ("TOKEN_AMOUNT", (PARAM_TYPE_TOKEN_AMOUNT, b"")),
    ("DATETIME", (PARAM_TYPE_DATETIME, format_tlv(PARAM_DATETIME_TAG_TICKS, 1))),
    ("DURATION", (PARAM_TYPE_DURATION, b"")),
    ("UNIT", (PARAM_TYPE_UNIT, format_tlv(PARAM_UNIT_TAG_SYMBOL, "%"))),
    ("STRING", (PARAM_TYPE_STRING, b"")),
    ("ENUM", (PARAM_TYPE_ENUM, b"")),
])
def test_cs_account_path_refused_by_non_address_formatters(backend, sol, param_type, param_tags):
    """A numeric or text formatter cannot describe an account address. Accepting an
    ACCOUNT_PATH under one would show an address beneath a label that promises an amount, a
    date or a string, so the substructure is refused at ingest."""
    del param_type  # names the parametrized case
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[account_pubkey])
    _begin_session(sol, message)

    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, bytes([1])))
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + param_tags[1])
    display_field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
                     + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
                     + format_tlv(DISPLAY_FIELD_TAG_NAME, "Field")
                     + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, param_tags[0])
                     + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_cs_account_path_accepted_by_param_account(backend, sol, scenario_navigator,
                                                   root_pytest_dir):
    """An ACCOUNT_PATH VALUE under PARAM_RAW shows the address."""
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[account_pubkey])
    _begin_session(sol, message)

    display_field = _build_account_display_field(1, "Destination")
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def _provide_optional_slot_fields(sol, message: bytes, *display_fields: bytes):
    """Open a session over `message` and stream PARAM_ACCOUNT display fields."""
    _begin_session(sol, message)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(*display_fields),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    for display_field in display_fields:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)


def test_cs_param_account_unset_program_id_slot_hidden(backend, sol, scenario_navigator,
                                                       root_pytest_dir):
    """Under the PROGRAM_ID strategy a slot holding the program id names no account, so the
    review shows the kept field only. The program id has a name of its own, which the
    reviewer must not see against an account the transaction does not carry."""
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_readonly_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[BRIDGE_PROGRAM_ID, account_pubkey])

    unset_field = _build_param_account_slot_field(
        1, "Destination Override",
        optional_account_strategy=OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID)
    kept_field = _build_param_account_slot_field(2, "Destination")
    _provide_optional_slot_fields(sol, message, unset_field, kept_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_param_account_unset_omitted_slot_hidden(backend, sol, scenario_navigator,
                                                    root_pytest_dir):
    """Under the OMITTED strategy the program leaves the slot off the account list, so an
    index past the end names no account and its field is not displayed."""
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_readonly_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[account_pubkey])

    unset_field = _build_param_account_slot_field(
        5, "Destination Override",
        optional_account_strategy=OPTIONAL_ACCOUNT_STRATEGY_OMITTED)
    kept_field = _build_param_account_slot_field(1, "Destination")
    _provide_optional_slot_fields(sol, message, unset_field, kept_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_param_account_out_of_range_under_program_id_refused(backend, sol):
    """The PROGRAM_ID strategy keeps every declared slot present, so a short account list
    means the descriptor and the deployed program disagree. Reading that as unset would let
    a program upgrade switch display fields off."""
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_readonly_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[account_pubkey])

    display_field = _build_param_account_slot_field(
        5, "Destination Override",
        optional_account_strategy=OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID)
    _provide_optional_slot_fields(sol, message, display_field)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


def test_cs_param_account_constant_address_displayed(backend, sol, scenario_navigator,
                                                     root_pytest_dir):
    """A PARAM_ACCOUNT value is pubkey-resolving, so the address can come from the descriptor
    itself. The review shows it as an address, not as raw bytes."""
    address = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))

    display_field = _build_param_account_constant_field(address, "Fee account")
    _provide_optional_slot_fields(sol, message, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


def test_cs_param_account_constant_wrong_size_refused(backend, sol):
    """A descriptor-embedded PARAM_ACCOUNT value that is not 32 bytes long is no address."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    display_field = _build_param_account_constant_field(bytes(16), "Fee account")
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


@pytest.mark.parametrize("case", ["argument_path_value", "unknown_strategy_value"])
def test_cs_param_account_strategy_refused_at_ingest(backend, sol, case):
    """Two descriptors the device cannot honour: the tag over a value that is no slot of the
    accounts array, and a strategy the device does not know."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    if case == "argument_path_value":
        value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                     + format_tlv(ValueTag.PAYLOAD, BRIDGE_PATH_U32))
        strategy = OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID
    else:
        value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ACCOUNT_PATH)
                     + format_tlv(ValueTag.PAYLOAD, bytes([1])))
        strategy = 0x02
    param = (format_tlv(PARAM_TAG_VERSION, 1)
             + format_tlv(PARAM_TAG_VALUE, value_tlv)
             + format_tlv(PARAM_ACCOUNT_TAG_STRATEGY, strategy))
    display_field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
                     + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD)
                     + format_tlv(DISPLAY_FIELD_TAG_NAME, "Destination")
                     + format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_ACCOUNT)
                     + format_tlv(DISPLAY_FIELD_TAG_PARAM, param))

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def test_cs_port_unset_account_deactivates_the_port(backend, sol):
    """A port whose only account is an unset optional slot moves no value. The device goes
    on with the review instead of refusing, the way it does for an ACTIVE_WHEN miss."""
    message = _craft_instruction_with_readonly_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000),
        extra_accounts=[BRIDGE_PROGRAM_ID])
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    port = _build_value_flow_port(
        account_index=1, amount_path=BRIDGE_PATH_U64,
        optional_account_strategy=OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)])
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


def test_cs_unset_port_with_resolve_mint_deactivates(backend, sol):
    """A port whose token identity is the mint of its own account, over an optional slot the
    transaction left unset. The port declares no leg, so the device demands no mint for it.
    The host sends no descriptor describing that slot either."""
    message = _craft_instruction_with_readonly_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000),
        extra_accounts=[BRIDGE_PROGRAM_ID])
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    port = _build_resolve_token_port(
        account_index=1, amount_path=BRIDGE_PATH_U64,
        optional_account_strategy=OPTIONAL_ACCOUNT_STRATEGY_PROGRAM_ID)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)])
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


@pytest.mark.parametrize("strategy,expected_status", [
    (OPTIONAL_ACCOUNT_STRATEGY_OMITTED, 0x9000),
    (None, ErrorType.INVALID_GENERIC_PREVIEW),
])
def test_cs_port_candidate_list_skips_only_a_declared_optional(backend, sol, strategy,
                                                               expected_status):
    """An optional account supersedes a default one. The tag's presence is what makes the
    first candidate skippable. Without it the same out-of-range index is a refusal."""
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_readonly_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(1000, 5_000_000),
        extra_accounts=[account_pubkey])
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_U32)
    port = _build_value_flow_port(account_index=[5, 1], amount_path=BRIDGE_PATH_U64,
                                  optional_account_strategy=strategy)
    substructures_hash = _substructures_hash([(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field),
                                              (SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)])
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=substructures_hash,
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_VALUE_FLOW_PORT, port)

    if expected_status == 0x9000:
        assert sol.finalize_generic_clear_signing().status == 0x9000
    else:
        with pytest.raises(ExceptionRAPDU) as exc_info:
            sol.finalize_generic_clear_signing()
        assert exc_info.value.status == expected_status
    _wipe_session(sol)


@pytest.mark.parametrize("missing_tag", ["NAME", "PARAM_TYPE"])
def test_cs_display_field_mandatory_tags_enforced(backend, sol, missing_tag):
    """NAME and PARAM_TYPE are both non-optional. Absent, the field would silently take the
    tag's zero value: an unlabelled field, or the RAW formatter the descriptor never asked
    for. Either omission is refused."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    value_tlv = (format_tlv(ValueTag.SOURCE, VALUE_SOURCE_ARGUMENT_PATH)
                 + format_tlv(ValueTag.PAYLOAD, BRIDGE_PATH_U32))
    param = format_tlv(PARAM_TAG_VERSION, 1) + format_tlv(PARAM_TAG_VALUE, value_tlv)

    display_field = (format_tlv(DISPLAY_FIELD_TAG_VERSION, 1)
                     + format_tlv(DISPLAY_FIELD_TAG_SUBSTRUCT_TYPE, SUBSTRUCTURE_TYPE_DISPLAY_FIELD))
    if missing_tag != "NAME":
        display_field += format_tlv(DISPLAY_FIELD_TAG_NAME, "Amount")
    if missing_tag != "PARAM_TYPE":
        display_field += format_tlv(DISPLAY_FIELD_TAG_PARAM_TYPE, PARAM_TYPE_RAW)
    display_field += format_tlv(DISPLAY_FIELD_TAG_PARAM, param)

    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE


def test_cs_discriminator_longer_than_spec_refused(backend, sol):
    """The spec bounds DISCRIMINATOR at 8 bytes. A longer one is refused at ingest rather
    than stored and prefix-matched."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_info(
            program_id=BRIDGE_PROGRAM_ID,
            discriminator=b'\x07' * 9,
            operation_type="Transfer",
            program_name="Bridge",
            substructures_hash=b'\x00' * 32,
            idl_type_pool=BRIDGE_POOL,
            idl_root_type=0,
        )
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_INFO


def test_cs_discriminator_at_spec_maximum_accepted(backend, sol):
    """Eight bytes is the spec maximum and is accepted."""
    eight_byte_discriminator = bytes(range(8))
    data = eight_byte_discriminator + struct.pack("<I", 42) + struct.pack("<Q", 7_000_000)
    message = _craft_single_instruction_message(sol, BRIDGE_PROGRAM_ID, data)
    _begin_session(sol, message)

    # Same shape as BRIDGE_POOL with the leading BYTES_FIXED widened to the 8-byte prefix.
    pool = bytes([4, 0x20, 3, 1, 2, 3, 0x12, 0x00, 0x08, 0x03, 0x04])
    display_field = _build_display_field(BRIDGE_PATH_U32)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=eight_byte_discriminator,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=pool,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


def test_cs_trusted_name_version_pinned_to_two(backend, sol):
    """STRUCT_VERSION must be 2. The SDK use case accepts every version it knows, so the
    application pins the one the clear-signing spec defines."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_cs_trusted_name(address=b'\x44' * 32, name="Wrong version", version=1)
    assert exc_info.value.status == ErrorType.INVALID_TRUSTED_NAME


@pytest.mark.parametrize("major_offset, minor_offset, patch_offset, expired", [
    (0, -1, 0, True),
    (0, 0, 0, False),
    (0, 0, 1, False),
    (1, -1, 0, False),
])
def test_cs_trusted_name_not_valid_after(backend, sol, major_offset, minor_offset, patch_offset,
                                         expired):
    """A trusted name is refused once the application version is higher than NOT_VALID_AFTER.
    The versions are compared major first, then minor, then patch."""
    major, minor, patch = sol.get_app_configuration()[2:5]
    not_valid_after = (major + major_offset, minor + minor_offset, patch + patch_offset)
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    if expired:
        with pytest.raises(ExceptionRAPDU) as exc_info:
            sol.provide_cs_trusted_name(address=b'\x44' * 32, name="Expiring",
                                        not_valid_after=not_valid_after)
        assert exc_info.value.status == ErrorType.INVALID_TRUSTED_NAME
    else:
        sol.provide_cs_trusted_name(address=b'\x44' * 32, name="Expiring",
                                    not_valid_after=not_valid_after)
    _wipe_session(sol)


def test_cs_trusted_name_at_sdk_maximum_renders(backend, sol, scenario_navigator,
                                                root_pytest_dir):
    """A 64-character name, the longest the SDK TLV parser accepts, is cached and displayed
    in full. The application adds no length bound of its own: the cache and the render
    buffer are both sized to the name the descriptor carries."""
    long_name = "A" * 64
    account_pubkey = bytes(Pubkey.from_string("BmDpgEq8fViLCYVfrJFwsivyMfgGL7g95NivUWqJjAnz"))
    message = _craft_instruction_with_accounts(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000),
        extra_accounts=[account_pubkey])
    _begin_session(sol, message)

    sol.provide_cs_trusted_name(address=account_pubkey, name=long_name)

    display_field = _build_account_display_field(1, "Destination")
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)
    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


# Same shape as BRIDGE_POOL with the trailing u64 wrapped in an option, so the transaction
# itself states whether the value is there.
#   [0] STRUCT(0x20) field_count=3 refs=[1,2,3]
#   [1] BYTES_FIXED(0x12) fixed_size=1   (consumes the discriminator)
#   [2] U32(0x03)
#   [3] OPTION_DYNAMIC(0x22) flag_kind=U8 ref=4
#   [4] U64(0x04)
BRIDGE_OPTION_POOL = bytes([
    5,
    IDL_KIND_STRUCT, 3, 1, 2, 3,
    IDL_KIND_BYTES_FIXED, 0x00, 0x01,
    IDL_KIND_U32,
    IDL_KIND_OPTION_DYNAMIC, IDL_KIND_U8, 4,
    IDL_KIND_U64,
])

# The option's inner value: struct field 2, then the option's only child.
BRIDGE_PATH_OPTION_INNER = b'\x02\x02\x00'


def test_cs_absent_display_field_omitted(backend, sol):
    """A field behind an option the instance omits is an absence the transaction stated: the
    field is left out of the review and the rest of the instruction still signs."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, BRIDGE_DISCRIMINATOR + struct.pack("<I", 42) + b'\x00')
    _begin_session(sol, message)

    display_field = _build_display_field(BRIDGE_PATH_OPTION_INNER)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_OPTION_POOL,
        idl_root_type=0,
    )
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)

    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)


def test_substructure_step_out_of_range_rejected(backend, sol):
    """A step naming a struct field the root does not have can resolve for no instruction
    data at all, so the descriptor is refused when it is ingested."""
    message = _craft_single_instruction_message(
        sol, BRIDGE_PROGRAM_ID, _bridge_instruction_data(42, 7_000_000))
    _begin_session(sol, message)

    # Step 9 names a struct field the three-field root does not have.
    display_field = _build_display_field(b'\x01\x09')
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=BRIDGE_POOL,
        idl_root_type=0,
    )

    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


def _bridge_option_instruction_data(u32_value: int) -> bytes:
    """BRIDGE_OPTION_POOL data with the option set to None."""
    return BRIDGE_DISCRIMINATOR + struct.pack("<I", u32_value) + b'\x00'


def _provide_decimals_instruction(sol, pool: bytes, data: bytes, amount_path: bytes,
                                  decimals_source: int, decimals_payload: bytes) -> bytes:
    """Start a session and send the instruction info of a TOKEN_AMOUNT field with DECIMALS and
    no TOKEN. Returns the display field, which the caller sends."""
    message = _craft_single_instruction_message(sol, BRIDGE_PROGRAM_ID, data)
    _begin_session(sol, message)
    display_field = _build_token_amount_display_field(amount_path, False, "Amount",
                                                      decimals_source=decimals_source,
                                                      decimals_payload=decimals_payload)
    sol.provide_instruction_info(
        program_id=BRIDGE_PROGRAM_ID,
        discriminator=BRIDGE_DISCRIMINATOR,
        operation_type="Transfer",
        program_name="Bridge",
        substructures_hash=_display_fields_hash(display_field),
        idl_type_pool=pool,
        idl_root_type=0,
    )
    return display_field


def test_token_amount_decimals_from_argument(backend, sol, scenario_navigator, root_pytest_dir):
    """The CAL shape of a *Checked instruction: DECIMALS read from an argument and no TOKEN.
    A raw value of 150 with decimals 2 renders as '1.5'."""
    display_field = _provide_decimals_instruction(sol, BRIDGE_POOL,
                                                  _bridge_instruction_data(2, 150),
                                                  BRIDGE_PATH_U64,
                                                  VALUE_SOURCE_ARGUMENT_PATH, BRIDGE_PATH_U32)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert sol.finalize_generic_clear_signing().status == 0x9000

    with sol.send_prompt_ui_display():
        scenario_navigator.review_approve_with_spinner(spinner_text="Signing", path=root_pytest_dir)

    assert sol.get_async_response().status == 0x9000
    _wipe_session(sol)


@pytest.mark.parametrize(
    "pool, data, amount_path, decimals_source, decimals_payload",
    [
        pytest.param(BRIDGE_POOL, _bridge_instruction_data(0, 150), BRIDGE_PATH_U64,
                     VALUE_SOURCE_CONSTANT, struct.pack("<H", 256), id="constant_over_255"),
        pytest.param(BRIDGE_POOL, _bridge_instruction_data(0, 150), BRIDGE_PATH_U64,
                     VALUE_SOURCE_ACCOUNT_PATH, b'\x00', id="account_path"),
        pytest.param(BRIDGE_ITER_POOL, _bridge_iter_instruction_data([(1, 2)]),
                     BRIDGE_PATH_ITER_AMOUNT, VALUE_SOURCE_ARGUMENT_PATH, BRIDGE_PATH_ITER_AMOUNT,
                     id="iterating_path"),
    ],
)
def test_token_amount_decimals_refused_at_ingest(backend, sol, pool, data, amount_path,
                                                 decimals_source, decimals_payload):
    """A DECIMALS VALUE that cannot resolve to one scale is refused when it is received."""
    display_field = _provide_decimals_instruction(sol, pool, data, amount_path,
                                                  decimals_source, decimals_payload)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert exc_info.value.status == ErrorType.INVALID_INSTRUCTION_SUBSTRUCTURE
    _wipe_session(sol)


@pytest.mark.parametrize(
    "pool, data, amount_path, decimals_payload",
    [
        pytest.param(BRIDGE_POOL, _bridge_instruction_data(1000, 150), BRIDGE_PATH_U64,
                     BRIDGE_PATH_U32, id="argument_over_255"),
        pytest.param(BRIDGE_OPTION_POOL, _bridge_option_instruction_data(150), BRIDGE_PATH_U32,
                     BRIDGE_PATH_OPTION_INNER, id="rendered_value_without_scale"),
    ],
)
def test_token_amount_decimals_refused_at_finalize(backend, sol, pool, data, amount_path,
                                                   decimals_payload):
    """An argument that is not a scale, or a rendered value whose scale the instruction does
    not hold, refuses the transaction."""
    display_field = _provide_decimals_instruction(sol, pool, data, amount_path,
                                                  VALUE_SOURCE_ARGUMENT_PATH, decimals_payload)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    with pytest.raises(ExceptionRAPDU) as exc_info:
        sol.finalize_generic_clear_signing()
    assert exc_info.value.status == ErrorType.INVALID_GENERIC_PREVIEW
    _wipe_session(sol)


@pytest.mark.parametrize(
    "pool, data, amount_path, decimals_source, decimals_payload",
    [
        pytest.param(BRIDGE_POOL, _bridge_instruction_data(0, 150), BRIDGE_PATH_U64,
                     VALUE_SOURCE_CONSTANT, struct.pack("<H", 2), id="two_byte_constant"),
        pytest.param(BRIDGE_OPTION_POOL, _bridge_option_instruction_data(150),
                     BRIDGE_PATH_OPTION_INNER, VALUE_SOURCE_ARGUMENT_PATH,
                     BRIDGE_PATH_OPTION_INNER, id="omitted_field_without_scale"),
    ],
)
def test_token_amount_decimals_accepted(backend, sol, pool, data, amount_path, decimals_source,
                                        decimals_payload):
    """A wider CONSTANT is a valid scale, and a field the review omits does not need its scale."""
    display_field = _provide_decimals_instruction(sol, pool, data, amount_path,
                                                  decimals_source, decimals_payload)
    sol.provide_instruction_substructure(SUBSTRUCTURE_TYPE_DISPLAY_FIELD, display_field)
    assert sol.finalize_generic_clear_signing().status == 0x9000
    _wipe_session(sol)
