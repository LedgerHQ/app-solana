# Solana application: Common Technical Specifications

## Version history

The version numbers are application versions.

### 1.18.0

- Add support for v1 transaction messages (SIMD-0385)
- Add status word 6A85, returned for an unsupported message version
- Add PROVIDE GATING DESCRIPTOR and its status words 6D40 and 6D41
- SIGN SOLANA MESSAGE GENERIC PREVIEW shows a "Processing" spinner until the review

### 1.17.0

- Add generic clear signing: session framing (SIGN SOLANA MESSAGE GENERIC PREVIEW,
  FINALIZE GENERIC CLEAR SIGNING, PROMPT UI DISPLAY) and its descriptor commands
  (PROVIDE INSTRUCTION INFO / INSTRUCTION SUBSTRUCTURE / ENUM VARIANT /
  TOKEN ACCOUNT STATE / ALT RESOLUTION / TRUSTED NAME)
- Add the "Full instruction display" setting, which turns off the merge engine's collapse
  and hide stages. GET APP CONFIGURATION does not report it.

### 1.16.0

- Add PROVIDE TRANSACTION CHECK (Stax, Flex and Apex P only)
- GET APP CONFIGURATION returns two more bytes on Stax, Flex and Apex P

### 1.14.0

- Add delayed signing (SIGN SOLANA MESSAGE PREVIEW / DELAYED) and status words 6F10 to 6F13
- Add support for off-chain messages version 1. Remove support for off-chain message
  version 0 format 2.

### 1.4.0

- Add support for the Trusted Name descriptor (checked by PKI certificate)

### 1.3.1

- Add support for versioned messages

### 1.3.0

- Add SIGN SOLANA OFF-CHAIN MESSAGE
- Add compatibility with the Exchange application to swap, fund or sell SOL tokens

## About

This document describes the APDU interface of the Solana application.

The application covers the following features:

- Retrieve an address given an account number
- Sign Solana transactions
- Sign off-chain messages
- Review a transaction and sign it later against its stored fingerprint
- Review a transaction against host-supplied signed descriptors (generic clear signing)
- Receive signed token metadata, transaction checks and gating descriptors from the host

The application interface can be accessed over HID or BLE.

## Common conventions

### CLA

All commands use `CLA = E0`. Any other CLA value returns `6A81`. An unknown INS returns `6D00`.

### P1

| _P1_ | _Name_      | _Meaning_                                  |
| ---- | ----------- | ------------------------------------------ |
| 00   | NON_CONFIRM | No user confirmation                       |
| 01   | CONFIRM     | The user reviews the request on the device |

The signing commands (`06`, `07`, `08`) require `P1 = 01`. They return `6808` for `P1 = 00`.
GET PUBKEY accepts both values. PROVIDE TRANSACTION CHECK uses P1 to select its action. The other
commands ignore P1. Send all the chunks of one payload with the same P1. The device checks only
that all the chunks agree on whether P1 is `00`.

### P2

P2 is a bit field:

| _Bit_ | _Value_ | _Name_                     | _Meaning_                                                               |
| ----- | :-----: | -------------------------- | ----------------------------------------------------------------------- |
| 0     |   01    | P2_EXTEND                  | This APDU continues the payload of the previous APDU                    |
| 1     |   02    | P2_MORE                    | More APDUs follow for this payload                                      |
| 3     |   08    | P2_IS_ATA_OR_TOKEN_ACCOUNT | SIGN SOLANA TRANSACTION and SIGN SOLANA MESSAGE PREVIEW only. See below |

Use `P2 = 00` for a payload that fits in one APDU.

#### Chunked payloads

The data of one APDU is at most 255 bytes. Send a larger payload in chunks of 255 bytes or less:

| _Chunk_      | _P2_                       |
| ------------ | -------------------------- |
| First        | `02` (P2_MORE)             |
| Intermediate | `03` (P2_MORE + P2_EXTEND) |
| Last         | `01` (P2_EXTEND)           |

The device replies `9000` with no data to each chunk sent with `P2_MORE`. It runs the command
when it receives the last chunk.

The commands that accept chunks are `03`, `06`, `07`, `08`, `09`, `0A`, `21`, `22`, `23`, `24`,
`25`, `26`, `27`, `28`, `29` and `2A`. For the other commands, the device ignores `P2_EXTEND`.

For the commands that carry a derivation path (`06`, `07`, `08`, `09`, `0A`), the first chunk
starts with the number of signers and the derivation path. The other chunks carry only the
continuation of the payload. The reference client sends the number of signers and the
derivation path alone in the first chunk.

An APDU with `P2_EXTEND` returns `6A80` if no payload is in progress, if its INS differs from
the first chunk, or if its P1 is `00` and the P1 of the first chunk is not (or the reverse). An APDU without `P2_EXTEND` discards any payload in progress.

#### P2_IS_ATA_OR_TOKEN_ACCOUNT

Set this bit on the last chunk of SIGN SOLANA TRANSACTION or SIGN SOLANA MESSAGE PREVIEW when
the user entered a token account address as the destination of a token transfer, and not a
wallet address. The device then shows the destination token account first, and its owner as the
alternate address. Without the bit, the device shows the owner first.

### Derivation path

| _Description_                                 | _Length_ |
| --------------------------------------------- | :------: |
| Number of BIP 32 derivation indexes (2 to 5)  |    1     |
| First derivation index (big endian)           |    4     |
| ...                                           |    4     |
| Last derivation index (big endian)            |    4     |

The path must start with `44'/501'`. Otherwise the device returns `6A84`. If the number of
indexes is 0 or more than 5, the device returns `6A80`. If the payload is too short for the
path, the device returns `6A83`.

The signing commands put a "Number of signers" byte before the derivation path. Its value must
be 1. Otherwise the device returns `6A80`.

### Errors and state

Any status word other than `9000` discards the state that the host sent before: the payload in
progress, the descriptors (trusted name, dynamic token, transaction check, gating), the generic
clear signing session and the delayed signing preview.

There is one exception: in swap context, SIGN SOLANA MESSAGE PREVIEW returns `6808` and keeps
this state, so the host can then send SIGN SOLANA TRANSACTION with the descriptors it already
provided.

## General purpose APDUs

### GET APP CONFIGURATION

#### Description

_This command returns the application configuration._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ |    _Le_ |
| ----- | :---: | ---: | ---- | :--: | ------: |
| E0    |  04   |   00 | 00   |  00  | 05 / 07 |

##### Input data

_None_

##### Output data

| _Description_                                | _Length_ |
| -------------------------------------------- | :------: |
| blind_sign setting (0: disabled, 1: enabled) |    01    |
| pubkey_display setting (0: long, 1: short)   |    01    |
| Application major version                    |    01    |
| Application minor version                    |    01    |
| Application patch version                    |    01    |
| tx_check_opt_in setting (Stax, Flex, Apex P) |    01    |
| tx_check_enable setting (Stax, Flex, Apex P) |    01    |

Nano devices do not support transaction checks and return the first 5 bytes only. Stax, Flex
and Apex P return 7 bytes. The response does not include the expert display mode or the
"Full instruction display" setting.

### GET PUBKEY

#### Description

_This command returns a Solana pubkey for the given BIP 32 path._

With `P1 = 00`, the device returns the pubkey immediately. With `P1 = 01`, the device shows the
address and returns the pubkey only after the user approves it. If the user rejects it, the
device returns `6985`.

##### Command

| _CLA_ | _INS_ | _P1_    | _P2_ |   _Lc_   | _Le_ |
| ----- | :---: | ------: | ---- | :------: | ---: |
| E0    |  05   | 00 / 01 | 00   | variable |   20 |

##### Input data

A [derivation path](#derivation-path), with no "Number of signers" byte before it.

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Pubkey        |    32    |

### SIGN SOLANA TRANSACTION

#### Description

_This command signs a Solana transaction after the user validates its parameters._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                                       |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------------------------ | :------: | ---: |
| E0    |  06   |   01 | 00, or [chunk flags](#p2) (+ `08` if ATA) | variable |   40 |

`P1` must be `01`. The transaction is usually larger than one APDU: send it in
[chunks](#chunked-payloads). Set `P2_IS_ATA_OR_TOKEN_ACCOUNT` on the last chunk if it applies
(see [P2_IS_ATA_OR_TOKEN_ACCOUNT](#p2_is_ata_or_token_account)).

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Number of signers (derivation paths) (always 1)     |    1     |
| Number of BIP 32 derivation indexes (2 to 5)        |    1     |
| First derivation index (big endian)                 |    4     |
| ...                                                 |    4     |
| Last derivation index (big endian)                  |    4     |
| Serialized transaction                              | variable |

The serialized transaction is the message without its signatures: a legacy message, a v0 message
(version byte `0x80`) or a v1 message (version byte `0x81`). The device returns `6A85` for any
other version byte.

The public key of the derivation path must be one of the required signers of the message.
Otherwise the device returns `6A81`.

##### Clear signing and blind signing

The device clear signs a transaction only if it can parse every instruction of the transaction,
and if it recognizes the combination of instructions. See
[Clear-signed transactions](#clear-signed-transactions).

For any other transaction, the device uses blind signing: it shows the message hash, not the
content of the transaction. Blind signing must be enabled in the application settings. If
it is disabled, the device shows a screen that tells the user to enable it, and returns `6808`.
In swap context, the device never blind signs.

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Signature     |    64    |

##### Specific status words

| _SW_ | _Description_                                                                   |
| ---- | ------------------------------------------------------------------------------- |
| 6808 | Blind signing is necessary but disabled in the settings, or `P1` is not `01`    |
| 6985 | The user rejected the transaction                                               |
| 6A80 | The message header cannot be parsed                                             |
| 6A81 | The public key of the derivation path is not a required signer of the message   |
| 6A85 | Unsupported message version                                                     |
| 6D41 | A gating descriptor was provided, but no instruction of the transaction matches |
| 6F00 | The review cannot be built                                                      |

#### Clear-signed transactions

The device can parse the instructions below.

| _Program_                 | _Instructions_                                                                                                                                                                         |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| System                    | CreateAccount, CreateAccountWithSeed, Assign, Transfer, Allocate, AllocateWithSeed, AdvanceNonceAccount, WithdrawNonceAccount, InitializeNonceAccount, AuthorizeNonceAccount            |
| Stake                     | Initialize, InitializeChecked, Authorize, AuthorizeChecked, Delegate, Split, Withdraw, Deactivate, SetLockup, SetLockupChecked, Merge                                                    |
| Vote                      | Initialize, Authorize, AuthorizeChecked, Withdraw, UpdateValidatorId, UpdateCommission                                                                                                  |
| SPL Token and Token-2022  | InitializeMint, InitializeAccount, InitializeAccount2, InitializeMultisig, TransferChecked, ApproveChecked, Revoke, SetAuthority, MintToChecked, BurnChecked, CloseAccount, FreezeAccount, ThawAccount, SyncNative |
| Token-2022 extensions     | TransferCheckedWithFee                                                                                                                                                                 |
| Associated Token Account  | Create, CreateIdempotent                                                                                                                                                                |
| Compute Budget            | RequestHeapFrame, SetComputeUnitLimit, SetComputeUnitPrice, SetLoadedAccountsDataSizeLimit                                                                                              |
| SPL Memo                  | Memo, shown (see [Memos](#memos))                                                                                                                                                      |
| Serum Assert Owner        | Accepted, not shown                                                                                                                                                                    |

The device does not parse these instructions, so they need blind signing:

- SPL Token: Transfer, Approve, MintTo and Burn (use their `Checked` variants instead)
- System: AssignWithSeed
- Stake: AuthorizeWithSeed and AuthorizeCheckedWithSeed
- Vote: Vote and SwitchVote
- The instructions of any other program

The device accepts the other Token-2022 extension instructions (confidential transfer,
confidential transfer fee, memo transfer, transfer hook, default account state, interest-bearing mint, CPI guard, metadata
pointer, group pointer, group member pointer, and the other transfer fee instructions). It
shows no screen for them, but it shows the warning "Unsupported extensions found".

A transaction that loads accounts from an address lookup table always needs blind signing,
because the device must show each account.

When all the instructions are parsed, the device checks their combination. First, it removes
these instructions:

- The SPL Memo instructions. The device shows them separately, see [Memos](#memos).
- The Serum Assert Owner instructions
- A first AdvanceNonceAccount instruction
- The Compute Budget instructions that come next. In a legacy or v0 message, a Compute Budget
  instruction after another instruction is not removed, and the transaction then needs blind
  signing.
- In a v1 message, all the Compute Budget instructions, wherever they are. The runtime reads
  the compute budget from the v1 message configuration and runs these instructions as no-ops,
  so the device does not parse their data either.

Then the remaining instructions must be one of these:

- One instruction of the table above, except Compute Budget
- A known combination of 2 to 4 instructions:
  - Create a stake account, with or without seed, and with or without delegation
  - Create a nonce account
  - Create a vote account
  - Authorize both stake authorities, or both vote authorities
  - Split a stake account
  - Create an SPL mint, an SPL token account or an SPL multisig
  - Create an associated token account, then transfer to it

Any other combination needs blind signing.

##### Memos

The device shows one "Memo" item for each SPL Memo instruction, in transaction order. The items
come after the items of the other instructions, and before the nonce items and the fee payer.
The device shows the full memo text on as many pages as necessary.

- The device shows the memo text exactly as it is in the transaction. The memo can contain
  only printable ASCII characters (`0x20` to `0x7E`) and line feeds. Otherwise the
  transaction needs blind signing.
- If the device cannot show all the pages of a memo, or if the summary has too many items to
  show, the transaction needs blind signing.
- The device shows an empty memo with the title "Memo (empty)" and a blank value.

In swap context, the device refuses a transaction that contains a memo.

### SIGN SOLANA OFF-CHAIN MESSAGE

#### Description

_This command signs a Solana off-chain message after the user validates its text (printable
ASCII messages) or its hash (other messages)._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  07   |   01 | 00, or [chunk flags](#p2) | variable |   40 |

`P1` must be `01`. The serialized off-chain message is at most 15312 bytes. This limit does not
include the number of signers and the derivation path that come before it.

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Number of signers (derivation paths) (always 1)     |    1     |
| Number of BIP 32 derivation indexes (2 to 5)        |    1     |
| First derivation index (big endian)                 |    4     |
| ...                                                 |    4     |
| Last derivation index (big endian)                  |    4     |
| Serialized off-chain message                        | variable |

The serialized off-chain message has this format:

| _Description_                                         | _Length_ |
| ----------------------------------------------------- | :------: |
| Signing domain `\xffsolana offchain`                  |    16    |
| Version (0 or 1)                                      |    1     |
| Application domain (version 0 only)                   |    32    |
| Format (version 0 only. 0: restricted ASCII, 1: UTF-8) |    1     |
| Number of signers (1 or more)                         |    1     |
| Signers                                               | 32 each  |
| Message length, little endian (version 0 only)        |    2     |
| Message                                               | variable |

In version 1, the signers must be in strictly ascending order, and the message is all the bytes
after the signers. In version 0, the message length must equal the number of remaining bytes.
The public key of the derivation path must be one of the signers.

In this section, "printable ASCII" means the bytes `0x20` to `0x7E` and the line feed `0x0A`.

The message must be valid UTF-8. In version 0 format 0, it must be printable ASCII. The device
shows the text of a printable ASCII message that fits on the review screens. For any other
message, the device shows the message hash, and blind signing must be enabled. If it is
disabled, the device returns `6808`.

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Signature     |    64    |

##### Specific status words

| _SW_ | _Description_                                                                                     |
| ---- | ------------------------------------------------------------------------------------------------- |
| 6808 | Blind signing is necessary but disabled in the settings, or `P1` is not `01`                      |
| 6985 | The user rejected the message                                                                     |
| 6A81 | Invalid header: wrong signing domain, unsupported version or format, bad length, signers not sorted, or the public key of the derivation path is not a signer |
| 6A82 | The message is not valid UTF-8, or it is not printable ASCII in version 0 format 0                |
| 6A83 | The message is too large                                                                          |

### GET CHALLENGE

#### Description

_This command returns a 32-bit challenge generated by the app._

The payloads of PROVIDE TRUSTED NAME TLV DESCRIPTOR, PROVIDE TOKEN ACCOUNT STATE and PROVIDE
ALT RESOLUTION must contain this challenge. The device generates a new challenge after each of
these commands, including when the command fails. Get a new challenge before each of them.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ | _Le_ |
| ----- | :---: | ---: | ---- | :--: | ---: |
| E0    |  20   |   00 | 00   |  00  |   04 |

##### Input data

_None_

##### Output data

| _Description_            | _Length_ |
| ------------------------ | :------: |
| Challenge (big endian)   |    4     |

### PROVIDE TRUSTED NAME TLV DESCRIPTOR

#### Description

_This command provides a [Solana Trusted Name TLV descriptor](https://ledgerhq.atlassian.net/wiki/spaces/BE/pages/5123145859/Solana+token+account+ownership)
that binds a token account to its owner, for SIGN SOLANA TRANSACTION._

The descriptor is checked with the PKI certificate. Its requirements are:

- `TRUSTED_NAME_TYPE` is `CONTEXT_ADDRESS` and `TRUSTED_NAME_SOURCE` is `DYNAMIC_RESOLVER`
- `CHALLENGE` is the current [challenge](#get-challenge)
- `ADDRESS` is the owner wallet, `TRUSTED_NAME` is the token account and `SOURCE_CONTRACT` is
  the mint, all three base58 encoded
- If `NOT_VALID_AFTER` is present, the descriptor is not expired

The device keeps one descriptor until the end of the next signing request. A new descriptor
replaces the previous one. For a token transfer, the device checks that the destination token
account and the mint match the descriptor, and that the token account is the associated token
account of the owner.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  21   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Serialized signed TLV descriptor payload            | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                    |
| ---- | -------------------------------- |
| 6C00 | Invalid trusted info descriptor  |

### PROVIDE DYNAMIC TOKEN DESCRIPTOR

#### Description

_This command provides the ticker and the decimals of one SPL or Token-2022 token, signed by the
CAL, for SIGN SOLANA TRANSACTION._

The descriptor uses the dynamic descriptor TLV format of the SDK, checked with the PKI
certificate. `COIN_TYPE` must be 501. Its `TUID` field is a TLV with these tags, all
mandatory:

| _Tag_ | _Name_     | _Value_                                       |
| ----- | ---------- | --------------------------------------------- |
| 0x10  | TOKEN_TYPE | `0x00` SPL Token, `0x01` Token-2022           |
| 0x11  | MINT       | Mint address, base58 encoded                  |
| 0x12  | EXT_CODE   | Token-2022 extension codes of the mint        |

No challenge is necessary. The device can hold several of these descriptors. It keeps them
until the end of the next signing request.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  22   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                    |
| ---- | -------------------------------- |
| 6CA0 | Invalid dynamic token descriptor |

### PROVIDE TRANSACTION CHECK

#### Description

_This command is available on Stax, Flex and Apex P only. On Nano devices, it returns `6D00`.
It provides the result of a transaction security check, or asks the user to opt in to
transaction checks._

| _P1_ | _Action_                                                                                  |
| ---- | ----------------------------------------------------------------------------------------- |
| 00   | Provide a signed transaction check report                                                 |
| 01   | Opt-in request. The payload must not be empty (send one byte `00`)                        |

With `P1 = 00`, the payload is a transaction check TLV in the format of the SDK, checked with
the PKI certificate. `TYPE` must be "transaction", `DOMAIN_HASH` and `ADDITIONAL_DATA` must not
be present, and `ADDRESS` must be 32 to 44 characters long.
Transaction checks must be enabled in the settings. Otherwise the device returns `6808`. The
device keeps the report until the end of the next signing request. At signing time, the report
applies only if `CHAIN_ID` is 900 (mainnet), `TX_HASH` is the SHA-256 of the serialized
transaction, and `ADDRESS` is the base58 public key of the derivation path. Otherwise the device
shows a warning that the check is not available.

With `P1 = 01`, if the user already answered the opt-in, the device returns the
`tx_check_enable` setting at once. If not, the device shows the opt-in screen and returns the
setting after the user answers.

##### Command

| _CLA_ | _INS_ | _P1_    | _P2_                      |   _Lc_   |    _Le_ |
| ----- | :---: | ------: | ------------------------- | :------: | ------: |
| E0    |  23   | 00 / 01 | 00, or [chunk flags](#p2) | variable | 00 / 01 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV payload (`P1 = 00`), or one byte `00` (`P1 = 01`) | variable |

##### Output data

`P1 = 00`: N/A.

`P1 = 01`:

| _Description_                                | _Length_ |
| -------------------------------------------- | :------: |
| tx_check_enable setting (0: disabled, 1: enabled) |    1     |

##### Specific status words

| _SW_ | _Description_                                                        |
| ---- | -------------------------------------------------------------------- |
| 6802 | `P1` is not `00` or `01`, or the opt-in payload is not one byte `00` |
| 6808 | Transaction checks are disabled, or swap context                     |
| 6CB0 | Invalid transaction check descriptor                                 |

### PROVIDE GATING DESCRIPTOR

#### Description

_This command provides a gating descriptor, signed by the CAL. The descriptor targets a program,
and optionally one instruction of this program. It holds a provider message and a URL._

The device keeps the descriptor until the end of the next signing request. A new descriptor
replaces the previous one. The command is refused in swap context.

The device uses the descriptor only when it blind signs a transaction:

- At least one top-level instruction must call the program of the descriptor. If the descriptor
  has a discriminator, the data of this instruction must also start with the discriminator.
- If no instruction matches, the device returns `6D41`, shows no review and signs nothing.
- If an instruction matches, the review shows a screen with the provider message and the URL,
  once every 10 matching reviews.

The device does not use the descriptor for a transaction that it clear signs, or for an
off-chain message.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  2A   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Serialized signed TLV descriptor payload            | variable |

The descriptor uses the gating TLV format of the Ethereum application. All tags except
`DISCRIMINATOR` are mandatory, and the device refuses other tags.

| _Tag_ | _Name_           | _Value_                                                     |
| ----- | ---------------- | ----------------------------------------------------------- |
| 0x01  | STRUCTURE_TYPE   | `0x0D`                                                      |
| 0x02  | VERSION          | `0x01`                                                      |
| 0x22  | PROGRAM_ID       | Program ID, 32 bytes                                        |
| 0x40  | DISCRIMINATOR    | Start of the instruction data, 1 to 32 bytes                |
| 0x82  | INTRO_MESSAGE    | Provider message, 1 to 100 characters                       |
| 0x83  | TINY_URL         | URL of the provider, 1 to 30 characters                     |
| 0x84  | TRANSACTION_TYPE | `0x00` (transaction)                                        |
| 0x15  | DER_SIGNATURE    | Signature of the SHA-256 of all the other fields            |

The signature is checked with the PKI certificate of key usage `0x0F` (gated signing), on the
secp256k1 curve.

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                 |
| ---- | --------------------------------------------- |
| 6808 | Swap context                                  |
| 6819 | The device cannot store the descriptor        |
| 6D40 | Invalid gating descriptor                     |

## Delayed signing

Delayed signing splits a signature into a review step and a signing step. `SIGN SOLANA
MESSAGE PREVIEW` reviews a transaction and stores the fingerprint
`SHA-512(message with its blockhash zeroed)` together with the derivation path. `SIGN SOLANA
MESSAGE DELAYED` then re-sends the message, and the device signs it without a second review
provided the fingerprint, the length and the derivation path all match what was reviewed.
Zeroing the blockhash is what lets the host refresh it between the two steps.

The stored fingerprint is used once. Any APDU other than `SIGN SOLANA MESSAGE DELAYED`
discards it, including GET PUBKEY and GET CHALLENGE. The device then shows the rejection screen.
Delayed signing is not available in swap context.

### SIGN SOLANA MESSAGE PREVIEW

#### Description

_This command reviews a Solana transaction and stores its fingerprint for a later
[SIGN SOLANA MESSAGE DELAYED](#sign-solana-message-delayed). It returns no signature._

The review is the same as for [SIGN SOLANA TRANSACTION](#sign-solana-transaction), with the same
clear signing and blind signing rules and the same descriptors. When the user approves, the
device returns `9000` with no data and shows a "Signing" spinner until SIGN SOLANA MESSAGE
DELAYED.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                                       |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------------------------ | :------: | ---: |
| E0    |  08   |   01 | 00, or [chunk flags](#p2) (+ `08` if ATA) | variable |   00 |

##### Input data

Identical to [SIGN SOLANA TRANSACTION](#sign-solana-transaction).

##### Output data

N/A

##### Specific status words

The status words of [SIGN SOLANA TRANSACTION](#sign-solana-transaction), and:

| _SW_ | _Description_                                 |
| ---- | --------------------------------------------- |
| 6808 | Swap context                                  |
| 6A80 | The device cannot store the fingerprint       |

### SIGN SOLANA MESSAGE DELAYED

#### Description

_This command signs, without a review, a transaction whose fingerprint a previous preview
stored. The transaction must match the previewed one._

Send this command after SIGN SOLANA MESSAGE PREVIEW, or after PROMPT UI DISPLAY in the
[generic clear signing](#generic-clear-signing) flow.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  09   |   01 | 00, or [chunk flags](#p2) | variable |   40 |

##### Input data

Identical to [SIGN SOLANA TRANSACTION](#sign-solana-transaction).

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Signature     |    64    |

##### Specific status words

| _SW_ | _Description_                                           |
| ---- | ------------------------------------------------------- |
| 6808 | Swap context                                            |
| 6A80 | The message header cannot be parsed                     |
| 6F10 | No preview was stored                                   |
| 6F11 | Message fingerprint differs from the previewed one      |
| 6F12 | Message length differs from the previewed one           |
| 6F13 | Derivation path differs from the previewed one          |

## Generic clear signing

Generic clear signing reviews a transaction against signed descriptors the host streams,
rather than against the parsers built into the application. It is an addition to
[SIGN SOLANA TRANSACTION](#sign-solana-transaction), not a replacement: both remain
first-class signing flows and serve different purposes.

The flow runs as a session with three states:

- `IDLE` — no session. Only `SIGN SOLANA MESSAGE GENERIC PREVIEW` is accepted.
- `STREAMING` — the transaction is buffered and descriptors are being received.
- `FINALIZED` — descriptors are validated and merged, awaiting display.

Any error status word abandons the session and returns the device to `IDLE`, discarding the
buffered transaction, every descriptor received and the stored fingerprint.

From the session start until `PROMPT UI DISPLAY` shows the review, the device shows a
"Processing" spinner. If the session ends before the review, a status screen replaces the
spinner:

- An error status word shows "Transaction rejected".
- An APDU outside the session that resets it shows "Transaction cancelled".

These APDUs keep the session: the generic clear signing commands (`0x0A`, `0x0B`, `0x0C`,
`0x24` to `0x29`), GET CHALLENGE (`0x20`), PROVIDE TRUSTED NAME TLV DESCRIPTOR (`0x21`),
PROVIDE DYNAMIC TOKEN DESCRIPTOR (`0x22`), GET PUBKEY (`0x05`, `0x02`) and GET APP
CONFIGURATION (`0x04`, `0x01`). Any other APDU resets the session, including PROVIDE
TRANSACTION CHECK (`0x23`) and PROVIDE GATING DESCRIPTOR (`0x2A`). SIGN SOLANA MESSAGE DELAYED
(`0x09`) also ends the session, because PROMPT UI DISPLAY already stored the fingerprint.

In swap context, the device refuses the commands that open, finalize or display the session
(`0x0A`, `0x0C`, `0x0B`) with `6808`.

The sequence is:

1. `SIGN SOLANA MESSAGE GENERIC PREVIEW` (`0x0A`) buffers the transaction and enters
   `STREAMING`.
2. Descriptors are streamed in any order: the pool descriptors (`0x22`, `0x26`, `0x27`,
   `0x28`, `0x29`), then one `PROVIDE INSTRUCTION INFO` (`0x24`) per distinct
   `(PROGRAM_ID, DISCRIMINATOR)`, each followed by its `PROVIDE INSTRUCTION SUBSTRUCTURE`
   (`0x25`) messages.
3. `FINALIZE GENERIC CLEAR SIGNING` (`0x0C`) checks descriptor completeness, runs the merge
   engine and preformats the review. It enters `FINALIZED` and displays nothing.
4. `PROMPT UI DISPLAY` (`0x0B`) renders the review and returns once the user has approved or
   rejected. On approval the fingerprint is armed.
5. `SIGN SOLANA MESSAGE DELAYED` (`0x09`) signs, as above.

`TOKEN ACCOUNT STATE` and `ALT RESOLUTION` descriptors are bound to a device challenge and
require a fresh [GET CHALLENGE](#get-challenge) immediately before each send. `TRUSTED NAME`
descriptors come from the static CAL and carry no challenge.

All descriptor APDUs carry a serialized signed TLV payload and follow the
[chunking convention](#chunked-payloads) (`P2_MORE` / `P2_EXTEND`). The TLV structures
themselves are defined by the generic clear-signing specification and are not restated here.

### SIGN SOLANA MESSAGE GENERIC PREVIEW

#### Description

_This command buffers a Solana transaction and opens the descriptor stream. It shows a
"Processing" spinner until the review. Sending it again discards whatever the current session
holds and opens a fresh one, so a host that abandons a stream restarts with this single
command._

The device also discards any stored delayed signing fingerprint. It computes the new
fingerprint only when the user approves the review in PROMPT UI DISPLAY.

The device refuses a transaction whose required signers do not include the key the
derivation path yields, exactly as [SIGN SOLANA TRANSACTION](#sign-solana-transaction) does.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  0A   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

Identical to [SIGN SOLANA TRANSACTION](#sign-solana-transaction).

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                                                 |
| ---- | ----------------------------------------------------------------------------- |
| 6808 | Swap context                                                                  |
| 6A80 | The message header cannot be parsed                                           |
| 6A81 | The public key of the derivation path is not a required signer of the message |
| 6A85 | Unsupported message version                                                   |
| 6D20 | The device cannot buffer the transaction                                      |

### PROVIDE INSTRUCTION INFO

#### Description

_This command opens one instruction template, keyed by `(PROGRAM_ID, DISCRIMINATOR)`, and
commits to the SHA-256 of the substructures that must follow it. `DISCRIMINATOR` is at most
8 bytes. Requires `STREAMING`._

The digest covers each substructure framed as `SUBSTRUCT_TYPE` (uint8) then its TLV length
(uint32, big-endian) then its TLV, in arrival order. See
[PROVIDE INSTRUCTION SUBSTRUCTURE](#provide-instruction-substructure).

An empty `OPERATION_TYPE` declares an instruction carrying no user-facing meaning, such as a
bridge tracker or an oracle refresh. It is still walked and still feeds the merge guards with
its writable accounts and its `ACCOUNT_RESET`s, but it never reaches the review. Such a
descriptor must declare no substructure other than `ACCOUNT_RESET`. See
[PROVIDE INSTRUCTION SUBSTRUCTURE](#provide-instruction-substructure).

A descriptor announcing the SHA-256 of the empty byte string declares no substructure at all.
No `PROVIDE INSTRUCTION SUBSTRUCTURE` follows it, so the template is committed by this command
and a later substructure is refused with `6D21`.

Several templates of the same `PROGRAM_ID` may match one instruction, since an empty
`DISCRIMINATOR` matches any instruction data. The longest matching discriminator wins,
whichever order the descriptors arrived in.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  24   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                                       |
| ---- | ------------------------------------------------------------------- |
| 6CC0 | Invalid instruction info descriptor                                 |
| 6D21 | The device cannot store the template, or cannot commit it           |
| 6D22 | No session in `STREAMING`                                           |

### PROVIDE INSTRUCTION SUBSTRUCTURE

#### Description

_This command adds one substructure to the currently open instruction template. The first
payload byte selects its type. The template is committed once the running SHA-256 over the
received substructures reaches the digest `PROVIDE INSTRUCTION INFO` announced, so a
template that never completes is never used. Requires `STREAMING`._

One exchange carries exactly one whole substructure. Each substructure enters the running
SHA-256 framed as

```
SUBSTRUCT_TYPE (uint8) || length of the substructure TLV (uint32, big-endian) || substructure TLV
```

so the digest commits to the type and to where each substructure begins and ends, and not
only to the bytes they concatenate to. The host picks the substructure boundaries with the
APDU sizes it sends, so without the length prefix it could move a trailing optional record
from one substructure onto the next and still reach the announced digest. Chunking one
oversized substructure with `P2_MORE` and `P2_EXTEND` is unaffected, because the payload is
reassembled before it is folded in.

Each substructure TLV also carries its type as a constant `SUBSTRUCT_TYPE` field. The device
refuses the substructure when that field and the payload's first byte disagree.

When the digest completes, every argument path the template carries is read against its own
IDL type pool, and the template is refused when one of them can name no value: a step out of
range of its parent, a path ending on a container, a literal element index under an array
whose count comes from the transaction, or an iterate-all step anywhere but on a display
field. A step that descends into an enum variant is read against the `ENUM_VARIANT`
descriptor the session holds for that variant, down to the same rules, and a variant that
carries no type descriptor names no field at all. The wallet may stream a variant after the
substructures that address it, so the reading runs again at finalize, before the walk. Such
a path is a descriptor the device could only drop mid-walk, where it would be
indistinguishable from a container that stated it holds nothing.

| _Substructure type_ | _Value_ |
| ------------------- | :-----: |
| DISPLAY_FIELD       |   00    |
| VALUE_FLOW_PORT     |   01    |
| HIDE_RULE           |   02    |
| ACCOUNT_RESET       |   03    |

The device removes an instruction with an empty `OPERATION_TYPE` before it builds any screen
and before it applies the hide rules. Such an instruction must declare `ACCOUNT_RESET` and
nothing else:

- A `VALUE_FLOW_PORT` declares value movement, and no screen shows that movement.
- A `DISPLAY_FIELD` has no screen to write to.
- A `HIDE_RULE` has no screen to remove.

If the descriptor declares one of these three, the device refuses the template with `6CD0`
when the substructure stream completes. An `ACCOUNT_RESET` is accepted, because the device
builds the safe-account set before the removal.

An `ACCOUNT_RESET` states what an account holds once the instruction has run, and the claim
binds to the triple `(account, VALUE_KIND, mint)` rather than to the address alone. The
device keys its known-balance map and its safe-account set by that triple, so a claim speaks
only for legs in its own domain: a token account emptied of tokens still holds lamports. A
`VALUE_KIND` that is missing or outside the enum is refused, and so is a reset carrying the
other domain's fields — a `TOKEN` or a `REQUIRE_PRE_BALANCE_ZERO` on a `NATIVE` reset, or a
`REQUIRE_NATIVE_PRE_BALANCE_ZERO` on an `SPL_TOKEN` one. An `SPL_TOKEN` reset whose `TOKEN`
resolves to no mint states no domain, so it establishes nothing and vouches for nothing.

Invalidation runs the other way round and names no domain. The known balance a reset
establishes is dropped as soon as any later instruction lists the account as writable in its
raw account list, whether or not a port declares the movement, and it is dropped in every
domain of that account. Read-only references leave it standing. The one exemption is the
declaring instruction itself, for the account it resets: its reset is applied after its own
writes, so a create still establishes a balance on the account it creates and writes.

A reset carrying `RESET_SCOPE` serves the safe-account set alone. It establishes no known
balance and drops any balance already held for the account, and its `RESET_VALUE` is ignored:
what it vouches for is the scope.

A `RESET_SCOPE` is plain or witnessed:

- A plain scope carries `SCOPE_PROGRAM_ID` (`0x01`) and zero or more `SCOPE_DISCRIMINATOR`
  (`0x02`).
- A witnessed scope carries `SCOPE_PROGRAM_ID` (`0x01`), one `WITNESS_RESET_INDEX` (`0x03`) and
  at least one `WITNESS_CONSUMER` (`0x04`), and no `SCOPE_DISCRIMINATOR`. `WITNESS_RESET_INDEX`
  is the slot of the ledger in the declaring instruction. A `WITNESS_CONSUMER` is the slot of
  the ledger in the consumer (1 byte), followed by a discriminator prefix of 0 to 8 bytes.

The device refuses any other combination with `6CD0`. A witnessed scope admits a consumer only
when its program and a `WITNESS_CONSUMER` prefix match, the address at that slot of the consumer
equals the declared ledger, and no instruction between the two lists the ledger as writable. An
unknown address matches nothing. A writable slot with an unknown address, between the two
instructions, counts as a write to the ledger. A `WITNESS_RESET_INDEX` out of range of the
declaring instruction refuses the transaction at [FINALIZE](#finalize-generic-clear-signing).

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  25   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Substructure type                        |    1     |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                                       |
| ---- | ------------------------------------------------------------------- |
| 6CD0 | Invalid instruction substructure descriptor                         |
| 6D21 | No instruction template is open, or the open one is already committed |
| 6D22 | No session in `STREAMING`                                           |

### PROVIDE ENUM VARIANT

#### Description

_This command provides the display name of one enum variant, keyed by
`(PROGRAM_ID, ENUM_ID, VARIANT_INDEX)`, for the walker to resolve enum leaves.
Requires `STREAMING`._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  26   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                  |
| ---- | ------------------------------ |
| 6CE0 | Invalid enum variant descriptor |
| 6D22 | No session in `STREAMING`      |

### PROVIDE TOKEN ACCOUNT STATE

#### Description

_This command provides the chain-attested state of one SPL or Token-2022 account: its mint,
its owner and its two pre-transaction balances. Bound to a device challenge. Requires
`STREAMING`._

An account holds one balance per domain, and the two do not interact. `PRE_BALANCE` is the
token balance and speaks for the `SPL_TOKEN` domain of the attested mint.
`NATIVE_PRE_BALANCE` is the unsynced wrappable lamport excess and speaks for the `NATIVE`
domain: the lamports above the rent-exempt reserve and, on a wrapped-SOL account, above the
tokens already reported, which is all a native whole-balance leg can move. Both figures are
required.

The mint and the owner are optional, because the address may hold no token state at all: it
may not be created yet, be system-owned, or belong to another program. The chain then has
neither field to report, and the transaction's own `MINT_ASSOC` / `OWNER_ASSOC` bindings
supply them where it creates the account. A state naming no mint vouches for the native
domain alone, because the token domain it would speak for cannot be named.

A `MINT_ASSOC` / `OWNER_ASSOC` binding applies only to the instructions after the one that
declares it. The attested mint and owner apply to every instruction. `FINALIZE` fails when a
binding names a mint or an owner other than the attested one. The attested owner is compared
even when it fails the canonical ATA check that follows.

A state naming no mint must carry a zero `PRE_BALANCE`. Otherwise the device refuses it,
because a token balance with no mint belongs to no domain. `NATIVE_PRE_BALANCE` is not
constrained: the native domain has no mint, and an address holds lamports before it is a token
account, a pre-funded ATA being the ordinary case. A non-zero figure is read as it stands, which
is what makes a `REQUIRE_NATIVE_PRE_BALANCE_ZERO` reset inapplicable on such an account.

The owner binds the account to its owner for the `ACTIVE_WHEN` `IS_SIGNER` predicate only when
the account address is the canonical ATA of that owner:

```
ACCOUNT_ADDRESS == PDA([OWNER, token program, MINT], AssociatedTokenAccountProgram)
```

The device derives the address itself and tries both the SPL Token and the Token-2022 program
id, because this descriptor does not say which one holds the account. An owner sent without a
mint cannot be checked and never binds. A binding that fails the check is dropped without an
error: the other fields stay usable, and the account never satisfies the predicate.

The `IS_SIGNER` and `IS_ANOTHER_SIGNER` hide conditions and the `ACTIVE_WHEN`
`IS_ANOTHER_SIGNER` predicate never read owner bindings. They compare the account with the
device signer key only, because a token account bound to the device signer is not that key.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  27   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                                  |
| ---- | -------------------------------------------------------------- |
| 6CF0 | Invalid token account state descriptor, or challenge mismatch  |
| 6D22 | No session in `STREAMING`                                      |

### PROVIDE ALT RESOLUTION

#### Description

_This command resolves one Address Lookup Table entry to a concrete public key. An
ALT-loaded account with no matching resolution cannot be named, and the transaction is
refused rather than reviewed with an unknown account. Bound to a device challenge. Requires
`STREAMING`._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  28   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                             |
| ---- | --------------------------------------------------------- |
| 6D10 | Invalid ALT resolution descriptor, or challenge mismatch  |
| 6D22 | No session in `STREAMING`                                 |

### PROVIDE TRUSTED NAME

#### Description

_This command binds an address to a human-readable name for the review. `STRUCT_VERSION`
must be 2, `ADDRESS` is a raw 32-byte public key, the source must be `CRYPTO_ASSET_LIST` and
the type must be `SMART_CONTRACT` or `TOKEN`. Requires `STREAMING`._

`CHAIN_ID` must be 900. The name must not be empty and must contain printable ASCII only
(`0x20` to `0x7E`). If `NOT_VALID_AFTER` is present, the descriptor must not be expired. The
descriptor carries no challenge, because CAL assets are static.

This is distinct from [PROVIDE TRUSTED NAME TLV DESCRIPTOR](#provide-trusted-name-tlv-descriptor)
(`0x21`), which serves the token-account-ownership flow and encodes its address differently.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_                      |   _Lc_   | _Le_ |
| ----- | :---: | ---: | ------------------------- | :------: | ---: |
| E0    |  29   |   00 | 00, or [chunk flags](#p2) | variable |   00 |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                    |
| ---- | -------------------------------- |
| 6D30 | Invalid trusted name descriptor  |
| 6D22 | No session in `STREAMING`        |

### FINALIZE GENERIC CLEAR SIGNING

#### Description

_This command closes the descriptor stream. It checks that an `INSTRUCTION_INFO` was
received for every distinct `(PROGRAM_ID, DISCRIMINATOR)` the transaction uses and that each
template's substructures matched its committed hash. It then asserts the account shape of
every instruction whose template carries an `ACCOUNT_SCHEMA`: the account count lies within
`COUNT_MIN` and `COUNT_MAX`, and every slot satisfies its constraint nibble. A template
without the field leaves the account list unconstrained. It finally runs the merge engine and
preformats the review in RAM. It displays nothing. Requires `STREAMING`, and moves the
session to `FINALIZED`._

_The merge engine reads the device's "Full instruction display" setting here. When the
setting is on, the engine skips the collapse and the hide stage, so every instruction the
user can review keeps a screen of its own and each display field names the accounts its own
instruction declares. An instruction declaring no `OPERATION_TYPE` reaches no screen either
way._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ | _Le_ |
| ----- | :---: | ---: | ---- | :--: | ---: |
| E0    |  0C   |   00 | 00   |  00  |   00 |

##### Input data

_None_

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                                        |
| ---- | -------------------------------------------------------------------- |
| 6808 | Swap context                                                         |
| 6D20 | The transaction cannot be walked, merged or rendered                 |
| 6D21 | The descriptors are incomplete for the transaction                   |
| 6D22 | No session in `STREAMING`                                            |

### PROMPT UI DISPLAY

#### Description

_This command renders the review prepared by `FINALIZE GENERIC CLEAR SIGNING` and returns
only once the user has approved or rejected it. On approval the fingerprint is armed for
[SIGN SOLANA MESSAGE DELAYED](#sign-solana-message-delayed). It runs no merge engine of its
own. Requires `FINALIZED`._

The device returns `9000` with no data when the user approves, and `6985` when the user
rejects. It returns `6D21` if the review has no screen to show.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ | _Le_ |
| ----- | :---: | ---: | ---- | :--: | ---: |
| E0    |  0B   |   00 | 00   |  00  |   00 |

##### Input data

_None_

##### Output data

N/A

##### Specific status words

| _SW_ | _Description_                                                 |
| ---- | ------------------------------------------------------------- |
| 6808 | Swap context                                                  |
| 6985 | The user rejected the transaction                             |
| 6A80 | The user approved, but the device cannot store the fingerprint |
| 6D21 | The review has no screen to show, or cannot be built          |
| 6D22 | No session in `FINALIZED`                                     |

## Transport protocol

### General transport description

_Ledger APDU requests and responses are encapsulated using a flexible protocol that can fragment large payloads over different underlying transport mechanisms._

The common transport header is defined as follows:

| _Description_                         | _Length_ |
| ------------------------------------- | :------: |
| Communication channel ID (big endian) |    2     |
| Command tag                           |    1     |
| Packet sequence index (big endian)    |    2     |
| Payload                               |   var    |

The Communication channel ID allows command multiplexing over the same physical link. It is not used for the time being, and should be set to 0101 to avoid compatibility issues with implementations ignoring a leading 00 byte.

The Command tag describes the message content. Use TAG_APDU (0x05) for standard APDU payloads, or TAG_PING (0x02) for a simple link test.

The Packet sequence index describes the current sequence for fragmented payloads. The first fragment index is 0x00.

### APDU Command payload encoding

APDU Command payloads are encoded as follows:

| _Description_            | _Length_ |
| ------------------------ | :------: |
| APDU length (big endian) |    2     |
| APDU CLA                 |    1     |
| APDU INS                 |    1     |
| APDU P1                  |    1     |
| APDU P2                  |    1     |
| APDU data length         |    1     |
| Optional APDU data       |   var    |

APDU payload is encoded according to the APDU case:

| Case Number | _Lc_ | _Le_ | Case description                                        |
| ----------- | ---- | ---- | ------------------------------------------------------- |
| 1           | 0    | 0    | No data in either direction - L is set to 00            |
| 2           | 0    | !0   | Output Data present, no Input Data - L is set to 00     |
| 3           | !0   | 0    | Input Data present, no Output Data - L is set to Lc     |
| 4           | !0   | !0   | Both Input and Output Data are present - L is set to Lc |

#### Deprecation notice

The `APDU data length` field was formerly serialized as a 16-bit unsigned big endian integer. As of version 0.2.0, this has been changed to an 8-bit unsigned integer to improve compatibility with client libraries. In doing so, the following instructions have been deprecated.

- 0x01 - GET_APP_CONFIGURATION (replaced by 0x04)
- 0x02 - GET_PUBKEY (replaced by 0x05)
- 0x03 - SIGN_MESSAGE (replaced by 0x06)

The application still accepts them. They use a 2-byte data length. SIGN_MESSAGE (0x03) also has
no "Number of signers" byte, and puts a 2-byte big endian message length before the message.
Do not use them in new code.

### APDU Response payload encoding

APDU Response payloads are encoded as follows:

| _Description_                      | _Length_ |
| ---------------------------------- | :------: |
| APDU response length (big endian)  |    2     |
| APDU response data and Status Word |   var    |

### USB mapping

Messages are exchanged with the dongle over HID endpoints over interrupt transfers, with each chunk being 64 bytes long. The HID Report ID is ignored.

### BLE mapping

A similar encoding is used over BLE, without the Communication channel ID.

The application acts as a GATT server defining service UUID D973F2E0-B19E-11E2-9E96-0800200C9A66.

When using this service, the client sends requests to the characteristic D973F2E2-B19E-11E2-9E96-0800200C9A66, and gets notified on the characteristic D973F2E1-B19E-11E2-9E96-0800200C9A66 after registering for it.

Requests are encoded using the standard BLE MTU size of 20 bytes.

## Status Words

The following Status Words can be returned for all APDUs. Some Status Words have a more
specific meaning for some commands. The command descriptions list them.

##### Status Words

| _SW_ | _Description_                                                                                                    |
| ---- | ---------------------------------------------------------------------------------------------------------------- |
| 6801 | Internal error: key derivation, signature or encoding failed                                                     |
| 6802 | Invalid parameter (internal check, or invalid `P1` or opt-in payload for PROVIDE TRANSACTION CHECK)              |
| 6808 | Not supported: blind signing is necessary but disabled, `P1 = 00` on a signing command, the command is not available in swap context, or transaction checks are disabled |
| 6813 | APDU reception error                                                                                             |
| 6819 | Not enough memory to store the descriptor                                                                        |
| 6982 | Empty APDU received                                                                                              |
| 6985 | The user rejected the request                                                                                    |
| 6A80 | Invalid data: bad chunk sequence, number of signers other than 1, bad number of derivation indexes, or message header cannot be parsed |
| 6A81 | Invalid header: wrong CLA, signer of the derivation path absent from the message, or invalid off-chain message header |
| 6A82 | Invalid off-chain message text (see [SIGN SOLANA OFF-CHAIN MESSAGE](#sign-solana-off-chain-message))             |
| 6A83 | Invalid size: APDU length mismatch, payload too short, message too large, or memory allocation failure           |
| 6A84 | Invalid derivation path: it does not start with `44'/501'`                                                       |
| 6A85 | Unsupported message version                                                                                      |
| 6D00 | Unknown INS                                                                                                      |
| 6F00 | The review cannot be built (internal error). In swap context, it also carries swap errors (see below)           |
| 6F10 | Delayed signing: no preview was stored                                                                           |
| 6F11 | Delayed signing: message fingerprint differs from the previewed one                                              |
| 6F12 | Delayed signing: message length differs from the previewed one                                                   |
| 6F13 | Delayed signing: derivation path differs from the previewed one                                                  |
| 9000 | Normal ending of the command                                                                                     |

`6A81` is not specific to off-chain messages: SIGN SOLANA TRANSACTION and SIGN SOLANA MESSAGE
GENERIC PREVIEW also return it when the public key of the derivation path is not a required
signer of the transaction. `6A82` is returned for off-chain messages only.

`6808` is the SDK "not supported" code. For a signing command, it usually means that the device
cannot clear sign the content, and that blind signing is disabled in the settings. See
[Clear signing and blind signing](#clear-signing-and-blind-signing).

##### Swap errors

When the Exchange application starts the Solana application to sign a swap, the device returns
errors as `6F00` with 2 bytes of data: a common swap error code from the SDK, then an
application-specific code. The application then returns to the Exchange application.

| _Application code_ | _Description_                                                 |
| :----------------: | ------------------------------------------------------------- |
|        00          | Generic error                                                 |
|        09          | Invalid swap protocol                                         |
|        0B          | Token-2022 transfer must be TransferCheckedWithFee            |
|        0C          | Transfer hook refused                                         |
|        0D          | Trusted name descriptor missing                               |
|        0E          | Destination associated token account validation failed        |
|        0F          | Duplicate amount                                              |
|        10          | Unexpected token context                                      |
|        11          | Message preview not supported                                 |
|        13          | Blind signing refused                                         |
|        17          | Source associated token account validation failed             |
|        18          | Unsupported message version                                   |
|        19          | Invalid message                                               |

##### Descriptor Status Words

Each descriptor command reports its own rejection, so a host can tell which payload the
device refused.

| _SW_ |                  _Description_                   |
| ---- | :----------------------------------------------: |
| 6C00 | Invalid trusted info descriptor                  |
| 6CA0 | Invalid dynamic token descriptor                 |
| 6CB0 | Invalid transaction check descriptor             |
| 6CC0 | Invalid instruction info descriptor              |
| 6CD0 | Invalid instruction substructure descriptor      |
| 6CE0 | Invalid enum variant descriptor                  |
| 6CF0 | Invalid token account state descriptor           |
| 6D10 | Invalid ALT resolution descriptor                |
| 6D30 | Invalid trusted name descriptor                  |
| 6D40 | Invalid gating descriptor                        |
| 6D41 | Gating descriptor matches no instruction         |

##### Generic Clear Signing Status Words

| _SW_ |                        _Description_                         |
| ---- | :----------------------------------------------------------: |
| 6D20 | Transaction could not be walked, merged or rendered          |
| 6D21 | Descriptors are incomplete for the transaction               |
| 6D22 | Command sent in the wrong session state                      |
