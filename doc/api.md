# Solana application : Common Technical Specifications

## 1.6.0

- Add support for V1 transaction messages (SIMD-0385)
- Add status word 6A85, returned for an unsupported message version
- Add PROVIDE GATING DESCRIPTOR and its status words 6D40 and 6D41

## 1.5.0

- Add delayed signing (SIGN SOLANA MESSAGE PREVIEW / DELAYED)
- Add generic clear signing: session framing (SIGN SOLANA MESSAGE GENERIC PREVIEW,
  FINALIZE GENERIC CLEAR SIGNING, PROMPT UI DISPLAY) and its descriptor commands
  (PROVIDE INSTRUCTION INFO / INSTRUCTION SUBSTRUCTURE / ENUM VARIANT /
  TOKEN ACCOUNT STATE / ALT RESOLUTION / TRUSTED NAME)
- Add the "Full instruction display" setting, which turns off the merge engine's collapse
  and hide stages. GET APP CONFIGURATION does not report it.

## 1.4.0

- Add support of Trusted Name descriptor (checked by PKI certificate)

## 1.3.1

- Add support for versioned messages

## 1.3.0

- Add SIGN SOLANA OFF-CHAIN MESSAGE
- Add compatibility with the Exchange Application to SWAP, FUND, or SELL SOL tokens

## About

This application describes the APDU messages interface to communicate with the Solana application.

The application covers the following functionalities :

- Retrieve an address given an account number
- Sign Solana transaction
- Sign off-chain message
- Review a transaction and sign it later against its stored fingerprint
- Review a transaction against host-supplied signed descriptors (generic clear signing)

The application interface can be accessed over HID or BLE

## General purpose APDUs

### GET APP CONFIGURATION

#### Description

_This command returns specific application configuration_

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ | _Le_ |
| ----- | :---: | ---: | ---- | :--: | ---: |
| E0    |  04   |   00 | 00   |  00  |   04 |

##### Input data

_None_

##### Output data

| _Description_             | _Length_ |
| ------------------------- | :------: |
| blind_sign setting        |    01    |
| pubkey_display setting    |    01    |
| Application major version |    01    |
| Application minor version |    01    |
| Application patch version |    01    |
| tx_check_opt_in setting   |    01    |
| tx_check_enable setting   |    01    |

### GET PUBKEY

#### Description

_This command returns a Solana pubkey for the given BIP 32 path_

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  05   |   00 | 00   | variable | variable |

##### Input data

| _Description_                                    | _Length_ |
| ------------------------------------------------ | :------: |
| Number of BIP 32 derivations to perform (3 or 4) |    1     |
| First derivation index (big endian)              |    4     |
| ...                                              |    4     |
| Last derivation index (big endian)               |    4     |

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Pubkey        |    32    |

### SIGN SOLANA TRANSACTION

#### Description

_This command signs a Solana Transaction after having the user validate the transaction-specific parameters:_

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  06   |   01 | 00   | variable | variable |

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Number of signers (derivation paths) (always 1)     |    1     |
| Number of BIP 32 derivations to perform (2, 3 or 4) |    1     |
| First derivation index (big endian)                 |    4     |
| ...                                                 |    4     |
| Last derivation index (big endian)                  |    4     |
| Serialized transaction                              | variable |

The serialized transaction is the message without its signatures: a legacy message, a v0 message
(version byte `0x80`) or a V1 message (version byte `0x81`). The application returns `6A85` for any
other version byte.

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Signature     |    64    |

### SIGN SOLANA OFF-CHAIN MESSAGE

#### Description

_This command signs a Solana Off-Chain Message after having the user validate the text of ASCII encoded messages, or hash of UTF-8 encoded messages:_

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  07   |   01 | 00   | variable | variable |

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Number of signers (derivation paths) (always 1)     |    1     |
| Number of BIP 32 derivations to perform (2, 3 or 4) |    1     |
| First derivation index (big endian)                 |    4     |
| ...                                                 |    4     |
| Last derivation index (big endian)                  |    4     |
| Serialized off-chain message                        | variable |

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Signature     |    64    |

### GET CHALLENGE

#### Description

_This command returns a 32-bit challenge generated by the app

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  20   |   00 | 00   | 00       | N/A      |

##### Input data

N/A

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Challenge     |    4     |

### PROVIDE TRUSTED NAME TLV DESCRIPTOR

#### Description

_This command provides a [Solana Trusted Name TLV descriptor](https://ledgerhq.atlassian.net/wiki/spaces/BE/pages/5123145859/Solana+token+account+ownership)

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  21   |   00 | 00   | F7 (max) | variable |

##### Input data

| _Description_                                       | _Length_ |
| --------------------------------------------------- | :------: |
| Serialized signed TLV descriptor payload            | variable |


##### Output data

N/A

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

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  2A   |   00 | 00   | F7 (max) | variable |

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
| 0x40  | DISCRIMINATOR    | Start of the instruction data, 1 to 32 bytes               |
| 0x82  | INTRO_MESSAGE    | Provider message, 1 to 100 characters                       |
| 0x83  | TINY_URL         | URL of the provider, 1 to 30 characters                     |
| 0x84  | TRANSACTION_TYPE | `0x00` (transaction)                                        |
| 0x15  | DER_SIGNATURE    | Signature of the SHA-256 of all the other fields            |

The signature is checked with the PKI certificate of key usage `0x0F` (gated signing), on the
secp256k1 curve.

##### Output data

N/A

## Delayed signing

Delayed signing splits a signature into a review step and a signing step. `SIGN SOLANA
MESSAGE PREVIEW` reviews a transaction and stores the fingerprint
`SHA-512(message with its blockhash zeroed)` together with the derivation path. `SIGN SOLANA
MESSAGE DELAYED` then re-sends the message, and the device signs it without a second review
provided the fingerprint, the length and the derivation path all match what was reviewed.
Zeroing the blockhash is what lets the host refresh it between the two steps.

### SIGN SOLANA MESSAGE PREVIEW

#### Description

_This command reviews a Solana transaction and stores its fingerprint for a later
[SIGN SOLANA MESSAGE DELAYED](#sign-solana-message-delayed). It returns no signature._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  08   |   01 | 00   | variable | variable |

##### Input data

Identical to [SIGN SOLANA TRANSACTION](#sign-solana-transaction).

##### Output data

N/A

### SIGN SOLANA MESSAGE DELAYED

#### Description

_This command signs a transaction whose fingerprint a previous preview stored, showing no
review. The transaction must match the previewed one._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  09   |   01 | 00   | variable | variable |

##### Input data

Identical to [SIGN SOLANA TRANSACTION](#sign-solana-transaction).

##### Output data

| _Description_ | _Length_ |
| ------------- | :------: |
| Signature     |    64    |

##### Specific status words

| _SW_ |                     _Description_                      |
| ---- | :----------------------------------------------------: |
| 6F10 | No preview was stored                                  |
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

`TOKEN ACCOUNT STATE`, `ALT RESOLUTION` and `TRUSTED NAME` descriptors are bound to a device
challenge and require a fresh [GET CHALLENGE](#get-challenge) immediately before each send.

All descriptor APDUs carry a serialized signed TLV payload and follow the existing chunking
convention (`P2_MORE` / `P2_EXTEND`). The TLV structures themselves are defined by the
generic clear-signing specification and are not restated here.

### SIGN SOLANA MESSAGE GENERIC PREVIEW

#### Description

_This command buffers a Solana transaction, stores its fingerprint and opens the descriptor
stream. It shows a "Processing" spinner until the review. Sending it again discards whatever
the current session holds and opens a fresh one, so a host that abandons a stream restarts with
this single command._

The device refuses a transaction whose required signers do not include the key the
derivation path yields, exactly as [SIGN SOLANA TRANSACTION](#sign-solana-transaction) does.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  0A   |   00 | 00   | variable |      N/A |

##### Input data

Identical to [SIGN SOLANA TRANSACTION](#sign-solana-transaction).

##### Output data

N/A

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

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  24   |   00 | 00   | variable |      N/A |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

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

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  25   |   00 | 00   | variable |      N/A |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Substructure type                        |    1     |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

### PROVIDE ENUM VARIANT

#### Description

_This command provides the display name of one enum variant, keyed by
`(PROGRAM_ID, ENUM_ID, VARIANT_INDEX)`, for the walker to resolve enum leaves.
Requires `STREAMING`._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  26   |   00 | 00   | variable |      N/A |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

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
because a token balance with no mint belongs to no domain. `NATIVE_PRE_BALANCE` is not constrained: the
native domain has no mint, and an address holds lamports before it is a token account, a
pre-funded ATA being the ordinary case. A non-zero figure is read as it stands, which is what
makes a `REQUIRE_NATIVE_PRE_BALANCE_ZERO` reset inapplicable on such an account.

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

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  27   |   00 | 00   | variable |      N/A |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

### PROVIDE ALT RESOLUTION

#### Description

_This command resolves one Address Lookup Table entry to a concrete public key. An
ALT-loaded account with no matching resolution cannot be named, and the transaction is
refused rather than reviewed with an unknown account. Bound to a device challenge. Requires
`STREAMING`._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  28   |   00 | 00   | variable |      N/A |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

### PROVIDE TRUSTED NAME

#### Description

_This command binds an address to a human-readable name for the review. `STRUCT_VERSION`
must be 2, `ADDRESS` is a raw 32-byte public key, the source must be `CRYPTO_ASSET_LIST` and
the type must be `SMART_CONTRACT` or `TOKEN`. Requires `STREAMING`._

This is distinct from [PROVIDE TRUSTED NAME TLV DESCRIPTOR](#provide-trusted-name-tlv-descriptor)
(`0x21`), which serves the token-account-ownership flow and encodes its address differently.

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ |   _Lc_   |     _Le_ |
| ----- | :---: | ---: | ---- | :------: | -------: |
| E0    |  29   |   00 | 00   | variable |      N/A |

##### Input data

| _Description_                            | _Length_ |
| ---------------------------------------- | :------: |
| Serialized signed TLV descriptor payload | variable |

##### Output data

N/A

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

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ |     _Le_ |
| ----- | :---: | ---: | ---- | :--: | -------: |
| E0    |  0C   |   00 | 00   |  00  |      N/A |

##### Input data

_None_

##### Output data

N/A

### PROMPT UI DISPLAY

#### Description

_This command renders the review prepared by `FINALIZE GENERIC CLEAR SIGNING` and returns
only once the user has approved or rejected it. On approval the fingerprint is armed for
[SIGN SOLANA MESSAGE DELAYED](#sign-solana-message-delayed). It runs no merge engine of its
own. Requires `FINALIZED`._

##### Command

| _CLA_ | _INS_ | _P1_ | _P2_ | _Lc_ |     _Le_ |
| ----- | :---: | ---: | ---- | :--: | -------: |
| E0    |  0B   |   00 | 00   |  00  |      N/A |

##### Input data

_None_

##### Output data

N/A

## Transport protocol

### General transport description

_Ledger APDUs requests and responses are encapsulated using a flexible protocol allowing to fragment large payloads over different underlying transport mechanisms._

The common transport header is defined as follows:

| _Description_                         | _Length_ |
| ------------------------------------- | :------: |
| Communication channel ID (big endian) |    2     |
| Command tag                           |    1     |
| Packet sequence index (big endian)    |    2     |
| Payload                               |   var    |

The Communication channel ID allows commands multiplexing over the same physical link. It is not used for the time being, and should be set to 0101 to avoid compatibility issues with implementations ignoring a leading 00 byte.

The Command tag describes the message content. Use TAG_APDU (0x05) for standard APDU payloads, or TAG_PING (0x02) for a simple link test.

The Packet sequence index describes the current sequence for fragmented payloads. The first fragment index is 0x00.

### APDU Command payload encoding

APDU Command payloads are encoded as follows :

| _Description_            | _Length_ |
| ------------------------ | :------: |
| APDU length (big endian) |    2     |
| APDU CLA                 |    1     |
| APDU INS                 |    1     |
| APDU P1                  |    1     |
| APDU P2                  |    1     |
| APDU data length         |    1     |
| Optional APDU data       |   var    |

APDU payload is encoded according to the APDU case

| Case Number | _Lc_ | _Le_ | Case description                                        |
| ----------- | ---- | ---- | ------------------------------------------------------- |
| 1           | 0    | 0    | No data in either direction - L is set to 00            |
| 2           | 0    | !0   | Input Data present, no Output Data - L is set to Lc     |
| 3           | !0   | 0    | Output Data present, no Input Data - L is set to Le     |
| 4           | !0   | !0   | Both Input and Output Data are present - L is set to Lc |

#### Deprecation notice

The `ADPU data length` field was formerly serialized as a 16bit unsigned big endian integer. As of version 0.2.0, this has been changed to an 8bit unsigned integer to improve compatibility with client libraries. In doing so, the following instructions have been deprecated.

- 0x01 - GET_APP_CONFIGURATION
- 0x02 - GET_PUBKEY
- 0x03 - SIGN_MESSAGE

### APDU Response payload encoding

APDU Response payloads are encoded as follows :

| _Description_                      | _Length_ |
| ---------------------------------- | :------: |
| APDU response length (big endian)  |    2     |
| APDU response data and Status Word |   var    |

### USB mapping

Messages are exchanged with the dongle over HID endpoints over interrupt transfers, with each chunk being 64 bytes long. The HID Report ID is ignored.

### BLE mapping

A similar encoding is used over BLE, without the Communication channel ID.

The application acts as a GATT server defining service UUID D973F2E0-B19E-11E2-9E96-0800200C9A66

When using this service, the client sends requests to the characteristic D973F2E2-B19E-11E2-9E96-0800200C9A66, and gets notified on the characteristic D973F2E1-B19E-11E2-9E96-0800200C9A66 after registering for it.

Requests are encoded using the standard BLE 20 bytes MTU size

## Status Words

The following standard Status Words are returned for all APDUs - some specific Status Words can be used for specific commands and are mentioned in the command description.

##### Status Words

| _SW_ |                   _Description_                   |
| ---- | :-----------------------------------------------: |
| 6700 |                 Incorrect length                  |
| 6982 | Security status not satisfied (Canceled by user)  |
| 6A80 |                   Invalid data                    |
| 6A81 |         Invalid off-chain message header          |
| 6A82 |         Invalid off-chain message format          |
| 6A85 |            Unsupported message version            |
| 6B00 |           Incorrect parameter P1 or P2            |
| 6Fxx | Technical problem (Internal error, please report) |
| 9000 |           Normal ending of the command            |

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
