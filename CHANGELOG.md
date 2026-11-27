# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Use docker lint and remove third party workflows
- Transaction Check uses the SDK Transaction Check feature
- The signature confirmation text gives the risk level and the operation, for example "Accept threat and sign transaction to send SOL?"

### Fixed

- Clear signed transactions show the text of each SPL Memo instruction, and a swap transaction that contains a memo is refused
- In swap context, the application returns to Exchange when it refuses a transaction because the signer is not in the message, the confirmation is skipped, or the summary cannot be finalized
- Generic clear signing shows the amount that a merge moved onto a port, a drained balance included, in each amount field and array element that reads it, and refuses other field types when a merge changed that amount
- Generic clear signing shows the amount that leaves the source account when a merge leaves the input and output ports of one amount with different figures
- In expert mode, a transaction whose seed the screen cannot show whole and unchanged needs blind signing
- Refuse a Token-2022 multisig transfer that has no signer right after the multisig owner

## [1.18.1] - 2026-11-19

### Fixed

- Generic clear signing merges a token-ledger swap only when it reads the ledger that the transaction just wrote (witnessed `RESET_SCOPE`)

## [1.18.0] - 2026-11-16

### Added

- Support for V1 transactions
- Generic clear signing shows a "Processing" spinner while the host streams the descriptors, replaced by "Transaction rejected" on error or "Transaction cancelled" on an unrelated APDU
- Token transfers that create the destination associated token account are clear signed without a trusted name
- Token transfers without trusted name or destination account creation are clear signed, with a warning that the owner of the token account is unknown
- The token transfer destination is clickable and shows the other address: the token account for a wallet, the wallet for a token account
- Gated signing: a CAL-signed gating descriptor (INS 0x2A) adds a "safer way to sign" screen with a QR code to the blind signing of a matching transaction

### Changed

- Clearer display of the transaction fees
- The blind signing warning of a transaction points to safer alternatives (ledger.com/integrated-apps)

### Removed

- Cross-chain swap support

### Fixed

- Stake instructions without sysvar accounts (Stake program v5) are clear signed with the correct authorities, and a custodian that does not sign is no longer displayed
- Generic clear signing no longer refuses token amounts whose decimals come from the instruction data, as in SPL Token and Token-2022 `*Checked` instructions
- The "Signing" spinner is replaced by a rejection screen when the host abandons a delayed signing
- Generic clear signing no longer hides an instruction because its `isSigner` target is a token account bound to the user, such as a stake authority set to that account

## [1.17.1] - 2026-09-30

### Fixed

- In swap context, a refused message preview no longer erases the received descriptors

## [1.17.0] - 2026-09-29

### Added

- Generic clear signing of transactions with descriptors
- Full transaction display mode
- Link Time Optimization and stack protection

### Fixed

- Multiple security fixes from security reviews

## [1.16.0] - 2026-07-09

### Added

- Solana Transaction Checks
- LiFi swap: message hash and Address Lookup Table signing, capped amount

### Changed

- Dynamic allocation for all optional data that the host sends
- Update of the offchain message format v1 to the latest specification
- Expert display mode is disabled in swap context

### Fixed

- Multiple security fixes from security reviews

## [1.15.2] - 2026-08-26

### Changed

- Expert display mode is disabled in swap context
- More warnings on sensitive operations

### Fixed

- Multiple security fixes from security reviews

## [1.15.0] - 2026-04-27

### Added

- Display of space and owner in the create account flow
- Derivation path check in the application, in addition to the OS check

### Changed

- Better fee calculation

### Fixed

- Multiple security fixes from security reviews

## [1.14.0] - 2026-03-12

### Added

- Offchain message signing v1
- Delayed signing: transaction preview, then signature without a second review
- Rich error codes in swap context

### Changed

- Signers must be ordered
- Removal of `THROW` usage

### Removed

- Offchain message format v0, format 2

## [1.13.1] - 2026-01-23

### Changed

- Use of the TLV library from the SDK

### Fixed

- LiFi template identifier

## [1.12.1] - 2025-11-06

### Changed

- The application proposes blind signing instead of a refusal when possible

## [1.12.0] - 2025-10-03

### Added

- Apex P support

### Changed

- Rework of the blind signing flow
- Rework of the staking UI, with display of the intent
- Maximum number of parsed instructions increased from 4 to 6
- Unknown Token-2022 extensions are accepted

## [1.11.1] - 2025-09-16

### Changed

- UI fixes after product review

## [1.11.0] - 2025-08-20

This version is the base of this changelog. Earlier versions are not listed.

### Added

- LiFi swap support

### Changed

- Rework of the UI
- NBGL library on Nano devices
- Standard application main and IO stack from the SDK
