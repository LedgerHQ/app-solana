# Solana app for Ledger Wallet

## Overview

This app adds support for Solana to the Ledger Nano X, Nano S Plus, Stax, Flex and Apex P
hardware wallets.

Current features:

- Pubkey queries
- Clear signing of the System, Stake, Vote, SPL Token, Token-2022, Associated Token Account
  and Compute Budget instructions
- Blind signing of other transactions (enabled in the settings)
- Off-chain message signing
- Delayed signing: review a transaction, then sign it later
- Generic clear signing with signed descriptors
- Swap with the Exchange application

The APDU interface is described in [doc/api.md](doc/api.md).

## Prerequisites

### For building the app

* [Install Docker](https://docs.docker.com/get-docker/)
* For Linux hosts, install the Ledger [udev rules](https://github.com/LedgerHQ/udev-rules)
* Pull the Ledger Development Tools image

```sh
$ docker pull ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
```

## Build

Build the app in the container. The BOLOS_SDK variable is used to specify the target SDK, so that you can compile the application for each Ledger device. See [Ledger Application Builder](https://github.com/LedgerHQ/ledger-app-builder?tab=readme-ov-file#compile-your-app-in-the-container) for more details.

```sh
# E.g. for Flex
$ sudo docker run --rm -ti -v "$(realpath .):/app" --user $(id -u $USER):$(id -g $USER) ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
bash$ BOLOS_SDK=$FLEX_SDK make
```

### Clean

Within the running development container:

```sh
bash$ BOLOS_SDK=$FLEX_SDK make clean
```

## Working with the device

See [Ledger Application Builder](https://github.com/LedgerHQ/ledger-app-builder?tab=readme-ov-file#compile-your-app-in-the-container) for more details.

### Load

```bash
$ sudo docker run --rm -ti  -v "$(realpath .):/app" --privileged -v "/dev/bus/usb:/dev/bus/usb" --user $(id -u $USER):$(id -g $USER) ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest
# E.g. for Nano S Plus
bash$ BOLOS_SDK=$NANOSP_SDK make load
```

### Delete

Within the running development container:

```sh
bash$ BOLOS_SDK=$NANOSP_SDK make delete
```

## Test

### Unit

Run C tests:

```sh
bash$ make -C libsol
```

### Ragger

Make sure that you have already built the application for the specific device.

Run Ragger tests:

```sh
# Install Python test suite dependencies
bash$ pip install -r "tests/python/requirements.txt"

# Run test suite for the specific device, e.g. flex
bash$ pytest tests/python/ --tb=short -v --device flex -k ""
```

To regenerate golden snapshots, use the `--golden_run` option.

### Integration

First enable blind signing in the app settings:

```sh
bash$ cargo run --manifest-path tests/Cargo.toml
```
