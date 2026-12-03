# foulplay

`foulplay` is a command line tool for macOS and Linux that searches the App Store,
downloads `.ipa` packages, and (in upcoming releases) decrypts FairPlay-protected
apps offline using a credential extracted once from a jailbroken device.

It is a fork of [ipatool](https://github.com/majd/ipatool).

## Requirements

- macOS or Linux (arm64 or amd64).
- An Apple Account already configured to use the App Store.

## Installation

Download a binary for your platform from the GitHub releases of this repository.

## Usage

```text
$ foulplay --help
Download App Store apps and decrypt FairPlay offline

Usage:
  foulplay [command]

Available Commands:
  auth          Authenticate with the App Store
  completion    Generate the autocompletion script for the specified shell
  download      Download iOS, iPadOS, tvOS, watchOS, visionOS, and macOS app packages from the App Store
  help          Help about any command
  list-versions List the available versions of an App Store app
  purchase      Obtain a license for the app from the App Store
  search        Search for iOS, iPadOS, tvOS, watchOS, visionOS, and macOS apps available on the App Store

Flags:
      --format format                sets output format for command; can be 'text', 'json' (default text)
  -h, --help                         help for foulplay
      --keychain-passphrase string   passphrase for unlocking keychain
      --non-interactive              run in non-interactive session
      --verbose                      enables verbose logs
  -v, --version                      version for foulplay

Use "foulplay [command] --help" for more information about a command.
```

The tool runs in interactive mode by default. Use `--non-interactive` in automated environments.

All files foulplay persists live under `~/.foulplay/`. Secrets (account token, FairPlay
credentials) are stored in the system keychain when one is available (macOS Keychain,
Linux Secret Service), otherwise in an encrypted file under `~/.foulplay/state/`.
The Apple Account password is never stored.

## Compiling

```shell
$ go build -o foulplay
```

macOS builds need `CGO_ENABLED=1` for the Keychain backend.

Unit tests:

```shell
$ go generate ./...
$ go test -v ./...
```

## License

foulplay as a whole is released under the GNU General Public License v3.0 (see `LICENSE`).

It contains code from ipatool, Copyright (c) 2021 Majd Alfhaily, used under the MIT license;
that license text is preserved in `LICENSE-ipatool`.
