# Foulplay

English | [繁體中文](README.zh-TW.md)

Yet another IPA download and decryption tool — the difference is that it supports FairPlay credential extraction on jailbroken iOS 18 devices. This project is a fork of [ipatool](https://github.com/majd/ipatool), with special thanks to the research behind [fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt); this project would not exist without them.

> Credential extraction has so far only been tested on an iPad11,3 (A12) running iOS 18.6.2. If you are willing to help test it on your own device and report the results, I would really appreciate it!

## Requirements

* macOS or Linux
* An Apple Account
* A jailbroken iOS device

## Installation

Download a binary from [GitHub Releases](https://github.com/Tingruih/foulplay/releases), or build it yourself (requires Xcode with the iPhoneOS SDK, [ldid](https://github.com/ProcursusTeam/ldid), Go 1.26.5 or later, and `CGO_ENABLED=1`).

```bash
make          # build the on-device helpers + CLI into ./foulplay (needs macOS, Xcode, ldid)
make build    # rebuild only the Go CLI (reuses the already-built helpers)
make clean    # remove build artifacts
```

## Usage

```bash
foulplay auth login                     # sign in to your Apple Account
foulplay config                         # configure how to reach the jailbroken device (default root@127.0.0.1:2222)
foulplay retrieve                       # extract the credential from the device and store it in the keychain (only needed once)
foulplay get -b <bundle-id> --purchase  # download and decrypt, producing a ready-to-use IPA
foulplay decrypt app.ipa                # decrypt a local IPA offline, writing app.decrypted.ipa
foulplay clean                          # delete ~/.foulplay and every secret foulplay stored in the keyring
```

## How Credential Extraction Works

```mermaid
flowchart LR
    subgraph S1["① Trigger"]
        direction TB
        T1["Restart fairplayd<br/>(loads the injected helper)"]
        T2["Launch an App Store app<br/>not yet decrypted"]
        T3["fairplayd read()<br/>IC-Info.sidb (1860 B)"]
        T1 --> T2 --> T3
    end

    subgraph S2["② Decryption inside fairplayd"]
        direction TB
        F1["sidb body (1840 B)"]
        F2["uid-layer ciphertext (1840 B)<br/>in the heap chunk after the sidb buffer"]
        F3["masked keybag<br/>= plaintext ⊕ fixed mask M"]
        F1 -- "outer decryption<br/>(hardware-bound)" --> F2
        F2 -- "white-box AES-CBC<br/>KEYBAG_IV, in place" --> F3
    end

    subgraph S3["③ Helper capture"]
        direction TB
        H1["read-hook matches sidb header<br/>→ arms hardware watchpoint"]
        H2["hunt thread polls tightly<br/>grabs it before the buffer is freed"]
        H3["⊕ M to unmask<br/>→ plaintext 'sean' keybag"]
        H1 --> H2 --> H3
    end

    subgraph S4["④ Derive credential"]
        direction TB
        C1["select_license<br/>picks user / key from SINF<br/>extracts 256-byte session"]
        C2["FairPlay kernel driver<br/>selector 21 → 920-byte artifact"]
        C3["core3 → core4 → finish<br/>(static-key-table)"]
        C4[["16-byte credential"]]
        C1 --> C2 --> C3 --> C4
    end

    S1 --> S2 -- "capture" --> S3 --> S4
```

## License

foulplay as a whole is released under the GNU General Public License v3.0 (see `LICENSE`).

It contains code from ipatool, Copyright (c) 2021 Majd Alfhaily, used under the MIT license; that license text is preserved in `LICENSE-ipatool`.
