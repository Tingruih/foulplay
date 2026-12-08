# Foulplay

重複的 ipa 下載與解密專案，但不一樣的地方是支援 ios 18 jailbroken device 的 fairplay credential 提取，本專案為 [ipatool](https://github.com/majd/ipatool) 的分支，並且特別感謝 [fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt) 的研究，沒有他們此專案不會存在

> 目前 credential 提取只在 iPad11,3(A12), iOS 18.6.2 測試過；如果你願意在自己的裝置上協助測試並回報結果，我會非常感謝！

## 裝置要求

* macOS 或 Linux
* Apple 帳號
* 已越獄的 ios 裝置

## 安裝

前往 [GitHub Releases](https://github.com/Tingruih/foulplay/releases) 下載或是自己編譯（需要 Xcode（含 iPhoneOS SDK）、[ldid](https://github.com/ProcursusTeam/ldid)、Go 1.26.5 以上，並且 `CGO_ENABLED=1`）

```bash
make          # 編裝置端 helper + CLI，產出 ./foulplay（需 macOS、Xcode、ldid）
make build    # 只重編 Go CLI（沿用已編好的 helper）
make clean    # 清除編譯產物
```

## 使用方式

```bash
foulplay auth login                     # 登入 Apple 帳號
foulplay config                         # 設定越獄裝置的連線方式（預設 root@127.0.0.1:2222）
foulplay retrieve                       # 從越獄裝置提取 credential，存進 keychain（只需一次）
foulplay get -b <bundle-id> --purchase  # 下載並解密，產出可直接使用的 IPA
foulplay decrypt app.ipa                # 離線解密本機的 IPA，輸出 app.decrypted.ipa
foulplay clean                          # 刪除 ~/.foulplay 與 keyring 中 foulplay 存的所有機密資訊
```

## Credential 提取原理

```mermaid
flowchart LR
    subgraph S1["① 觸發"]
        direction TB
        T1["重啟 fairplayd<br/>（載入注入的 helper）"]
        T2["執行一個尚未解過的<br/>App Store app"]
        T3["fairplayd read()<br/>IC-Info.sidb（1860 B）"]
        T1 --> T2 --> T3
    end

    subgraph S2["② fairplayd 內部解密"]
        direction TB
        F1["sidb body（1840 B）"]
        F2["uid-layer 密文（1840 B）<br/>放在 sidb buffer 後的 heap chunk"]
        F3["masked keybag<br/>= 明文 ⊕ 固定遮罩 M"]
        F1 -- "外層解密<br/>（硬體綁定）" --> F2
        F2 -- "白箱 AES-CBC<br/>KEYBAG_IV，就地改寫" --> F3
    end

    subgraph S3["③ helper 擷取"]
        direction TB
        H1["read-hook 比對 sidb header<br/>→ arm 硬體 watchpoint"]
        H2["hunt thread 緊密輪詢<br/>在 buffer 被 free 前搶下"]
        H3["⊕ M 去遮罩<br/>→ 明文 'sean' keybag"]
        H1 --> H2 --> H3
    end

    subgraph S4["④ 導出 credential"]
        direction TB
        C1["select_license<br/>依 SINF 的 user / key<br/>取出 256-byte session"]
        C2["FairPlay kernel driver<br/>selector 21 → 920-byte artifact"]
        C3["core3 → core4 → finish<br/>（static-key-table）"]
        C4[["16-byte credential"]]
        C1 --> C2 --> C3 --> C4
    end

    S1 --> S2 -- "搶拍" --> S3 --> S4
```

## License

foulplay 整體以 GNU General Public License v3.0 發佈（見 `LICENSE`）。

本專案包含 ipatool 的程式碼（Copyright (c) 2021 Majd Alfhaily），依 MIT 授權使用，其授權全文保留在 `LICENSE-ipatool`。
