# PQ Phase 1 實作筆記：決策、取捨與現況

分支：`feat/pq-xmss-phase1`（從 `dev-upgrade` @ `ef323e32c` 開出）
對應設計文件：[pq-consensus-xmss-stark.md](pq-consensus-xmss-stark.md) §Phase 1
狀態：**程式碼都在 working tree，還沒 commit**（AGENTS.md：只有被要求時才 commit）。

---

## 1. 這次做了什麼

| 項目 | 位置 | 說明 |
| --- | --- | --- |
| XMSS 簽章函式庫 | `crypto/pq/xmss/` | RFC 8391 單樹 XMSS，SHA-256、n=32、w=16，樹高 2–24。KeyGen / Sign / Verify / 序列化 / tree cache |
| PQ keystore | `accounts/pqkeystore/` | 用密碼加密的 JSON key file（沿用 keystore v3 的 scrypt + AES-128-CTR），旁邊放未加密的 `<keyfile>.tree` |
| 防重複簽章的 signer | `consensus/XDPoS/pqsigner/` | `LeafIndex(round, msgType)`、slashing-protection log（fsync、CRC、torn-tail 恢復、compaction）、`RaiseFloor` |
| 持久化 `highestVotedRound` | `core/rawdb`、`engine_v2/{engine,vote}.go` | 投票前先把 round 寫進 chain DB，重啟時讀回（修掉重啟後從 0 開始的 bug） |
| 節點接線 | `eth/pqsigner.go`、`eth/backend.go`、`eth/ethconfig` | 啟動時載入 key、開 protection log；`StartStaking` 時 `AuthorizePQ`。**共識不會用它簽任何東西** |
| CLI | `cmd/XDC/pqkeycmd.go`、`cmd/utils/flags.go` | `XDC pqkey new|inspect`、`--pq.keystore`、`--pq.password` |

共識行為唯一的改變是 `highestVotedRound` 的持久化，其他都還沒啟用（要等 Phase 3 的 fork）。

### 實測數字（這台 Mac，8 核）

| 項目 | 數值 |
| --- | --- |
| Sign | 0.14 ms（xmss 層；pqsigner 簽完會再自我驗證一次，+0.16 ms） |
| Verify | 0.16 ms → 每 round 驗 108 票約 17 ms，不到一個 core 的 1% |
| KeyGen 樹高 10 / 20 | 73 ms / **68 s**（8 核平行），RSS 99 MB |
| Tree cache（樹高 20） | 64 MB |
| 簽章大小（樹高 20） | 2,820 B（設計文件估 leanSig ~3.1 KB） |
| 公鑰 | 65 B |

設計文件估的 verify 是 0.1–2 ms，實測落在低端。不過 SHA-256 在 Apple Silicon 有硬體指令，在沒有 SHA extension 的 x86 伺服器上會慢一些，**要在實際 masternode 機器上再量一次**。

---

## 2. 決策與取捨

標 ★ 的是你出門前已經選好的，其餘是我替你決定的。

### ★ D1. 範圍：Phase 1 完整版

做了 crypto + keystore + flag + slashing protection + `highestVotedRound`。

- 優點：運營方可以先產生 key、跑節點驗證載入流程；Phase 3 只需要接上簽章呼叫。
- 缺點：比較大，一個 PR 不好 review。**建議拆成兩個 PR**（見 §4）。

### ★ D2. Hash：純 Go、SHA-256

- 優點：零新依賴（go.mod 沒變）、標準函式庫的 SHA-256 經過大量審核、在 ARM 和新的 x86 上有硬體加速。
- 缺點：**和 leanSig（Poseidon2）不相容，也不能直接進 STARK 聚合**。Phase 4 的 epoch STARK 如果要用，必須換 hash，那時所有 masternode 要重新產生並重新註冊 key。
- 緩衝：hash 全部集中在 `crypto/pq/xmss/hash.go`；key file 有 `scheme` 欄位（`xmss-sha2-256-w16`），之後加 Poseidon2 就是新的 scheme 名稱，舊檔案會被明確拒絕，不會混用。

### ★ D3. Base branch：`dev-upgrade`

分支名 `feat/pq-xmss-phase1`。

### D4. 照 RFC 8391 的演算法，但用自己的編碼

WOTS+ chain、L-tree、RAND_HASH、ADRS 都照 RFC 8391；WOTS secret 用 NIST SP 800-208 的 PRF_keygen 推導。公鑰、簽章、私鑰的 byte 編碼是自己定的（不含 RFC 的 OID）。

- 優點：演算法是公開審核過的設計，不是自創密碼學；之後可以拿 RFC reference 實作（xmss-reference）交叉驗證。
- 缺點：**還沒跑過任何外部 test vector**。目前只有：所有 leaf 的 sign/verify、逐 byte 竄改測試、golden root（只能防止我們自己不小心改壞，不能證明和 RFC 一致）。
- 待辦：用 xmss-reference 產生 XMSS-SHA2_10_256 的 vector 來比對 root 和簽章。要先確認 reference 的 WOTS secret 推導方式和這裡是否一致；不一致的話，比對時直接餵相同的 WOTS secret。

### D5. 參數 n=32、w=16

- 優點：RFC 標準參數；簽章 2.8 KB；128-bit 後量子安全（Grover 之後）。
- 缺點：w=16 比 w=4 簽章小，但 sign/verify 的 hash 次數比較多。現在的速度已經夠快，不需要再調。

### D6. 預設樹高 20（`--height` 可改）

一個 round 用 3 個 leaf（seal / vote / timeout），2²⁰ 個 leaf ≈ 349,525 個 round ≈ **8 天**（2 秒一個 round）。

| 樹高 | 可用時間 | KeyGen（8 核） | Tree cache / RAM |
| --- | --- | --- | --- |
| 20 | ~8 天 | 68 s | 64 MB |
| 22 | ~32 天 | ~4.5 分（估） | 256 MB |
| 24 | ~129 天 | ~18 分（估） | 1 GB |

- 選 20 的理由：和設計文件一致，keygen 一分鐘、記憶體可接受。
- 缺點：**每 8 天要換一次 key**，Phase 2 的 `rotatePQKey` 必須自動化，否則運營負擔太重。如果 Phase 2 來不及自動輪替，改預設成 22 是合理的折衷。
- 長期：用 BDS traversal（只存 O(h) 個節點）就能用很高的樹而不吃記憶體，但 keygen 時間還是 2^h，所以真正的解法是自動輪替或 hypertree（XMSS^MT）。

### D7. 整棵樹放記憶體，未加密的 tree cache 放在 key file 旁邊

- 優點：簽章 O(h) 查表，最簡單也最快；重啟時讀 64 MB 檔案，不用花一分鐘重算。樹的節點本來就會透過 auth path 公開，不加密沒有安全問題。
- 缺點：64 MB RAM + 64 MB 檔案。cache 壞掉或被竄改的話，會產生無效簽章（不會洩漏 key）。所以 signer 每次簽完都自己驗一次（+0.16 ms），驗不過就拒絕送出；cache 讀取失敗會自動重算並驗 root。

### D8. Leaf 使用狀態不放在 key file，放在 data dir 的 protection log

Log 路徑：`<datadir>/XDC/pqsigner/pq-protection-<pubkey hash>.log`

- 優點：key file 是靜態的，可以備份，不會因為「還原舊的 key file」就把 leaf 計數倒退（狀態根本不在 key file 裡）。log 用公鑰命名，換 key 會自動開新 log，舊 log 留著。
- 缺點：**log 不見了就是唯一會重用 leaf 的情況**（例如：key file 複製到新機器但沒帶 log、重灌）。開新 log 時會打一個很大的 `WARN`。
- 緩衝：有 `RaiseFloor(leaf)` API。**Phase 3 啟用時，engine 啟動要用「鏈上看到的最新 round」呼叫它**，這樣就算 log 不見，也不會簽已經可能簽過的 round。這個要記在 Phase 3 的 checklist。

### D9. 同一個 leaf、同一個訊息可以重簽

XMSS 簽章是 deterministic 的（r = PRF(SK_PRF, idx)），同 leaf 同訊息會得到 byte-identical 的簽章，不洩漏任何新資訊。

- 優點：`sendTimeout` 每次倒數都會重簽（timeout.go:327），重送時會拿到相同的簽章，不會被擋，也不需要另外 cache 簽章。
- 缺點：沒有。前提是簽章維持 deterministic，這點已經寫在 package 文件裡，也有測試保護。

### D10. Protection log 的格式：append-only + 每筆 fsync + CRC + window + compaction

- 每筆 45 bytes（type、leaf、訊息 digest、CRC32）。**先 fsync，才簽章、才回傳**。
- 尾巴不完整的那筆（crash 在寫入途中）直接丟掉，這是安全的：沒 fsync 就代表簽章從來沒送出去。中間的記錄 CRC 不對就拒絕啟動（不默默跳過）。
- 只保留最高 leaf 往下 30,000 個 leaf（10,000 round，約 5.5 小時）的記錄，更舊的一律拒簽；記錄數到 4 倍 window 就原子重寫（tmp + fsync + rename + fsync 目錄）。
- 優點：簡單、crash-safe、檔案大小有上限（< 2 MB）、不依賴 leveldb 的 sync 行為。
- 缺點：每個新 leaf 一次 fsync，每 round 最多 3 次。SSD 上是毫秒級，可以接受；如果是網路磁碟可能會拖慢投票，要在 devnet 量。

### D11. Leaf 綁定 round，verifier 必須檢查 leaf

`leaf = (round − activationRound) × 3 + msgType`。`pqsigner.Verify` 除了驗簽章，也要求簽章裡的 leaf 等於這個 round 應該用的 leaf。

- 優點：重用 leaf 就等於在同一個 round 對同一種訊息簽兩次，也就是 equivocation，可以被偵測和懲罰。
- 缺點：`activationRound` 要從 Phase 2 的 registry 取得，現在由呼叫端傳入。

### D12. Domain separation

實際簽的是 `"XDPoS-PQ-consensus/v1" || msgType || 32-byte hash`，避免共識簽章和之後的註冊 proof-of-possession 互相挪用。

- 缺點：沒有放 chain ID。這不是遺漏：**同一把 key 用在兩條鏈上（例如 Apothem 和 mainnet）一樣會重用 leaf**，domain tag 救不了，只能靠運營規則「一條鏈一把 key」，已經寫在 CLI 說明裡。

### D13. Keystore 格式：自訂 JSON，沿用 v3 的加密

- 優點：加密部分完全重用 `keystore.EncryptDataV3/DecryptDataV3`，沒有新的密碼學程式碼；檔案權限 0600、原子寫入、拒絕覆蓋已存在的檔案（覆蓋一把 stateful key 很危險）。
- 缺點：**不是 EIP-8310 格式**。我手上沒有可以確認的 EIP-8310 完整規格，與其猜一個半套的格式，不如先用明確標版本的自訂格式（`version: 1`），之後再做轉換。

### D14. 密碼用獨立的 `--pq.password` 檔案；config 只存路徑

- 優點：`dumpconfig` 不會把密碼印出來；和 ECDSA 的 `--password` 分開，不會混用。
- 缺點：多一個 flag。

### D15. 啟動時就載入 key（fail fast），但共識不使用

`eth.New` 一開始（在開 chain DB 之前）就載入，失敗就讓節點起不來；`StartStaking` 時才 `AuthorizePQ` 給 engine。

- 優點：運營方現在就能驗證 key、密碼、tree cache、log 目錄都沒問題，Phase 3 上線那天不會才發現。
- 缺點：設定了 `--pq.keystore` 的節點會多用約 64 MB RAM，啟動多讀一個 64 MB 檔案。

### D16. `highestVotedRound` 寫進 chain DB，而且在簽章之前寫

- 優點：修掉重啟後從 0 開始、可能在同一個 round 投第二次票的 bug。先寫再簽，所以 crash 的最壞情況是「這個 round 不投」（安全），而不是「投兩次」。
- 缺點：
  1. leveldb 的 `Put` 沒有 fsync：process crash 沒問題（已在 OS buffer），但**斷電**可能丟掉最後一筆。PQ 上線後真正的保證是 D10 的 protection log（有 fsync），這裡只是 ECDSA 時期的改善。
  2. 如果用 `debug_setHead` 之類的工具把鏈退回比較早的 round，節點要等 round 超過記錄值才會再投票。這樣是安全的，但會短暫影響 liveness。
  3. **這是唯一改變現有共識行為的部分**，所以建議獨立成一個 PR 先合（設計文件也是這樣建議）。

---

## 3. 驗證狀態

- 新的 package 都有單元測試：xmss（所有 leaf、竄改、序列化、tree cache、checksum、golden root）、pqkeystore（存讀、錯誤密碼、cache 遺失或損毀）、pqsigner（leaf 公式、重用拒絕、重啟、floor、torn tail、損毀、compaction）、eth loader、engine_v2 重啟測試。
- `gofmt` / `goimports`、`make generate`（重新產生了 `eth/ethconfig/gen_config.go`）、`make all`、`make tidy` 都通過，go.mod 沒變。
- `make test` 全部通過（136 個 package ok，0 個 FAIL）。新的三個 package 也用 `-race` 跑過，通過。
- 用 CLI 實際產生過樹高 6 和 20 的 key。

## 4. 建議的 PR 拆法

1. `fix(consensus,core/rawdb): persist the highest voted round across restarts`
   只含 `core/rawdb` 兩個檔案、`engine_v2/vote.go`、`engine.go` 的讀回部分，以及 `highest_voted_round_test.go`。
2. `feat(crypto,accounts,consensus,eth,cmd): add xmss consensus keys and slashing protection`
   其餘全部。

## 5. 還沒做的事（依重要性排序）

1. **外部 test vector**：和 RFC 8391 reference 交叉驗證（D4）。
2. **在 x86 masternode 等級的機器上跑 benchmark**（D2、D10 的 fsync）。
3. Phase 3 啟動時用鏈上 round 呼叫 `RaiseFloor`（D8）。
4. 決定預設樹高 20 還是 22，取決於 Phase 2 能不能自動輪替（D6）。
5. EIP-8310 格式轉換（D13）。
6. 如果 Phase 4 要 STARK：Poseidon2 scheme（D2）。
7. 完整的 `make race-test-full`（CI 的 race job）還沒在本機跑，目前只對新的 package 跑過 `-race`。

## 6. 試用方式

```sh
XDC pqkey new --height 20 --address <masternode> --pq.password pw.txt ./pq/key.json
XDC pqkey inspect ./pq/key.json
XDC ... --pq.keystore ./pq/key.json --pq.password pw.txt
# 啟動 log 會出現：Loaded post-quantum consensus key (inactive until the PQ fork)
```
