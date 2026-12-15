# XDPoS 2.0 共識層後量子簽章：XMSS + STARK 聚合設計與實作計畫

- 狀態：草稿（Draft），待 Phase 0 benchmark 驗證
- 關聯：#3156 第 3 點（validator 簽章的 PQ 啟用計畫）
- 範圍：只涵蓋 **共識簽章**（block seal、Vote、Timeout、QC/TC）與 masternode PQ 公鑰註冊。錢包與交易簽章（#3156 第 1 點）不在本文範圍，但 §5.5 會說明兩者的相依關係。

---

## 0. TL;DR

1. **簽章方案**：masternode 改用 leanSig（generalized XMSS，hash-based，有狀態）。量子電腦對它只有 Grover 的平方加速，128-bit 參數仍然安全。
2. **不建議逐 block 做 STARK 聚合。** XDPoS 一個 QC 只需要 73 個簽章（108 × 0.667）。73 × 3.1 KB ≈ 227 KB，而目前公開的 leanMultisig 聚合證明是 146–374 KiB，**證明的大小跟原始簽章差不多**，還要在 2 秒的 round 裡多花 proving 時間。STARK 的壓縮效果要到上千個簽章才明顯，這是 Ethereum 的規模，不是 XDPoS 的。
3. **建議架構**：
   - **即時共識**：直接使用原始 XMSS 簽章，但**從 header 拆出去放到 sidecar**。header 裡只留 signer bitmap 和簽章的 commitment。
   - **歷史資料**：每個 epoch（900 個 block、約 66,600 個簽章）事後產生一個 STARK 證明。證明上鏈之後，就可以刪除超過 K 個 epoch 的原始簽章。
4. **Block size**：如果直接把 PQ 簽章塞進 header，每個 block 會多出約 **226 KB**（每年 3.6 TB，現在約 88 GB）。採用 sidecar + epoch STARK + 修剪的話，長期保存的部分約 **每 block 1 KB**（每年 15–17 GB），**反而比現在小**。
5. **CPU / Memory / 頻寬**：
   - 即時驗證的 CPU 增加不多（每秒幾十到一百多毫秒）。
   - **網路是最大的問題**：vote 現在是 full flooding，改成 PQ 簽章後每個節點的流入流量會從約 1 Mbps 增加到 **15–35 Mbps**。必須改成 announce/fetch。
   - 用原始簽章同步歷史 block 時，簽章驗證最慢會慢 20–40 倍。這要靠 epoch 證明解決。
   - Prover 只需要少數節點運行，每個 epoch 約 1–3 分鐘的多核心 CPU。
6. **最大的營運風險**是 XMSS 的 leaf 重複使用（主備節點共用 key、重啟、timeout 重送）。這必須在協議層和 client 層同時防範（§4.3、§5.4）。

> 本文的數字分成兩類：**[實測]** 來自 mainnet 或程式碼，**[文獻]** 來自 leanSig / leanMultisig 公開資料，**[估]** 是推算值，必須在 Phase 0 的 benchmark 中驗證。

---

## 1. 現況

### 1.1 參數 [實測]

| 項目 | 值 | 來源 |
|---|---|---|
| MaxMasternodes | 108 | `params/config_networks.go` MainnetV2Configs |
| CertThreshold | 0.667 → QC/TC 需要 ceil(108 × 0.667) = **73** 個簽章 | 同上；`engine_v2/vote.go:88` |
| MinePeriod | 2 秒 | 同上 |
| Epoch / Gap | 900 / 450 | 同上 |
| 每年 block 數 | 31,536,000 / 2 ≈ **15.77M** | 推算 |
| P2P MaxPeers 預設 | 50 | `node/defaults.go:71` |

### 1.2 簽章在哪裡、多大 [實測]

mainnet block #110,160,874：block size 22,589 B，83 筆交易，**header extra 4,955 B**，`Validator` 65 B。

extra 的內容是 `ExtraFields_v2{Round, QuorumCert{BlockInfo, Signatures[], GapNumber}}`（`core/types/consensus_v2.go:163`）。4,955 B 裡大約 4,890 B 是 73 個 × 67 B 的 ECDSA 簽章（含 RLP 前綴）。

| 位置 | 簽章 | 大小 |
|---|---|---|
| `header.Validator` | proposer 的 seal | 65 B |
| `header.Extra` 裡的 QC | 73 個 vote 簽章 | 約 4.9 KB |
| Vote / Timeout 訊息 | 1 個 | 65 B（訊息總長約 150 B） |
| SyncInfo 訊息 | QC + TC，共 146 個 | 約 10 KB |

這個 block 裡約有 22% 是共識簽章。空 block 的 header 約 5.6 KB，幾乎全是簽章。

### 1.3 驗證流程 [實測]

所有驗證都是 `crypto.Ecrecover` → 推算出地址 → 和 masternode 名單比對：

- `engine_v2/utils.go:55` `ecrecover()`：block seal
- `engine_v2/utils.go:103` `RecoverUniqueSigners()`：QC/TC
- `engine_v2/utils.go:236` `verifyMsgSignature()`：Vote/Timeout
- `engine_v2/utils.go:168` `signSignature()`：簽章入口

**PQ 簽章無法從簽章還原出公鑰**，所以以上每個地方都要改成「先知道 signer，查出它的公鑰，再驗證」。訊息裡必須明確帶上 signer。

### 1.4 網路傳播 [實測]

`eth/handler.go:616` `BroadcastVote`：把 vote 送給**所有**還不知道這則 vote 的 peer（Timeout 和 SyncInfo 也一樣）。這是 full flooding。每個節點收到同一則 vote 的重複次數 D，大約是 peer 數的一半到全部。本文估算時取 **D = 10–25**。

### 1.5 跟 PQ 有關的既有缺陷

- `highestVotedRound` 只存在記憶體裡，重啟後會被重設成 0（`engine.go:165`）。投票規則只靠它擋重複投票（`vote.go:224`）。
- 每次 countdown 觸發，`sendTimeout` 都會**重新簽一次**（`timeout.go:327`）。而且 `GapNumber` 是從 current header 現算的，同一個 round 裡算出的值可能不一樣。

用 ECDSA 時，這兩點只會造成 equivocation。換成 XMSS 之後，會直接造成 **leaf 重複使用**（見 §4.3）。

---

## 2. 為什麼選 XMSS（leanSig），以及 STARK 該用在哪裡

### 2.1 方案比較

| | ECDSA（現況） | leanSig（XMSS） | Falcon-512 | ML-DSA-44 |
|---|---|---|---|---|
| 抗量子 | ✗ | ✓（只依賴 hash） | ✓（lattice） | ✓（lattice） |
| 簽章 | 65 B | **約 3.1 KB** [文獻] | 約 666 B | 2,420 B |
| 公鑰 | 33/64 B | 數十 B [文獻] | 897 B | 1,312 B |
| 有狀態 | 否 | **是**（leaf 只能用一次） | 否 | 否 |
| 可以 STARK 聚合 | – | ✓（leanMultisig） | 困難 | 困難 |
| 安全假設 | 離散對數 | hash（Poseidon 系列） | NTRU lattice | Module-LWE |
| Ethereum 的定位 | – | CL 主方案 | EL precompile | EL precompile |

選 XMSS 的理由：安全假設最保守，也跟 Ethereum CL 的方向一致，可以共用研究、實作和稽核成果。代價是簽章大、有狀態。如果 Phase 0 的結論是頻寬或 CPU 無法接受，Falcon 是備案：QC 只有約 49 KB，但沒有聚合路徑，而且簽章實作有 constant-time 的風險。

### 2.2 逐 block STARK 聚合對 XDPoS 不划算

| | 73 個 XMSS 原始簽章 | 73 個簽章的 STARK 證明 |
|---|---|---|
| 大小 | 約 227 KB | **約 100–250 KiB** [估]。1,400 個簽章時是 146–374 KiB [文獻]，FRI/WHIR 的證明大小大致和 trace 大小的 log² 成正比，簽章數少時縮不了多少 |
| 產生時間 | 0 | proving 速度約 650–2,000 sigs/s [文獻] → 37–112 ms，加上固定開銷，**而且落在 2 秒 round 的關鍵路徑上** |
| 驗證 | 73 次 XMSS 驗證 | 1 次證明驗證，約 5 ms [文獻] |

大小沒有省到，延遲反而增加。結論：**即時共識不做聚合**。

### 2.3 STARK 真正有價值的地方：epoch 層級的歷史壓縮

一個 epoch = 900 個 block × (73 + 1) ≈ **66,600 個簽章 ≈ 207 MB**。壓成一個遞迴證明大約 **200–400 KiB** [估，依 ethresear.ch 上 merge proof 218–248 KiB 推算]，壓縮比約 500 倍。而且證明是在事後產生，不在關鍵路徑上。

---

## 3. 架構總覽

```
                ┌──────────────── 即時共識（關鍵路徑） ────────────────┐
  masternode ──► Vote{BlockInfo, Gap, Signer, XMSSSig[, ECDSASig]}
                 │  announce(hash) → peers fetch（不再 flooding）
  proposer   ──► Block = Header（小，含 QC bitmap + sigsRoot）
                       + QCSidecar{73 × XMSSSig, SealSig}  ← 另外傳送
                └──────────────────────────────────────────────────┘
                ┌──────────────── 歷史壓縮（離線，非關鍵路徑） ────────┐
  prover 節點 ──► 等 epoch E 被 commit 後 → STARK(E) 證明涵蓋 66,600 個簽章
  epoch E+2 的某個 block 帶上 EpochProof(E)，全節點驗證約 10 ms
  所有節點 ──► 刪除超過 K 個 epoch、且已有 EpochProof 的 sidecar
                └──────────────────────────────────────────────────┘
```

---

## 4. 詳細設計

### 4.1 Header 和 sidecar 格式（fork 之後）

**新的 `ExtraFields_v3`：**

```go
type QuorumCertV3 struct {
    ProposedBlockInfo *BlockInfo
    GapNumber         uint64
    SignerBitmap      []byte      // 依 epoch masternode 名單排序的 bitmap，108 bits = 14 B
    SigsRoot          common.Hash // QC 簽章列表的 commitment（Keccak 或 Merkle root）
}
type ExtraFields_v3 struct {
    Round      Round
    QuorumCert *QuorumCertV3
}
```

**`header.Validator`** 改放 seal 簽章的 hash（32 B）。完整的 seal 簽章放在 sidecar。seal 是對 `sigHash`（不包含 Validator 欄位）簽的，所以不會有循環依賴。

**Sidecar（新的 p2p 物件，獨立儲存）：**

```go
type ConsensusSidecar struct {
    BlockHash  common.Hash
    QCSigs     []PQSignature   // 依 bitmap 順序
    SealSig    PQSignature
    // P1 混合期才有：
    QCSigsECDSA  []Signature
    SealSigECDSA Signature
}
```

**為什麼要拆出去：** header hash 一定要能在刪掉簽章之後重新計算，鏈的連結才能驗證。如果簽章留在 header 裡，就永遠刪不掉。拆出去還有兩個好處：header cache 和 header sync 都不受影響（見 §6）。

### 4.2 訊息格式

```go
type VoteV3 struct {
    ProposedBlockInfo *BlockInfo
    GapNumber         uint64
    Signer            common.Address // 必須明確帶上：PQ 簽章無法 recover
    Signature         PQSignature
    SignatureECDSA    Signature      // 只在 P1 有
}
type TimeoutV3 struct { Round; GapNumber; Signer; Signature; SignatureECDSA }
type SyncInfoV3 struct {
    HighestQC *QuorumCertV3; HighestQCSigs ref
    HighestTC *TimeoutCertV3; HighestTCSigs ref
}
```

SyncInfo 改成**用參照的方式**傳送：只送 bitmap 和 root，peer 缺少的話再來要簽章。現在一則 SyncInfo 在 PQ 下會變成約 454 KB，用 flooding 傳送不可行。

### 4.3 Leaf index 綁定 round（防止重複使用的核心）

```
leaf = (round − keyActivationRound) × 3 + msgType     msgType: 0=seal, 1=vote, 2=timeout
```

- 驗證時**必須檢查** XMSS 簽章裡的 leaf index 等於預期值。不一致就拒絕。
- 結果：同一個 masternode 同一個 round 同一種訊息只能用一個 leaf。正常營運不會重複使用；一旦重複使用，也就等於 equivocation，可以被偵測到。
- 壽命：如果 leanSig lifetime 是 2³²，可以用 2³² / 3 ≈ 14.3 億個 round，以 2 秒一個 round 計算大約 **90 年**。timeout 會讓 round 推進得比 block 快，但不影響數量級。
- **待確認（Phase 0）**：leanSig 的 keygen 是用 activation interval，只產生一段區間的 leaf。需要確認公鑰是否涵蓋整個 lifetime。如果公鑰只涵蓋 activation 區間，就要搭配 §5.3 的 rotation 定期更換。

### 4.4 驗證流程（取代 ecrecover）

```
verifyPQ(msg, signer, sig, epochInfo):
  pks := epochInfo.PQKeys[signer]          // 在 epoch snapshot 時就固定，最多 2 把（§5.2）
  for pk in pks: if XMSS.Verify(pk, leafFor(msg), H(msg), sig) → ok
  P1 期間還要再驗：ecrecover(sig.ECDSA) == signer
```

- 新增**已驗證簽章 cache**，key 是 `hash(sig || msgHash)`。vote 收到時就已經驗證過，之後 block 裡的 QC 碰到同樣的簽章可以直接命中 cache。這樣即時節點的 QC 驗證成本接近 0。
- QC 驗證：bitmap 裡的人數 ≥ 73，`SigsRoot` 要和 sidecar 一致，每個簽章都要通過 verifyPQ。去重**以 masternode 地址為準**，不是以 key 為準。

### 4.5 Epoch STARK 證明

- **涵蓋範圍**：epoch E 所有 block 的 QC 簽章和 seal 簽章。公開輸入是：epoch E 的 header hash 鏈、PQ 公鑰 snapshot 的 root、每個 block 的 bitmap。訊息可以從 header 推算出來，不需要另外儲存。
- **產生方式**：任何節點都可以產生。實務上由 2–3 個 prover 節點負責（基金會和自願的 operator）。採用遞迴：先以每約 1,000 個簽章為一個 leaf proof，再一路 merge 成一個證明。
- **上鏈**：epoch E+2 範圍內的 block 可以選擇帶上 `EpochProof(E)`（每個 epoch 只收一次），全節點驗證它。這不是必要欄位，所以 prover 慢了也不會影響出塊。
- **修剪**：epoch E 已經有上鏈的證明，而且已經超過 K 個 epoch（建議 K = 10，約 5 小時）之後，節點可以刪除 epoch E 的 sidecar。archive 節點可以選擇保留。
- **待確認（Phase 0）**：leanMultisig 目前主要針對「很多人簽**同一則**訊息」的情境（Ethereum attestation）。這裡每個 block 的訊息都不一樣，需要確認多訊息的 circuit 成本。

---

## 5. PQ 公鑰註冊（Registry）

### 5.1 註冊交易

身份模型沿用 `XDCValidator.sol`：**owner**（押 stake 的錢包）和 **candidate**（節點的簽章地址）。

```
owner 送出（ECDSA 交易）:
  registerPQKey(candidate, pqPubKey, params, popSig, candidateSig)
  popSig       = XMSS.Sign(pqSk, H("XDC-PQ-REG", chainId, candidate, pqPubKey, nonce))  // proof of possession
  candidateSig = ECDSA.Sign(candidateSk, 同一個 hash)                                      // 節點同意
```

- 生效時機：寫進 contract storage，由下一次 **gap block 的 masternode snapshot** 帶入下一個 epoch。和現在計算 masternode 名單的時機相同，所以全網一致，也不會在 epoch 中途換 key。
- 為了遵守「一次只能用一個 leaf」的規則，PoP 使用專用的 leaf（例如 activation 區間之前的 leaf），不和共識用的 leaf 重疊。

### 5.2 每個 candidate 允許多把 key（解決主備共用 key）

- 每個 candidate 最多 **2 把** PQ 公鑰，每把各自有 PoP、各自 rotation。
- 主備兩台節點**各用自己的 key**，彼此不共享狀態。QC 去重以地址為準，兩台都簽也只算一票。
- 兩台節點在同一個 round 投給不同的 block，仍然算 equivocation，forensics 抓得到。但**不會有任何 leaf 被重複使用**。

### 5.3 Rotation

```
rotatePQKey(candidate, oldPk, newPk, popSigNew, authSigOld)
  authSigOld = XMSS.Sign(oldSk, H("XDC-PQ-ROTATE", chainId, candidate, newPk, nonce))
```

在 P2 之前也可以用 ECDSA（owner + candidate）授權。新 key 在 epoch E+k 生效，舊 key 用到 E+k−1，中間不能有空窗。

### 5.4 Client 端的 key 管理（強制要求）

1. **Slashing protection DB**：簽章之前，先把 `(round, msgType, msgHash, sig)` fsync 寫進磁碟。對同一個 `(round, msgType)` 要簽第二份不同的訊息時，直接拒絕。
2. **重送就重用**：timeout 重送時直接拿出同一份簽章。同一個 round 只會簽一次 timeout，訊息內容（包括 GapNumber）在第一次簽的時候就固定下來。
3. **`highestVotedRound`、`highestTimeoutRound`、`highestProposedRound` 要持久化**，重啟時先讀回來。
4. **Doppelganger 保護**：節點啟動時，如果看到網路上有人用同一把 key 簽了更新的 round，就停止簽章並且告警。從備份還原後，要等 `currentRound` 超過紀錄中的最大 round 才恢復簽章。
5. **Keystore**：參考 EIP-8310（Post-Quantum Keystore for Stateful Keys），keystore 要包含 activation 區間和目前的 index 狀態。匯出或匯入時要明確警告「不可以在兩台機器上同時使用」。

### 5.5 時程階段

| 階段 | 規則 | 進入條件 |
|---|---|---|
| **P0 註冊期** | 部署 registry，用 ECDSA 授權註冊。共識不受影響 | Phase 2 完成 |
| **P1 混合期**（fork F1） | 所有共識訊息都要同時帶 ECDSA 和 PQ 簽章。下一個 epoch 還沒註冊 PQ key 的 candidate，不能進入 masternode set | 在 Apothem 穩定運行 N 週；mainnet 有 ≥ 90% 的 stake 已經註冊 |
| **P2 凍結**（fork F2） | registry 不再接受 ECDSA 授權，只能用 PQ key 授權。共識拿掉 ECDSA 簽章 | **遠早於**可信的量子威脅時間點；同時要求 owner 錢包遷移（#3156 第 1 點） |

**P2 的安全前提**：在 P2 之前，PQ key 的綁定是由 ECDSA 保護的，量子攻擊者可以搶先綁定自己的 key。到了 P2 之後，如果 PQ key 遺失，只能 resign 再重新 propose，而這兩個動作是 owner 的交易。所以 **owner 錢包也必須遷移到 PQ**。validator 的 PQ 遷移不能只做共識層。

---

## 6. 資源分析

### 6.1 Block / header 大小

前提：leanSig 簽章約 3,103 B [文獻：3.03 KiB]，加 RLP 約 3,106 B。header 不含簽章的部分約 0.6 KB [實測推算]。

| 方案 | 每個 block 的共識資料 | 和現在比 | 每年（15.77M 個 block） |
|---|---|---|---|
| **現在**（ECDSA） | 約 5.6 KB（header 全部） | 1× | 約 **88 GB** |
| A. PQ 簽章直接放進 header | 0.6 + 73×3.1 + 3.1 ≈ **231 KB** | 41× | 約 **3.6 TB** |
| A'. 同上，P1 混合期再加 ECDSA | 約 236 KB | 42× | 約 3.7 TB |
| B. 逐 block STARK | 約 100–250 KB [估] | 18–45× | 1.6–4 TB（不建議） |
| **C. sidecar + epoch STARK + 修剪**（建議） | 長期保存：header 約 0.65 KB + 證明分攤 0.25–0.45 KB ≈ **約 1 KB**<br>近期 K 個 epoch：完整的 231 KB | 長期 **0.18×** | 長期約 **15–17 GB**<br>+ 固定的滾動視窗：K=10 → 9,000 × 231 KB ≈ **2.1 GB** |

以 #110,160,874 這個 block 為例（22.6 KB，83 筆交易）：方案 A 會變成約 248 KB；方案 C 傳輸時是 header 17.6 KB + sidecar 231 KB，長期保存約 18 KB。

> 不管採用哪個方案，**即時傳輸**的量都是每個 block 約 231 KB 的簽章。方案 C 省下的是**長期儲存**和**同步歷史資料的成本**。

### 6.2 網路頻寬（每個節點的流入流量）

| 項目 | 現在 | PQ + 現行 flooding | PQ + announce/fetch（建議） |
|---|---|---|---|
| Vote 單則大小 | 約 150 B | 約 3.3 KB | 約 3.3 KB |
| 每個 round 的 vote（108 則 × D） | 162–405 KB / 2 秒 → **0.6–1.6 Mbps** | 3.6–8.9 MB / 2 秒 → **14–36 Mbps** | 本體 356 KB + announce 108×40 B×25 ≈ 464 KB / 2 秒 → **約 1.9 Mbps** |
| Block（header + sidecar，1–3 份） | 約 0.05 Mbps | 0.9–2.8 Mbps | 0.9–2.8 Mbps |
| SyncInfo（有 timeout 才會出現） | 約 10 KB × D | 約 454 KB × D = **4.5–11 MB / 次** | 只傳參照，約 1 KB × D |
| **合計（穩定狀態）** | 約 **1–2 Mbps** | 約 **15–40 Mbps** | 約 **3–5 Mbps** |

結論：**不改 gossip 的話，PQ 無法上線。** announce/fetch 和 SyncInfo 改成參照都是必要條件，不是優化項目。（D = 10–25 是估計值，Phase 0 要在 devnet 上實測。）

### 6.3 CPU

Go 的 `Ecrecover` 一次約 50 µs [估，secp256k1 cgo]。XMSS 驗證一次約 150–350 次 Poseidon2 permutation [文獻：依參數而定]。純 Go 實作每次 permutation 約 2–8 µs，Rust + SIMD 約 0.2–1 µs [估]。所以**每次 XMSS 驗證約 0.1–2 ms**，比 ECDSA 慢 2–40 倍。

| 工作 | 現在 | PQ（方案 C） | 備註 |
|---|---|---|---|
| 每個 round 驗證 108 則 vote | 約 5.4 ms | **11–216 ms**（占單核 0.5–11%） | 可以平行化 |
| 驗證 block 裡的 QC（73 個） | 約 3.7 ms | 命中已驗證 cache 時 ≈ 0；沒命中時 7–146 ms | §4.4 的 cache |
| Masternode 簽章（每個 round ≤ 3 次） | 可以忽略 | 每次約 1–5 ms [估]（target-sum 編碼需要 grinding） | 可以忽略 |
| Key 產生（每個 activation 區間 2²⁰ 個 leaf） | – | 約 3.5×10⁸ 次 permutation → 單核 12–47 分鐘，8 核 2–6 分鐘 [估] | 在背景執行，2²⁰/3 ≈ 35 萬個 round ≈ **8 天**要做一次 |
| 同步：近期 K 個 epoch（原始簽章） | 每個 block 約 3.7 ms | 每個 block 7–150 ms → 8 核約 50–1,100 blocks/s | 最慢比現在慢約 20–40 倍，但只限近期 9,000 個 block |
| 同步：歷史資料（epoch 證明） | 每個 block 約 3.7 ms | **每 900 個 block 約 5–10 ms** | 比現在**快**約 300 倍 |
| Prover（每個 epoch 66,600 個簽章） | – | 650–2,000 sigs/s → **33–102 秒**，加上遞迴 merge，約 1–3 分鐘 / 30 分鐘 [文獻 + 估] | 只有 prover 節點需要；硬體規格待 Phase 0 確認 |

**主要的 CPU 風險**：Go 版 Poseidon2 的效能。如果每次 permutation 接近 8 µs，即時驗證會吃掉約 10% 的單核。建議用 cgo 呼叫 Rust 的 SIMD 實作，或者在 Go 裡寫 assembly。

### 6.4 Memory

| 項目 | 現在 | 方案 A（PQ 簽章放進 header） | 方案 C（sidecar） |
|---|---|---|---|
| headerCache（512 個） | 約 3 MB | **約 118 MB** | 約 0.4 MB |
| blockCache（256 個） | 依交易量而定 | 每個 +231 KB → +59 MB | 新增 sidecar cache（256 個）約 59 MB |
| downloader `blockCacheMemory` 64 MB | 可以容納數千個 block | **只能容納約 270 個**，同步會被限流 | header 不受影響；sidecar 另外排隊 |
| `softResponseLimit` 2 MB 對 header sync 的影響 | 每次 192 個 header | **每次只能 8–9 個**，往返次數多 20 倍 | 每次 192 個 header |
| XMSS signer 的 tree cache | – | 約 64 MB（2²⁰ 區間，全部節點都存）；用 BDS traversal 可以降到 MB 等級 | 同左 |
| Vote/Timeout pool | 小 | 108 × 3.3 KB × 幾個 round ≈ 1–2 MB | 同左 |
| Prover 節點 | – | – | **GB 等級** [待 Phase 0 量測] |

結論：全節點的 memory 增加約 **60–130 MB**（方案 C）。方案 A 會同時讓 header 的 cache 和同步都崩潰，這也是必須拆出 sidecar 的另一個原因。

---

## 7. 實作計畫

### Phase 0：研究與 benchmark（共識不變）

| 交付項目 | 判斷門檻 |
|---|---|
| leanSig 參數定案（Poseidon1 或 Poseidon2、lifetime、activation 機制、公鑰涵蓋範圍） | 和 leanEthereum 的上游參數一致 |
| Go 的 XMSS verify/sign/keygen benchmark（純 Go 和 cgo→Rust 兩種） | verify ≤ 0.5 ms → 繼續；> 2 ms → 重新評估 Falcon |
| leanMultisig **多訊息**聚合的 PoC，用 66,600 個簽章測試：證明大小、proving 時間、memory | 證明 ≤ 512 KiB，在 16 核機器上 ≤ 5 分鐘 |
| Devnet 量測 gossip 的重複次數 D 和頻寬 | 確認 §6.2 的模型 |
| 依賴決策：cgo/Rust 在建置、跨平台、重現性上的影響 | 和 maintainer 確認（AGENTS.md：新增依賴需要明確理由） |

### Phase 1：Crypto 函式庫和 key 管理（還不是 fork）

- `crypto/pq/leansig`：Sign / Verify / KeyGen / 序列化，加上 test vectors（和上游 Rust 實作交叉驗證）
- PQ keystore（參考 EIP-8310）、`--pq.keystore` flag
- Slashing protection DB、簽章 cache、持久化的 `highestVotedRound` 等狀態（§5.4）。**其中 `highestVotedRound` 的持久化可以先在 ECDSA 版本上線**，它本來就是一個獨立的 bug fix。
- 涉及的檔案：`consensus/XDPoS/engines/engine_v2/{vote.go,timeout.go,engine.go,utils.go}`、`accounts/keystore`

### Phase 2：Registry

- 修改 `contracts/validator/contract/XDCValidator.sol`，或另外部署新的 registry contract：`registerPQKey`、`rotatePQKey`、每個 candidate 最多 2 把 key、凍結開關
- 讀取 epoch snapshot：在 `getEpochSwitchInfo` / masternode 計算時一併讀取 PQ 公鑰，放進 `EpochSwitchInfo`
- 部署到 Apothem，開始 P0 註冊期

### Phase 3：共識格式 fork（P1 混合期）

- `core/types/consensus_v2.go`：`ExtraFields_v3`、`VoteV3`、`TimeoutV3`、`SyncInfoV3`、`ConsensusSidecar`
- 依 fork 切換 `verifyQC` / `verifyTC` / `verifyMsgSignature` / seal 驗證；移除對 `RecoverUniqueSigners` 的依賴
- Sidecar 的儲存（rawdb 新增 table）、驗證和傳播
- `eth/protocols/eth`：新的協議版本，包含 sidecar 的請求和回應、vote/timeout 的 announce + fetch、SyncInfo 參照
- `eth/downloader` / `fetcher`：header 和 sidecar 分開下載；fetcher 的 parked-signature 邏輯（#2938、#2996）需要配合調整
- 測試：單元測試、fork 前後切換、混合期驗證；devnet 用 108 個節點做壓力測試

### Phase 4：Epoch STARK 和修剪

- Prover 服務（Rust，獨立 process），從節點讀取 epoch 資料
- `EpochProof` 上鏈欄位，以及驗證器（cgo 或 Go 實作）
- Sidecar 修剪邏輯（K 個 epoch 之後才刪）、archive 模式
- 同步流程：歷史資料用 epoch 證明，近期資料用原始簽章

### Phase 5：P2 凍結

- Registry 停止接受 ECDSA 授權，共識拿掉 ECDSA 簽章
- 必須和錢包 PQ 遷移（#3156 第 1 點）的進度一起決定

### 測試與上線流程

devnet → Apothem（每個 phase 至少跑 4 週）→ 獨立安全稽核（XMSS 實作、registry contract、STARK 驗證器）→ mainnet fork。每個 fork 都用 block number 啟用（遵守 ADR 0002 的 fork 順序）。

---

## 8. 風險與待解決問題

| 風險 | 影響 | 對策 |
|---|---|---|
| Leaf 重複使用（主備共用、重啟、還原） | 特定 round 可以被離線偽造；重複 ≥ 3 次就很容易偽造 | §4.3 index 綁定 round、§5.2 多把 key、§5.4 強制的 key 管理 |
| Poseidon 系列的 hash 太新，密碼分析歷史短 | 整套方案的安全假設 | 跟隨上游參數；保留更換 hash 的 fork 路徑 |
| STARK 驗證器或 circuit 有 bug | 偽造整個 epoch 的證明 | epoch 證明只用在修剪後的歷史資料；在修剪視窗 K 內仍然可以用原始簽章交叉驗證；獨立稽核 |
| STARK 的 soundness 採用 conjectured 參數 | 安全邊界不確定 | 採用 proven 參數（證明比較大，約 374 KiB，仍然可以接受） |
| 頻寬增加 | 小型節點跟不上 | announce/fetch 必須在 P1 之前完成 |
| Go 版本效能不足 | CPU | 用 cgo 呼叫 Rust；如果 Phase 0 不通過，改評估 Falcon |
| P2 太晚 | 量子攻擊者可以搶綁 PQ key | P2 時程跟威脅評估掛鉤，而不是跟工程進度 |
| Slashing 規則（目前 forensics 是空的，見 #2937） | 營運失誤造成的雙簽要怎麼處理 | 另外訂定規則，P1 之前要先決定 |

---

## 參考資料

- leanSig Technical Note（Drake 等）：https://eprint.iacr.org/2025/1332.pdf
- EIP-8310 Post-Quantum Keystore for Stateful Keys：https://eips.ethereum.org/EIPS/eip-8310
- leanMultisig / leanVM：https://github.com/leanEthereum/leanMultisig
- Folding vs full-verifier recursion for PQ signature aggregation in leanVM：https://ethresear.ch/t/folding-vs-full-verifier-recursion-for-pq-signature-aggregation-in-leanvm-measurements-and-negative-results/26227
- Lean Consensus 2026 Plan：https://hackmd.io/@tcoratger/ryS1ElrWbx
- ethereum.org Security roadmap：https://ethereum.org/roadmap/security/
- XDC 的 PQ issue：https://github.com/XinFinOrg/XDPoSChain/issues/3156
