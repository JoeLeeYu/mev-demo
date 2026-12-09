# 專案：MEV 三明治攻擊與門檻加密 mempool 模擬平台

> 「密碼學區塊鏈」課程期末報告的 demo 專案。報告約在 2026/12/21，報告品質佔期末成績很重。
> 本檔是給 Claude Code 的專案說明：背景、規格、里程碑、驗收標準都在這裡。

---

## 0. 協作規則（請先讀）

1. **一次只做一個里程碑**（見第 7 節）。開始寫程式前，先用幾句話說明這個里程碑的實作計畫，等我確認再動手。
2. 每個里程碑完成後停下來，回報：改了哪些檔案、測試結果、還有哪些問題。
3. **全部用純 Python 實作**。不要引入任何區塊鏈框架（不用 web3、Foundry、Hardhat）；整條鏈、mempool、AMM 都是自己寫的模擬。
4. 不要自己發明密碼學參數。群參數照第 4.4 節的規定使用。
5. 程式碼識別字用英文，註解和 UI 文字用繁體中文。
6. 所有隨機實驗都要能指定 seed，結果才能重現。
7. **先打通最細的一條路**：M1 結束時，第一幕必須能從頭跑到尾（建池子 → 受害者下單 → 機器人偵測 → 算出 x → 送 bundle → 打包執行 → 印出結果），之後再往上加功能。

### 已定案的設計決定

- **金額型別**：一律用 `float`。測試比對時允許 1e−9 的相對誤差（用 `pytest.approx` 或 `math.isclose`）。真實 Uniswap 用整數加最小單位，這個差異會在報告中註明
- **交易序列化**：`payload` 用 JSON 序列化成 UTF-8 bytes 後再加密（鍵排序固定：`json.dumps(payload, sort_keys=True)`）；解密後用 `json.loads` 還原
- **介面與邏輯分離**：`app.py` 只能呼叫 `sim.run_scenario()`，不直接操作 `Pool`、`Mempool`、`Builder`。實驗腳本也透過 `sim.py` 取得結果

---

## 1. 專案目標

做一個**模擬的去中心化交易平台**，下單時可以勾選「加密交易」，用來展示：

- **第一幕：攻擊成功**：mempool 是公開的，攻擊機器人看到大額買單，就用三明治攻擊（先買 → 受害者 → 再賣）獲利。
- **第二幕：防禦生效**：勾選加密後，交易用委員會的門檻公鑰加密才送進 mempool。打包者只能對密文排序，**順序寫定之後**委員會才解密執行，攻擊機器人無從下手。
- **第三幕：防禦的極限**：如果有 t 位委員串通，就能在排序前解密，攻擊又會成功。

另外要產生報告用的實驗圖（第 6 節）。

---

## 2. 技術棧

- Python 3.11 以上
- `streamlit`：互動介面
- `cryptography`：AES-GCM、HKDF
- `matplotlib`：實驗圖
- `pytest`：測試
- 群運算用 Python 內建的 `pow(base, exp, mod)`，不需要其他大數函式庫

---

## 3. 專案結構

```
mev-demo/
├── CLAUDE.md
├── requirements.txt
├── mev/
│   ├── __init__.py
│   ├── amm.py          # 交易池（x*y=k 加手續費）
│   ├── chain.py        # Tx、Mempool、Builder、Block 執行
│   ├── actors.py       # 受害者、三明治攻擊機器人
│   ├── threshold.py    # Shamir、門檻 ElGamal KEM、AES-GCM 混合加密
│   └── sim.py          # 三幕情境、多人模擬
├── app.py              # Streamlit 介面
├── experiments/
│   ├── fig1_loss_vs_size.py
│   ├── fig2_profit_vs_slippage.py
│   ├── fig3_decrypt_messages.py
│   └── fig4_adoption_rate.py
├── figures/            # 輸出的圖（PNG）
└── tests/
    ├── test_amm.py
    ├── test_bot.py
    ├── test_chain.py
    ├── test_threshold.py
    └── test_scenarios.py
```

---

## 4. 模組規格

### 4.1 `amm.py`：交易池

- `Pool(reserve_eth, reserve_usdc, fee=0.003)`
- 公式照 Uniswap v2：
  `amount_out = amount_in * (1 - fee) * R_out / (R_in + amount_in * (1 - fee))`
- 方法：
  - `quote(token_in, amount_in) -> float`：只計算不改狀態
  - `swap(token_in, amount_in, min_out) -> float`：實際成交，會改變存量；`amount_out < min_out` 時丟出 `SlippageError`，狀態不變
  - `spot_price() -> float`：USDC/ETH
  - `copy()`：機器人模擬用
- 預設池子：**100 ETH / 200,000 USDC，手續費 0.3%**
- `fee=0` 時要能重現投影片的例子：用 20,000 USDC 買，沒被攻擊拿到 9.0909 ETH；被攻擊者先買 20,000 USDC 夾擊時只拿到 7.5758 ETH，攻擊者淨賺約 3,606.6 USDC

### 4.2 `chain.py`：鏈的模擬

- `Tx`（dataclass）：`tx_id`、`sender`、`kind`（`"swap"` / `"transfer"`）、`payload`（明文內容）、`fee_bid`、`encrypted: bool`、`ciphertext`（加密時才有）
  - 加密交易在 mempool 裡**只能看到** `tx_id`、`sender`、`fee_bid`、密文長度；`payload` 必須是 `None`，執行時才由解密結果還原
- `Mempool`：`submit(tx)`、`view()`。`view()` 回傳攻擊者看得到的內容：明文交易給完整內容，加密交易只給 metadata
- `Bundle`：一組必須**照順序、原子性**執行的交易（攻擊機器人用來包「先買、受害者、再賣」）。整組中任何一筆失敗，整組都不執行，池子狀態回復
- `Builder`：
  - 一般交易依 `fee_bid` 由高到低排序
  - Bundle 視為一個單位，用整組的總出價參與排序，內部順序不變
  - Bundle 裡引用的受害者交易，不能在 bundle 外重複出現
- `Block` 執行流程（**先承諾順序，再解密**）：
  1. **排序**：Builder 決定最終順序（加密交易此時仍是密文）
  2. **承諾**：公開 `order_commitment = SHA256(tx_id_1 ‖ tx_id_2 ‖ …)`
  3. **部分解密**：每位委員先檢查 `order_commitment` 已公開，才對每筆加密交易交出部分解密；尚未公開時，必須拒絕並丟出錯誤
  4. **合併並執行**：湊滿 t 份就合併、解密，依承諾的順序在 `Pool` 上執行。成交失敗（滑價超過容忍度）或解密失敗的交易標記為 failed，不影響其他交易；bundle 依原子性規則處理
- 每個區塊要輸出一份執行紀錄（順序、order_commitment、每筆結果、是否被解密、由哪幾位委員解密），給 UI 和報告使用

### 4.3 `actors.py`：受害者與攻擊機器人

- `Victim`：產生買單，`min_out = quote * (1 - slippage)`
- `SandwichBot(gas_cost_usdc=20)`，演算法如下。

**符號**：池子存量 U（USDC）、E（ETH），γ = 1 − fee，受害者花 a USDC、最低可接受量 m，攻擊者先買量 x，每筆 gas 成本 g。

**攻擊寫成函數**：
```
① 先買：  e1 = out(x, U, E)        → U1 = U + x,  E1 = E − e1
② 受害者：v(x) = out(a, U1, E1)    → U2 = U1 + a, E2 = E1 − v(x)
③ 賣回：  u = out(e1, E2, U2)
利潤 P(x) = u − x − 2g
最佳化：最大化 P(x)，限制 v(x) ≥ m
```
v(x) 隨 x 單調遞減，所以可行解是區間 [0, x_max]。

**步驟**：
1. 掃描 `mempool.view()`，只處理看得懂的 swap 買單
2. **二分搜尋**找 x_max：lo = 0，hi = 50U，約 80 次迭代；`v(mid) ≥ m` 時 lo = mid，否則 hi = mid
3. 在 [0, x_max] 上用**三分搜尋或細網格**確認 P 的最大值點 x*。不要直接假設最佳點在邊界；在日誌和實驗輸出中記錄 x* 是否等於 x_max（報告會用到）
4. 在 `pool.copy()` 上模擬整組，確認 P(x*) > 0 才送出
5. 送出 **Bundle**：`[先買 x*, 受害者交易, 賣回 e1]`，取代用手續費出價卡位
6. 多位受害者時：依各自的利潤**由大到小貪婪處理**，每處理一筆就在模擬池上更新狀態，再算下一筆
7. 每一步都要留下日誌字串，例如「發現大額買單，最佳先買量 N USDC」或「mempool 中沒有可解析的交易，放棄攻擊」

**fee = 0 的封閉解（用於單元測試）**：令 k = U·E，
```
U1 = (−a + sqrt(a² + 4·k·a/m)) / 2
x_max = U1 − U
```
二分搜尋在 fee = 0 時找到的 x_max 必須與此公式一致（相對誤差 < 1e−9）。

### 4.4 `threshold.py`：門檻加密

**群參數（固定使用，不要自己挑）**
- p：RFC 3526 的 2048-bit MODP Group 14 質數（安全質數）
- q = (p − 1) / 2
- 生成元 g = 4（2 的平方，保證落在階為 q 的二次剩餘子群）
- 所有指數、Shamir 份額、拉格朗日係數都在 mod q 下計算

**金鑰產生（dealer 版本，用於 demo）**
- `keygen(n=5, t=3) -> (pk, shares, vks)`：
  1. 隨機 x ∈ Z_q，pk = g^x mod p
  2. 隨機係數 c_1..c_{t−1} ∈ Z_q，f(z) = x + c_1·z + … + c_{t−1}·z^{t−1} (mod q)
  3. 份額 x_i = f(i)，i = 1..n
  4. 公開驗證金鑰 vk_i = g^{x_i} mod p（給 DLEQ 證明用，就算不做 DLEQ 也要先產生）
- 報告裡會說明真實系統會用 DKG 或 Silent Setup 取代 dealer，程式不用做

**加密（門檻 ElGamal KEM 加 AES-GCM）**
- `encrypt(pk, plaintext: bytes, aad: bytes) -> Ciphertext`：
  1. 隨機 r ∈ Z_q，c1 = g^r mod p，K = pk^r mod p
  2. `aes_key = HKDF-SHA256(K, info = c1 的位元組)`，取 32 bytes
  3. 用 AES-GCM 加密 plaintext，nonce 隨機，**AAD = tx_id ‖ sender ‖ fee_bid**
  4. `Ciphertext = (c1, nonce, aes_ct)`
- AAD 的目的：把公開的 metadata 綁進認證標籤。把密文搬到另一組 metadata 底下（例如改掉 fee_bid），解密時驗證會失敗

**門檻解密**
- `partial_decrypt(share_i, c1) -> d_i = c1^{x_i} mod p`
- `lagrange_at_zero(i, S) -> λ_i = Π_{j∈S, j≠i} j / (j − i) (mod q)`，除法用模反元素
- `combine(partials: dict[i, d_i], t) -> K`：K = Π_{i∈S} d_i^{λ_i} mod p
- `decrypt(K, ciphertext, aad) -> plaintext`
- 少於 t 份時 `combine` 要丟出明確的錯誤
- 正確性推導（寫在 docstring 裡，報告會引用）：
  `Π d_i^{λ_i} = g^{r·Σλ_i·x_i} = g^{r·f(0)} = g^{r·x} = pk^r = K`

**串通攻擊（第三幕）**：攻擊者拿到 t 份份額後，在順序承諾公開前，自己執行 `partial_decrypt` 和 `combine` 解開受害者的交易，再交給第一幕的攻擊演算法。

**選做（時間夠再做）：Chaum-Pedersen DLEQ 證明**，讓大家驗證 d_i 和 vk_i 用的是同一個 x_i，防止惡意委員交出錯誤份額造成阻斷服務：
```
證明：隨機 w，A = g^w，B = c1^w，e = Hash(g, vk_i, c1, d_i, A, B) mod q，z = w + e·x_i (mod q)
驗證：g^z == A · vk_i^e  且  c1^z == B · d_i^e   (mod p)
```

**訊息計數**：每次 `partial_decrypt` 都在全域計數器加 1，給圖三使用。

### 4.5 `sim.py`：情境

- `run_scenario(amount, slippage, encrypted, collusion, seed) -> ScenarioResult`
  - `collusion=True` 時，攻擊機器人拿到 3 位委員的份額，排序前就能解密受害者的交易
  - 回傳：受害者實際拿到多少、沒被攻擊時應拿到多少、損失、攻擊者利潤、區塊執行紀錄、機器人日誌、參與解密的委員
- `run_population(n_blocks, encrypt_rate, seed)`：多人模擬，給圖四使用（見第 6 節）

---

## 5. Streamlit 介面（`app.py`）

版面照之前討論的草圖：

| 區塊 | 內容 |
|---|---|
| 下單區 | USDC 金額輸入、滑價容忍度滑桿（0.5% 到 10%）、☑ 加密交易、☑ 模擬 3 位委員串通、「送出交易」按鈕 |
| Mempool（攻擊者視角） | 列出待處理交易。明文顯示完整內容；加密交易只顯示密文前綴，標註「無法解析」。下方顯示攻擊機器人的日誌 |
| 區塊交易順序 | 依序列出交易，攻擊者的交易用紅色標籤，受害者用藍色標籤 |
| 結果 | 4 個數字卡：你實際拿到、沒被攻擊應拿到、少拿了（ETH 和 %）、攻擊者獲利 |
| 委員會解密 | 5 個圓點：正常解密時 3 個亮綠色，串通時 3 個亮紅色，明文交易時不亮。附一行文字說明解密過程 |

- 每次按「送出交易」都從預設池子狀態重新開始
- 加密交易在 mempool 顯示的密文必須是**真的** `encrypt()` 產生的，不能用假字串

---

## 6. 報告用實驗圖（`experiments/`）

每支腳本都要能單獨執行，輸出 PNG 到 `figures/`，並把用到的數字印在終端機上。

| 圖 | 橫軸 | 縱軸 | 說明 |
|---|---|---|---|
| fig1 | 受害者交易大小（1,000 到 50,000 USDC） | 受害者損失（%） | 滑價 0.5%、1%、3% 三條線 |
| fig2 | 滑價容忍度（0.5% 到 10%） | 攻擊者利潤（USDC） | 固定交易大小 20,000 USDC |
| fig3 | 委員數 n、批次大小 B | 解密時的訊息數 | 以計數模型為主：天真門檻解密每筆交易需要 t 到 n 則訊息，總量隨 n × B 成長。另外在小規模（n ≤ 10、B ≤ 20）實際執行 `partial_decrypt` 驗證計數正確。圖上標註「批次門檻加密（BTE）的論文結果為 O(n)」作為對照線，並註明該線取自文獻、不是本專案實作 |
| fig4 | 選擇加密的使用者比例（0% 到 100%） | 攻擊者總利潤；未加密使用者的平均損失 | 用 `run_population`，每個區塊一位隨機使用者（交易大小、滑價隨機），1,000 個區塊，固定 seed |

**fig4 的注意事項**：在「每個區塊只有一位使用者」的簡化模型下，預期攻擊者總利潤會隨加密比例線性下降，而未加密使用者的平均損失大致不變。這本身就是一個結論，請如實呈現，不要調整模型去製造想要的結果。時間夠的話可以加一個延伸版本：每個區塊多位使用者，看看結果會不會改變。

**附帶輸出**：fig1、fig2 的掃描過程中，統計「最佳先買量 x* 是否等於邊界 x_max」的比例並印出來，用來驗證「最佳點通常落在邊界」這個說法。

**延伸題（選做，最低優先）：盲目三明治**。加密後攻擊者仍看得到 metadata（發送地址、出價、密文長度）。假設攻擊者根據地址歷史猜「這筆是買單」的機率為 p，盲目送出三明治 bundle：猜對時獲利 P(x)，猜錯時（其實是賣單）受害者那筆不會落入預期，計算虧損。畫出「p vs 攻擊期望值」，找出期望值轉正的 p 門檻。用來說明 metadata 洩漏是加密 mempool 的真實限制。

---

## 7. 里程碑與時程

| 里程碑 | 日期 | 內容 | 驗收標準 |
|---|---|---|---|
| M0 | 12/9 | 專案骨架、requirements、空的測試，加上 `amm.py` | `pytest` 跑得起來；`amm.py` 的測試通過，`fee=0` 時重現第 4.1 節的數字 |
| M1 | 12/10 | `chain.py`（含 Bundle）、`actors.py`，**第一幕從頭跑通** | 二分搜尋與封閉解一致；機器人找到的 x 讓受害者剛好成交，x 再加一點受害者就失敗；Bundle 原子性測試通過；一支腳本能印出第一幕的完整結果 |
| M2 | 12/11–12/12 | `threshold.py` 和它的測試 | 5 份中任選 3 份都能解密；任選 2 份都無法解密；密文竄改或 AAD 改變後解密失敗 |
| M3 | 12/13–12/14 | 加密 mempool 整合到鏈上（含順序承諾流程），第二、三幕，`sim.py` | 三個情境的測試全部通過：明文被夾、加密不被夾、串通被夾；順序承諾前委員拒絕解密 |
| M4 | 12/15–12/16 | Streamlit 介面 | 三個情境都能在介面上操作並看到正確結果 |
| M5 | 12/17 | 四張實驗圖 | `figures/` 產出 4 張 PNG，數字合理 |
| — | 12/18–12/20 | 投影片、排練（不在 Claude Code 裡做） | — |

**落後時的取捨順序**：先砍盲目三明治延伸題 → 再砍 DLEQ 證明 → 再砍 fig4 的延伸版本 → 再簡化介面。M1 到 M3 和 fig1 到 fig3 一定要完成。**檢查點：12/14 晚上 M3 若還沒通過，立刻砍掉 DLEQ 和盲目三明治，不要等到最後。**

---

## 8. 必要的測試

- `test_amm.py`：有手續費時 k 不會變小；`min_out` 不滿足時丟出錯誤且狀態不變；`fee=0` 的例子數字正確
- `test_bot.py`：
  - 二分搜尋的邊界正確：x_max 時受害者剛好成交，x_max 再加一點就失敗
  - fee = 0 時，x_max 與封閉解一致
  - 沒利潤時不攻擊；看不到明文時不攻擊
- `test_chain.py`：
  - Bundle 原子性：bundle 中任一筆失敗，整組不執行，池子狀態不變
  - 順序承諾公開前，委員拒絕交出部分解密
  - 執行順序與 order_commitment 一致
- `test_threshold.py`：
  - 5 份中任 3 份都能解（全部 10 種組合）、任 2 份都不能解
  - 不同份額組合合併出的 K 相同
  - 加解密來回一致
  - 竄改 aes_ct 或改變 AAD（例如改 fee_bid）時，解密失敗
  - 若有做 DLEQ：正確份額通過驗證，錯誤份額驗證失敗
- `test_scenarios.py`：三幕的預期結果（明文被夾、加密不被夾、串通被夾）

---

## 9. 報告要引用的文獻（程式不需要，給我寫報告用）

- Choudhuri, Garg, Piet, Policharla. *Mempool Privacy via Batched Threshold Encryption: Attacks and Defenses*. USENIX Security 2024. https://eprint.iacr.org/2024/669
- Choudhuri, Garg, Policharla, Wang. *Practical Mempool Privacy via One-time Setup Batched Threshold Encryption*. https://eprint.iacr.org/2024/1516
- Bormet, Faust, Othman, Qu. *BEAT-MEV: Epochless Approach to Batched Threshold Encryption for MEV Prevention*. USENIX Security 2025. https://eprint.iacr.org/2024/1533
- Bormet et al. *BEAST-MEV: Batched Threshold Encryption with Silent Setup for MEV Prevention*. https://eprint.iacr.org/2025/1419
- Agarwal et al. *Weighted Batched Threshold Encryption with Applications to Mempool Privacy*. https://eprint.iacr.org/2025/2115
- 加密 mempool 整合高效能 BFT 共識：https://eprint.iacr.org/2025/2032
- Passerat-Palmbach. *SoK: Encrypted Mempools Through the MEV Lens*. AFT 2026. https://eprint.iacr.org/2026/1643

---

## 10. 報告中要討論的限制（程式裡第三幕會示範第一點）

1. 委員會串通：t 人串通就能提前解密
2. metadata 洩漏：交易大小、時間、發送地址
3. 無法在解密前檢查交易是否有效，可能被用來塞垃圾交易
4. 盲排序也會壓掉有益的 MEV（套利、清算），SoK 有討論
5. 本專案用 dealer 產生金鑰，且是天真版的門檻解密，不是 BTE
