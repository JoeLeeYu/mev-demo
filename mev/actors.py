"""受害者與三明治攻擊機器人。

符號（CLAUDE.md 第 4.3 節）：池子存量 U（USDC）、E（ETH），γ = 1 − fee，
受害者花 a USDC、最低可接受 m ETH，攻擊者先買 x USDC，每筆 gas 成本 g。

  ① 先買：  e1 = out(x, U, E)        → U1 = U + x,  E1 = E − e1
  ② 受害者：v(x) = out(a, U1, E1)    → U2 = U1 + a, E2 = E1 − v(x)
  ③ 賣回：  u = out(e1, E2, U2)
  利潤 P(x) = u − x − 2g，限制 v(x) ≥ m

v(x) 隨 x 單調遞減，可行解是區間 [0, x_max]。
"""

from __future__ import annotations

import dataclasses
import math
import random
from dataclasses import dataclass

from mev import threshold as th
from mev.amm import ETH, USDC, Pool, SlippageError, get_amount_out
from mev.chain import (SWAP, Bundle, Mempool, MempoolEntry, Tx, TxRef, decode_plaintext,
                       encrypt_tx, tx_aad)

BINARY_SEARCH_ITERATIONS = 80
TERNARY_SEARCH_ITERATIONS = 100
GRID_POINTS = 200
BOUNDARY_REL_TOL = 1e-6


# ---------------------------------------------------------------------------
# 受害者
# ---------------------------------------------------------------------------

@dataclass
class Victim:
    """用 USDC 買 ETH 的一般使用者。"""

    name: str
    amount_usdc: float
    slippage: float
    fee_bid: float = 5.0

    def make_tx(self, pool: Pool, tx_id: str, pk: int | None = None,
                rng: random.Random | None = None) -> Tx:
        """min_out = quote × (1 − slippage)，quote 依下單當下的池子計算。

        給了委員會公鑰 pk 時送出加密交易（勾選「加密交易」）。
        """
        quote = pool.quote(USDC, self.amount_usdc)
        payload = {
            "token_in": USDC,
            "amount_in": float(self.amount_usdc),
            "min_out": quote * (1 - self.slippage),
        }
        if pk is not None:
            return encrypt_tx(tx_id, self.name, SWAP, payload, self.fee_bid, pk, rng)
        return Tx(tx_id=tx_id, sender=self.name, kind=SWAP, payload=payload, fee_bid=self.fee_bid)


# ---------------------------------------------------------------------------
# 攻擊的數學（純函式）
# ---------------------------------------------------------------------------

def sandwich_outcome(x: float, a: float, U: float, E: float, fee: float) -> tuple[float, float, float]:
    """回傳 (e1, v, u)。運算順序和 Pool.swap 完全相同，數值會和實際成交逐位元一致。"""
    e1 = get_amount_out(x, U, E, fee)
    U1, E1 = U + x, E - e1
    v = get_amount_out(a, U1, E1, fee)
    U2, E2 = U1 + a, E1 - v
    u = get_amount_out(e1, E2, U2, fee)
    return e1, v, u


def victim_out(x: float, a: float, U: float, E: float, fee: float) -> float:
    """v(x)：攻擊者先買 x 之後，受害者拿到的 ETH。"""
    e1 = get_amount_out(x, U, E, fee)
    return get_amount_out(a, U + x, E - e1, fee)


def find_x_max(a: float, m: float, U: float, E: float, fee: float,
               iterations: int = BINARY_SEARCH_ITERATIONS) -> float | None:
    """二分搜尋 v(x) ≥ m 的最大 x。受害者本來就會失敗（v(0) < m）時回傳 None。

    回傳的是可行的那一側（lo），保證 v(x_max) ≥ m。
    """
    if victim_out(0.0, a, U, E, fee) < m:
        return None
    lo, hi = 0.0, 50.0 * U
    if victim_out(hi, a, U, E, fee) >= m:
        return hi
    for _ in range(iterations):
        mid = (lo + hi) / 2
        if victim_out(mid, a, U, E, fee) >= m:
            lo = mid
        else:
            hi = mid
    return lo


def find_x_star(profit, x_max: float) -> tuple[float, bool]:
    """在 [0, x_max] 上找 P 的最大值點。

    先用三分搜尋，再用細網格驗算並和兩個端點比較，取最大者，不假設 P 一定是單峰。
    回傳 (x*, 網格是否找到比三分搜尋更好的點)。
    """
    lo, hi = 0.0, x_max
    for _ in range(TERNARY_SEARCH_ITERATIONS):
        m1 = lo + (hi - lo) / 3
        m2 = hi - (hi - lo) / 3
        if profit(m1) < profit(m2):
            lo = m1
        else:
            hi = m2
    ternary = (lo + hi) / 2

    best_x = max((ternary, 0.0, x_max), key=profit)
    best_p = profit(best_x)
    grid_better = False
    for i in range(GRID_POINTS + 1):
        x = x_max * i / GRID_POINTS
        p = profit(x)
        if p > best_p + 1e-9 * max(1.0, abs(best_p)):
            best_x, best_p, grid_better = x, p, True
    return best_x, grid_better


# ---------------------------------------------------------------------------
# 機器人
# ---------------------------------------------------------------------------

@dataclass
class BotDecision:
    """機器人對一筆受害者交易的判斷，給報告統計 x* 是否落在邊界。"""

    victim_tx_id: str
    amount_in: float
    min_out: float
    x_max: float | None
    x_star: float | None
    at_boundary: bool | None
    expected_profit: float | None
    submitted: bool
    reason: str


class SandwichBot:
    """看 mempool 裡的明文買單，算出最佳先買量，用 bundle 送出三明治攻擊。

    多位受害者時依利潤由大到小貪婪處理，所有夾擊依序合成一個 bundle
    （機器人模擬的順序就等於實際執行的順序）。

    stolen_shares（第三幕）：串通的委員交出的份額 {i: x_i}。湊滿門檻 t 份時，
    機器人在順序承諾公開前就自己執行 partial_decrypt 和 combine，解開加密交易。
    """

    def __init__(self, gas_cost_usdc: float = 20.0, name: str = "bot",
                 stolen_shares: dict[int, int] | None = None, threshold_t: int = 3):
        self.gas_cost_usdc = float(gas_cost_usdc)
        self.name = name
        self.stolen_shares = dict(stolen_shares or {})
        self.threshold_t = threshold_t
        self.logs: list[str] = []
        self.decisions: list[BotDecision] = []
        self.colluded_tx_ids: list[str] = []
        self._counter = 0

    def log(self, msg: str) -> None:
        self.logs.append(msg)

    # --- 1. 掃描 mempool -----------------------------------------------------

    def _try_collude(self, e: MempoolEntry) -> MempoolEntry | None:
        """用偷來的份額在排序前解開加密交易；份額不足或解密失敗時回傳 None。"""
        if not self.stolen_shares:
            self.log(f"{e.tx_id}：加密交易（密文 {e.ciphertext_len} bytes），無法解析內容，略過")
            return None
        if len(self.stolen_shares) < self.threshold_t:
            self.log(f"{e.tx_id}：加密交易；手上只有 {len(self.stolen_shares)} 份委員份額，"
                     f"不足門檻 {self.threshold_t}，無法解開，略過")
            return None
        members = sorted(self.stolen_shares)[: self.threshold_t]
        try:
            c1 = e.ciphertext.c1
            partials = {i: th.partial_decrypt(self.stolen_shares[i], c1) for i in members}
            K = th.combine(partials, self.threshold_t)
            kind, payload = decode_plaintext(
                th.decrypt(K, e.ciphertext, tx_aad(e.tx_id, e.sender, e.fee_bid)))
        except (AttributeError, ValueError, KeyError, th.DecryptionError) as err:
            self.log(f"{e.tx_id}：加密交易；串通解密失敗（{err}），略過")
            return None
        names = "、".join(str(i) for i in members)
        self.log(f"{e.tx_id}：串通！用委員 {names} 的份額，在順序承諾公開前解開加密交易")
        self.colluded_tx_ids.append(e.tx_id)
        return dataclasses.replace(e, kind=kind, payload=payload)

    def _parse_targets(self, view: list[MempoolEntry]) -> list[MempoolEntry]:
        targets = []
        for e in view:
            if e.sender == self.name:
                continue
            if e.encrypted:
                e = self._try_collude(e)
                if e is None:
                    continue
            if e.kind != SWAP:
                self.log(f"{e.tx_id}：不是 swap（{e.kind}），略過")
                continue
            p = e.payload or {}
            if p.get("token_in") != USDC:
                self.log(f"{e.tx_id}：賣單（{p.get('token_in')} → USDC），不是買單，略過")
                continue
            if not isinstance(p.get("amount_in"), (int, float)) or not isinstance(p.get("min_out"), (int, float)):
                self.log(f"{e.tx_id}：payload 格式看不懂，略過")
                continue
            targets.append(e)
        return targets

    # --- 2–3. 單一受害者的最佳化 ----------------------------------------------

    def _evaluate(self, e: MempoolEntry, sim: Pool) -> BotDecision:
        a, m = float(e.payload["amount_in"]), float(e.payload["min_out"])
        U, E, fee, g = sim.reserve_usdc, sim.reserve_eth, sim.fee, self.gas_cost_usdc

        x_max = find_x_max(a, m, U, E, fee)
        if x_max is None:
            return BotDecision(e.tx_id, a, m, None, None, None, None, False,
                               "受害者的交易本身就會失敗（滑價設定過嚴），無從攻擊")

        def profit(x: float) -> float:
            _, _, u = sandwich_outcome(x, a, U, E, fee)
            return u - x - 2 * g

        x_star, grid_better = find_x_star(profit, x_max)
        if grid_better:
            self.log(f"{e.tx_id}：警告，網格找到比三分搜尋更好的點，P(x) 可能不是單峰")
        at_boundary = math.isclose(x_star, x_max, rel_tol=BOUNDARY_REL_TOL)
        return BotDecision(e.tx_id, a, m, x_max, x_star, at_boundary, profit(x_star), False, "")

    # --- 主流程 -------------------------------------------------------------

    def act(self, mempool: Mempool, pool: Pool) -> list[Bundle]:
        """掃描 mempool，回傳要送給 Builder 的 bundle（最多一個）。不會改變傳入的 pool。"""
        targets = self._parse_targets(mempool.view())
        if not targets:
            self.log("mempool 中沒有可解析的買單，放棄攻擊")
            return []

        g = self.gas_cost_usdc
        sim = pool.copy()
        remaining = list(targets)
        items: list[Tx | TxRef] = []

        # 6. 貪婪法：每一輪在目前的模擬池上挑利潤最大的受害者
        while remaining:
            evals = [(self._evaluate(e, sim), e) for e in remaining]
            evals.sort(key=lambda pair: -(pair[0].expected_profit if pair[0].expected_profit is not None else -math.inf))
            d, e = evals[0]

            if d.expected_profit is None or d.expected_profit <= 0:
                for d_rest, _ in evals:
                    if not d_rest.reason:
                        d_rest.reason = (f"利潤不足：最佳先買量 {d_rest.x_star:,.2f} USDC 時"
                                         f"預期利潤只有 {d_rest.expected_profit:,.2f} USDC（gas 每筆 {g:,.0f}）")
                    self.decisions.append(d_rest)
                    self.log(f"{d_rest.victim_tx_id}：{d_rest.reason}，放棄攻擊")
                break

            self.log(f"發現買單 {e.tx_id}：{d.amount_in:,.2f} USDC，最低可接受 {d.min_out:,.6f} ETH")
            self.log(f"{e.tx_id}：二分搜尋得 x_max = {d.x_max:,.4f} USDC（受害者剛好成交的上限）")
            self.log(f"{e.tx_id}：最佳先買量 {d.x_star:,.4f} USDC，"
                     f"{'等於' if d.at_boundary else '不等於'} x_max，預期利潤 {d.expected_profit:,.4f} USDC")

            # 4. 在池子副本上實際跑一次整組交易
            trial = sim.copy()
            try:
                e1 = trial.swap(USDC, d.x_star)
                trial.swap(USDC, d.amount_in, d.min_out)
                u = trial.swap(ETH, e1)
            except SlippageError as err:
                d.reason = f"模擬失敗：{err}"
                self.decisions.append(d)
                self.log(f"{e.tx_id}：{d.reason}，放棄攻擊")
                remaining.remove(e)
                continue
            realized = u - d.x_star - 2 * g
            if realized <= 0:
                d.reason = f"模擬後利潤 {realized:,.4f} USDC 不為正"
                self.decisions.append(d)
                self.log(f"{e.tx_id}：{d.reason}，放棄攻擊")
                remaining.remove(e)
                continue

            # 5. 組成 [先買, 受害者, 賣回]
            self._counter += 1
            k = self._counter
            front = Tx(f"{self.name}-front-{k}", self.name, SWAP,
                       {"token_in": USDC, "amount_in": d.x_star, "min_out": 0.0}, g)
            back = Tx(f"{self.name}-back-{k}", self.name, SWAP,
                      # 保底：賣回後利潤不為正就失敗，整組回滾
                      {"token_in": ETH, "amount_in": e1, "min_out": d.x_star + 2 * g}, g)
            items += [front, TxRef(e.tx_id), back]

            d.submitted = True
            d.reason = "送出攻擊"
            self.decisions.append(d)
            sim = trial
            remaining.remove(e)

        if not items:
            self.log("沒有值得攻擊的交易，放棄攻擊")
            return []

        n_victims = len(items) // 3
        bundle = Bundle(f"{self.name}-bundle-{self._counter}", self.name, items)
        self.log(f"送出 bundle {bundle.bundle_id}：夾擊 {n_victims} 筆交易，"
                 f"順序為「先買 → 受害者 → 賣回」")
        return [bundle]
