"""三幕情境（與 M5 的多人模擬）。

app.py 和實驗腳本只透過這裡取得結果，不直接操作 Pool、Mempool、Builder。

  第一幕 encrypted=False                 ：明文進 mempool，被三明治攻擊
  第二幕 encrypted=True,  collusion=False：加密進 mempool，機器人看不懂，順序承諾後才解密
  第三幕 encrypted=True,  collusion=True ：3 位委員把份額交給機器人，排序前就被解開，攻擊又成功
"""

from __future__ import annotations

import json
import random
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from typing import Callable, Iterable

from mev import threshold as th
from mev.actors import BotDecision, SandwichBot, Victim
from mev.amm import ETH, USDC, default_pool
from mev.chain import (SUCCESS, BlockRecord, Builder, Committee, CommitmentBoard, Mempool,
                       MempoolEntry, execute_block)

VICTIM_NAME = "victim"
VICTIM_TX_ID = "victim-1"
BOT_NAME = "bot"
BOT_GAS_COST_USDC = 20.0
COMMITTEE_N = 5
COMMITTEE_T = 3


@dataclass
class ScenarioResult:
    amount: float
    slippage: float
    encrypted: bool
    collusion: bool
    seed: int
    victim_status: str
    victim_received: float      # ETH；交易失敗時為 0
    victim_baseline: float      # 沒被攻擊時應拿到的 ETH
    loss_eth: float             # 交易失敗時為 0（沒成交，USDC 仍在手上）
    loss_pct: float
    attacker_profit: float      # USDC，已扣 gas；沒有攻擊或攻擊回滾時為 0
    block: BlockRecord
    bot_logs: list[str]
    bot_decisions: list[BotDecision]
    mempool_view: list[MempoolEntry]                          # 攻擊者看到的 mempool
    committee: list[int] = field(default_factory=list)        # 順序承諾後正常解密的委員
    colluding_members: list[int] = field(default_factory=list)  # 把份額交給攻擊者的委員


def attacker_profit_from_record(record: BlockRecord, bot_name: str, gas_cost_usdc: float) -> float:
    """從區塊紀錄算出攻擊者的實際利潤：賣回收到的 USDC − 先買花掉的 USDC − 成功交易的 gas。"""
    profit = 0.0
    for r in record.results:
        if r.sender != bot_name or r.status != SUCCESS:
            continue
        if r.token_in == USDC:
            profit -= r.amount_in
        elif r.token_in == ETH:
            profit += r.amount_out
        profit -= gas_cost_usdc
    return profit


def run_scenario(amount: float = 20_000, slippage: float = 0.01, encrypted: bool = False,
                 collusion: bool = False, seed: int = 0) -> ScenarioResult:
    """從預設池子開始跑一個區塊：受害者下單 → 機器人偵測 → 送 bundle → 排序、承諾、解密、執行。

    seed 決定委員會金鑰、密文、串通的委員、委員的回應順序，結果完全可重現。
    collusion=True 時，隨機 3 位委員把份額交給攻擊機器人（明文交易時串通沒有影響）。
    """
    rng = random.Random(seed)
    pool = default_pool()
    mempool = Mempool()
    committee = Committee(COMMITTEE_N, COMMITTEE_T, rng=rng)
    board = CommitmentBoard()

    victim = Victim(VICTIM_NAME, amount, slippage)
    victim_tx = victim.make_tx(pool, VICTIM_TX_ID, pk=committee.pk if encrypted else None, rng=rng)
    baseline = pool.quote(USDC, amount)
    mempool.submit(victim_tx)
    view = mempool.view()

    colluders = sorted(rng.sample(sorted(committee.members), COMMITTEE_T)) if collusion else []
    bot = SandwichBot(gas_cost_usdc=BOT_GAS_COST_USDC, name=BOT_NAME,
                      stolen_shares=committee.shares_of(colluders) if collusion else None,
                      threshold_t=COMMITTEE_T)
    bundles = bot.act(mempool, pool)

    block = Builder().build(mempool, bundles)
    record = execute_block(block, pool, committee=committee, board=board, rng=rng)

    v = record.result(VICTIM_TX_ID)
    if v.status == SUCCESS:
        received = v.amount_out
        loss = baseline - received
    else:
        received, loss = 0.0, 0.0

    return ScenarioResult(
        amount=amount, slippage=slippage, encrypted=encrypted, collusion=collusion, seed=seed,
        victim_status=v.status,
        victim_received=received,
        victim_baseline=baseline,
        loss_eth=loss,
        loss_pct=loss / baseline * 100 if baseline > 0 else 0.0,
        attacker_profit=attacker_profit_from_record(record, BOT_NAME, BOT_GAS_COST_USDC),
        block=record,
        bot_logs=list(bot.logs),
        bot_decisions=list(bot.decisions),
        mempool_view=view,
        committee=list(record.decrypted_by),
        colluding_members=colluders,
    )


# ---------------------------------------------------------------------------
# 多人模擬（圖四）
# ---------------------------------------------------------------------------

POP_AMOUNT_RANGE = (1_000.0, 50_000.0)   # 每位使用者的交易大小（USDC），均勻分布
POP_SLIPPAGE_RANGE = (0.005, 0.05)       # 每位使用者的滑價容忍度，均勻分布


@dataclass(frozen=True)
class PopulationUser:
    """一個區塊裡的那位隨機使用者。

    u 是這位使用者的「加密傾向」：加密比例為 rate 時，u < rate 的人選擇加密。
    同一個 seed 下，不同加密比例用的是同一批使用者，只差在誰加密（共同隨機數），
    比例越高、加密的人越多，曲線之間的差異只來自加密與否，不是來自抽到不同的人。
    """

    block: int
    amount: float
    slippage: float
    u: float
    seed: int   # 這個區塊 run_scenario 用的 seed

    def encrypts(self, rate: float) -> bool:
        return self.u < rate


@dataclass(frozen=True)
class BlockOutcome:
    block: int
    amount: float
    slippage: float
    encrypted: bool
    sandwiched: bool
    victim_status: str
    loss_eth: float
    loss_pct: float
    attacker_profit: float


@dataclass
class PopulationResult:
    encrypt_rate: float
    n_blocks: int
    seed: int
    blocks: list[BlockOutcome]

    @property
    def total_attacker_profit(self) -> float:
        return sum(b.attacker_profit for b in self.blocks)

    @property
    def n_encrypted(self) -> int:
        return sum(b.encrypted for b in self.blocks)

    @property
    def n_sandwiched(self) -> int:
        return sum(b.sandwiched for b in self.blocks)

    @property
    def mean_loss_pct_unencrypted(self) -> float | None:
        """未加密使用者的平均損失（%）；沒有未加密的人時為 None。"""
        xs = [b.loss_pct for b in self.blocks if not b.encrypted]
        return sum(xs) / len(xs) if xs else None

    @property
    def mean_loss_pct_all(self) -> float:
        return sum(b.loss_pct for b in self.blocks) / len(self.blocks) if self.blocks else 0.0


def population_users(n_blocks: int, seed: int) -> list[PopulationUser]:
    rng = random.Random(seed)
    return [PopulationUser(block=b, amount=rng.uniform(*POP_AMOUNT_RANGE),
                           slippage=rng.uniform(*POP_SLIPPAGE_RANGE), u=rng.random(),
                           seed=rng.getrandbits(32))
            for b in range(n_blocks)]


def simulate_block(user: PopulationUser, encrypted: bool) -> BlockOutcome:
    """一個區塊：從預設池子開始（可以想成套利者在區塊之間把價格拉回 2,000），
    這位使用者下單，機器人照常偵測、攻擊。完整走 run_scenario 的流程，加密時也真的加解密。"""
    res = run_scenario(user.amount, user.slippage, encrypted=encrypted, collusion=False, seed=user.seed)
    sandwiched = any(r.sender == BOT_NAME and r.status == SUCCESS for r in res.block.results)
    return BlockOutcome(block=user.block, amount=user.amount, slippage=user.slippage,
                        encrypted=encrypted, sandwiched=sandwiched, victim_status=res.victim_status,
                        loss_eth=res.loss_eth, loss_pct=res.loss_pct,
                        attacker_profit=res.attacker_profit)


def _simulate_job(job: tuple[PopulationUser, bool]) -> BlockOutcome:
    return simulate_block(*job)


def run_population_sweep(n_blocks: int, encrypt_rates: Iterable[float], seed: int = 0,
                         workers: int = 1,
                         progress: Callable[[int, int], None] | None = None) -> list[PopulationResult]:
    """多個加密比例一起跑。每個區塊彼此獨立，所以每位使用者「加密」和「不加密」的結果各只需模擬一次，
    所有比例共用；workers > 1 時用多個行程平行模擬（Windows 上呼叫端要放在 if __name__ == "__main__" 底下）。"""
    rates = list(encrypt_rates)
    users = population_users(n_blocks, seed)
    jobs = sorted({(u, u.encrypts(r)) for r in rates for u in users}, key=lambda j: (j[0].block, j[1]))

    outcomes: dict[tuple[PopulationUser, bool], BlockOutcome] = {}
    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for k, (job, out) in enumerate(zip(jobs, ex.map(_simulate_job, jobs, chunksize=4)), 1):
                outcomes[job] = out
                if progress:
                    progress(k, len(jobs))
    else:
        for k, job in enumerate(jobs, 1):
            outcomes[job] = _simulate_job(job)
            if progress:
                progress(k, len(jobs))

    return [PopulationResult(encrypt_rate=r, n_blocks=n_blocks, seed=seed,
                             blocks=[outcomes[(u, u.encrypts(r))] for u in users])
            for r in rates]


def run_population(n_blocks: int = 1_000, encrypt_rate: float = 0.5, seed: int = 0,
                   workers: int = 1) -> PopulationResult:
    """每個區塊一位隨機使用者（交易大小、滑價隨機），以 encrypt_rate 的機率選擇加密。"""
    return run_population_sweep(n_blocks, [encrypt_rate], seed=seed, workers=workers)[0]


# ---------------------------------------------------------------------------
# 解密訊息數（圖三）
# ---------------------------------------------------------------------------

def measure_decrypt_messages(n: int, t: int, batch_size: int, all_members: bool = False,
                             seed: int = 0) -> int:
    """實際執行天真版門檻解密，回傳全域計數器數到的 partial_decrypt 次數（= 委員送出的訊息數）。

    一批 batch_size 筆加密交易，每一筆都要委員各自送出部分解密：
      all_members=False：剛好 t 位委員回應（本專案鏈上的做法），每筆 t 則
      all_members=True ：n 位委員全部回應，每筆 n 則
    每筆都會合併、解密並核對明文，確保數到的是真的能解開的流程。
    """
    rng = random.Random(seed)
    pk, shares, _ = th.keygen(n, t, rng)
    batch = []
    for k in range(batch_size):
        aad = th.encode_aad(f"tx-{k}", "user", 1.0)
        msg = json.dumps({"k": k}, sort_keys=True).encode("utf-8")
        batch.append((aad, msg, th.encrypt(pk, msg, aad, rng)))

    start = th.get_partial_decrypt_count()
    for aad, msg, ct in batch:
        who = range(1, n + 1) if all_members else sorted(rng.sample(range(1, n + 1), t))
        partials = {i: th.partial_decrypt(shares[i], ct.c1) for i in who}
        K = th.combine({i: partials[i] for i in sorted(partials)[:t]}, t)
        if th.decrypt(K, ct, aad) != msg:
            raise AssertionError("門檻解密結果與明文不符")
    return th.get_partial_decrypt_count() - start
