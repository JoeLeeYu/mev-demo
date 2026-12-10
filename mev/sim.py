"""三幕情境（與 M5 的多人模擬）。

app.py 和實驗腳本只透過這裡取得結果，不直接操作 Pool、Mempool、Builder。

  第一幕 encrypted=False                 ：明文進 mempool，被三明治攻擊
  第二幕 encrypted=True,  collusion=False：加密進 mempool，機器人看不懂，順序承諾後才解密
  第三幕 encrypted=True,  collusion=True ：3 位委員把份額交給機器人，排序前就被解開，攻擊又成功
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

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
