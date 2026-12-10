"""三幕情境與多人模擬。

app.py 和實驗腳本只透過這裡取得結果，不直接操作 Pool、Mempool、Builder。
M1 只支援第一幕（明文）；加密與串通在 M3 加入。
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from mev.actors import BotDecision, SandwichBot, Victim
from mev.amm import ETH, USDC, default_pool
from mev.chain import SUCCESS, BlockRecord, Builder, Mempool, execute_block

VICTIM_NAME = "victim"
VICTIM_TX_ID = "victim-1"
BOT_NAME = "bot"
BOT_GAS_COST_USDC = 20.0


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
    committee: list[int] = field(default_factory=list)  # 參與解密的委員（M3）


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
    """從預設池子開始跑一個區塊：受害者下單 → 機器人偵測 → 送 bundle → 打包執行。

    seed 目前沒有用到（明文流程沒有隨機性），M3 的加密會用它產生可重現的隨機數。
    """
    if encrypted or collusion:
        raise NotImplementedError("加密交易與委員串通情境在 M3 實作")

    _rng = random.Random(seed)  # 預留給 M3
    pool = default_pool()
    mempool = Mempool()

    victim_tx = Victim(VICTIM_NAME, amount, slippage).make_tx(pool, VICTIM_TX_ID)
    baseline = pool.quote(USDC, amount)
    mempool.submit(victim_tx)

    bot = SandwichBot(gas_cost_usdc=BOT_GAS_COST_USDC, name=BOT_NAME)
    bundles = bot.act(mempool, pool)

    block = Builder().build(mempool, bundles)
    record = execute_block(block, pool)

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
    )
