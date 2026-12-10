"""三幕情境的測試。M1 只有第一幕（明文被夾）；第二、三幕在 M3 加入。"""

import pytest

from mev.amm import USDC, default_pool
from mev.sim import run_scenario


def test_act1_plaintext_gets_sandwiched():
    res = run_scenario(amount=20_000, slippage=0.01, encrypted=False, collusion=False, seed=0)

    assert res.victim_status == "success"
    assert res.victim_baseline == pytest.approx(default_pool().quote(USDC, 20_000), rel=1e-9)
    assert res.victim_received < res.victim_baseline
    assert res.loss_eth == pytest.approx(res.victim_baseline - res.victim_received, rel=1e-9)
    assert 0 < res.loss_pct <= 1.0 + 1e-9  # 損失不會超過滑價容忍度
    assert res.attacker_profit > 0
    assert res.attacker_profit == pytest.approx(res.bot_decisions[0].expected_profit, rel=1e-9)

    senders = [r.sender for r in res.block.results]
    assert senders == ["bot", "victim", "bot"]
    assert res.committee == []


def test_act1_small_trade_not_attacked():
    res = run_scenario(amount=100, slippage=0.005, encrypted=False, collusion=False, seed=0)
    assert res.attacker_profit == 0
    assert res.victim_received == pytest.approx(res.victim_baseline, rel=1e-9)
    assert res.loss_eth == pytest.approx(0, abs=1e-12)


def test_scenario_is_deterministic():
    a = run_scenario(20_000, 0.01, False, False, seed=7)
    b = run_scenario(20_000, 0.01, False, False, seed=7)
    assert a.victim_received == b.victim_received
    assert a.attacker_profit == b.attacker_profit
    assert a.block.order_commitment == b.block.order_commitment
