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


# ---------------------------------------------------------------------------
# 第二幕、第三幕
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def act1():
    return run_scenario(20_000, 0.01, encrypted=False, collusion=False, seed=0)


@pytest.fixture(scope="module")
def act2():
    return run_scenario(20_000, 0.01, encrypted=True, collusion=False, seed=0)


@pytest.fixture(scope="module")
def act3():
    return run_scenario(20_000, 0.01, encrypted=True, collusion=True, seed=0)


def test_act2_encrypted_not_sandwiched(act2):
    assert act2.victim_status == "success"
    assert act2.victim_received == act2.victim_baseline  # 和沒被攻擊時完全相同
    assert act2.loss_eth == 0
    assert act2.attacker_profit == 0
    assert [r.sender for r in act2.block.results] == ["victim"]

    # mempool 裡只看得到密文
    entry = act2.mempool_view[0]
    assert entry.encrypted and entry.payload is None and entry.ciphertext is not None
    assert any("無法解析" in line for line in act2.bot_logs)

    # 順序承諾公開後，3 位委員正常解密
    assert len(act2.committee) == 3
    assert act2.colluding_members == []
    victim = act2.block.result("victim-1")
    assert victim.encrypted and victim.decrypted
    assert victim.decrypted_by == act2.committee


def test_act3_collusion_sandwiched_same_as_act1(act1, act3):
    assert len(act3.colluding_members) == 3
    assert any("串通" in line for line in act3.bot_logs)
    assert [r.sender for r in act3.block.results] == ["bot", "victim", "bot"]
    assert act3.attacker_profit > 0
    # 3 位委員一串通，加密就等於沒加：結果和第一幕完全相同
    assert act3.victim_received == act1.victim_received
    assert act3.attacker_profit == act1.attacker_profit
    # 受害者的交易仍是在順序承諾後由委員會解密執行
    assert act3.block.result("victim-1").decrypted
    assert len(act3.committee) == 3


def test_collusion_irrelevant_for_plaintext():
    plain = run_scenario(20_000, 0.01, encrypted=False, collusion=True, seed=0)
    assert plain.attacker_profit > 0
    assert plain.committee == []


def test_encrypted_scenario_is_reproducible():
    a = run_scenario(20_000, 0.01, True, True, seed=3)
    b = run_scenario(20_000, 0.01, True, True, seed=3)
    c = run_scenario(20_000, 0.01, True, True, seed=4)
    assert a.mempool_view[0].ciphertext == b.mempool_view[0].ciphertext
    assert a.colluding_members == b.colluding_members
    assert a.committee == b.committee
    assert a.block.order_commitment == b.block.order_commitment
    assert a.mempool_view[0].ciphertext != c.mempool_view[0].ciphertext


# ---------------------------------------------------------------------------
# 多人模擬（圖四）與解密訊息數（圖三）
# ---------------------------------------------------------------------------

from mev.sim import (measure_decrypt_messages, population_users, run_population,  # noqa: E402
                     run_population_sweep)


def test_population_users_reproducible_and_in_range():
    a, b = population_users(50, seed=3), population_users(50, seed=3)
    assert a == b
    assert a != population_users(50, seed=4)
    for u in a:
        assert 1_000 <= u.amount <= 50_000
        assert 0.005 <= u.slippage <= 0.05
        assert 0 <= u.u < 1


def test_population_no_encryption_matches_run_scenario():
    res = run_population(n_blocks=6, encrypt_rate=0.0, seed=1)
    assert res.n_encrypted == 0
    for u, b in zip(population_users(6, seed=1), res.blocks):
        single = run_scenario(u.amount, u.slippage, encrypted=False, collusion=False, seed=u.seed)
        assert b.attacker_profit == single.attacker_profit
        assert b.loss_pct == single.loss_pct
    assert res.total_attacker_profit > 0


def test_population_full_encryption_stops_attacks():
    res = run_population(n_blocks=3, encrypt_rate=1.0, seed=1)
    assert res.n_encrypted == 3
    assert res.total_attacker_profit == 0
    assert res.n_sandwiched == 0
    assert res.mean_loss_pct_unencrypted is None
    assert all(b.loss_pct == pytest.approx(0, abs=1e-9) for b in res.blocks)


def test_population_sweep_uses_same_users_across_rates():
    low, high = run_population_sweep(8, [0.25, 0.75], seed=2)
    for a, b in zip(low.blocks, high.blocks):
        assert (a.amount, a.slippage) == (b.amount, b.slippage)
        # 比例變高時，原本加密的人仍然加密
        assert not a.encrypted or b.encrypted
        if a.encrypted == b.encrypted:
            assert a == b


@pytest.mark.parametrize("n,t,B", [(3, 2, 2), (5, 3, 4)])
def test_measure_decrypt_messages_counts(n, t, B):
    assert measure_decrypt_messages(n, t, B, all_members=False, seed=0) == B * t
    assert measure_decrypt_messages(n, t, B, all_members=True, seed=0) == B * n
