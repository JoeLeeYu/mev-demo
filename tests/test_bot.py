"""三明治攻擊機器人的測試：x_max 二分搜尋、封閉解、攻擊判斷、多受害者貪婪法。"""

import math

import pytest

from mev.actors import SandwichBot, Victim, find_x_max, sandwich_outcome
from mev.amm import ETH, USDC, Pool, SlippageError, default_pool
from mev.chain import SUCCESS, Builder, Mempool, Tx, TxRef, execute_block

REL = 1e-9
SIZES = [1_000, 5_000, 20_000, 50_000]
SLIPPAGES = [0.005, 0.01, 0.03, 0.10]


def closed_form_x_max(a, m, U, E):
    """fee = 0 的封閉解（CLAUDE.md 第 4.3 節）。"""
    k = U * E
    U1 = (-a + math.sqrt(a * a + 4 * k * a / m)) / 2
    return U1 - U


# ---------------------------------------------------------------------------
# x_max
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("a", SIZES)
@pytest.mark.parametrize("slippage", SLIPPAGES)
def test_x_max_matches_closed_form_when_fee_zero(a, slippage):
    pool = Pool(100, 200_000, fee=0)
    m = pool.quote(USDC, a) * (1 - slippage)
    x_max = find_x_max(a, m, pool.reserve_usdc, pool.reserve_eth, pool.fee)
    expected = closed_form_x_max(a, m, pool.reserve_usdc, pool.reserve_eth)
    assert x_max == pytest.approx(expected, rel=REL)


@pytest.mark.parametrize("a", SIZES)
@pytest.mark.parametrize("slippage", SLIPPAGES)
def test_x_max_is_exact_boundary_on_real_pool(a, slippage):
    pool = default_pool()
    m = pool.quote(USDC, a) * (1 - slippage)
    x_max = find_x_max(a, m, pool.reserve_usdc, pool.reserve_eth, pool.fee)

    # x_max：受害者剛好成交
    ok = pool.copy()
    ok.swap(USDC, x_max)
    assert ok.swap(USDC, a, min_out=m) >= m

    # x_max 再多一點：受害者失敗
    bad = pool.copy()
    bad.swap(USDC, x_max * (1 + 1e-6))
    with pytest.raises(SlippageError):
        bad.swap(USDC, a, min_out=m)


def test_x_max_none_when_victim_fails_anyway():
    pool = default_pool()
    m = pool.quote(USDC, 1_000) * 1.01  # 要求比報價還多，本來就不可能成交
    assert find_x_max(1_000, m, pool.reserve_usdc, pool.reserve_eth, pool.fee) is None


def test_sandwich_outcome_matches_real_pool_swaps():
    pool = default_pool()
    e1, v, u = sandwich_outcome(3_000, 20_000, pool.reserve_usdc, pool.reserve_eth, pool.fee)
    p = pool.copy()
    assert p.swap(USDC, 3_000) == e1
    assert p.swap(USDC, 20_000) == v
    assert p.swap(ETH, e1) == u


# ---------------------------------------------------------------------------
# 攻擊判斷
# ---------------------------------------------------------------------------

def submit_victim(mp, pool, tx_id, amount, slippage, fee_bid=5.0):
    tx = Victim(tx_id, amount, slippage, fee_bid).make_tx(pool, tx_id)
    mp.submit(tx)
    return tx


def test_bot_attacks_large_buy():
    pool = default_pool()
    mp = Mempool()
    submit_victim(mp, pool, "victim-1", 20_000, 0.01)
    bot = SandwichBot(gas_cost_usdc=20)
    bundles = bot.act(mp, pool)

    assert len(bundles) == 1
    items = bundles[0].items
    assert len(items) == 3
    assert isinstance(items[1], TxRef) and items[1].tx_id == "victim-1"
    front, back = items[0], items[2]
    assert front.payload["token_in"] == USDC
    assert back.payload["token_in"] == ETH
    assert front.fee_bid == back.fee_bid == 20

    d = bot.decisions[0]
    assert d.submitted
    assert d.expected_profit > 0
    assert d.x_star <= d.x_max
    assert front.payload["amount_in"] == d.x_star
    # 賣回設下保底：利潤不為正就讓整組回滾
    assert back.payload["min_out"] == pytest.approx(d.x_star + 2 * 20, rel=REL)
    assert any("最佳先買量" in line for line in bot.logs)


def test_bot_records_whether_x_star_is_boundary():
    pool = default_pool()
    mp = Mempool()
    submit_victim(mp, pool, "v", 20_000, 0.01)
    bot = SandwichBot()
    bot.act(mp, pool)
    d = bot.decisions[0]
    assert d.at_boundary == math.isclose(d.x_star, d.x_max, rel_tol=1e-6)
    assert any("x_max" in line for line in bot.logs)


def test_bot_skips_unprofitable_trade():
    pool = default_pool()
    mp = Mempool()
    submit_victim(mp, pool, "tiny", 100, 0.005)
    bot = SandwichBot(gas_cost_usdc=20)
    assert bot.act(mp, pool) == []
    assert bot.decisions[0].submitted is False
    assert any("利潤" in line for line in bot.logs)


def test_bot_skips_encrypted_tx():
    mp = Mempool()
    mp.submit(Tx("secret", "victim", None, None, 5.0, encrypted=True, ciphertext=b"\x00" * 96))
    bot = SandwichBot()
    assert bot.act(mp, default_pool()) == []
    assert any("加密" in line for line in bot.logs)
    assert any("放棄攻擊" in line for line in bot.logs)


def test_bot_skips_sell_orders_and_transfers():
    mp = Mempool()
    mp.submit(Tx("sell", "alice", "swap", {"token_in": ETH, "amount_in": 10.0, "min_out": 0.0}, 5.0))
    mp.submit(Tx("tr", "bob", "transfer", {"to": "carol", "token": USDC, "amount": 1.0}, 5.0))
    bot = SandwichBot()
    assert bot.act(mp, default_pool()) == []
    assert any("放棄攻擊" in line for line in bot.logs)


def test_bot_gives_up_on_empty_mempool():
    bot = SandwichBot()
    assert bot.act(Mempool(), default_pool()) == []
    assert any("沒有可解析" in line for line in bot.logs)


# ---------------------------------------------------------------------------
# 端到端：機器人的 bundle 實際上鏈
# ---------------------------------------------------------------------------

def test_bot_bundle_executes_and_profit_matches_expectation():
    pool = default_pool()
    mp = Mempool()
    submit_victim(mp, pool, "victim-1", 20_000, 0.01)
    bot = SandwichBot(gas_cost_usdc=20)
    bundles = bot.act(mp, pool)
    record = execute_block(Builder().build(mp, bundles), pool)

    assert all(r.status == SUCCESS for r in record.results)
    front, victim, back = record.results
    assert victim.tx_id == "victim-1"
    realized = back.amount_out - front.amount_in - 2 * 20
    assert realized == pytest.approx(bot.decisions[0].expected_profit, rel=REL)


def test_multiple_victims_greedy_single_bundle():
    pool = default_pool()
    mp = Mempool()
    # 每次夾擊都把後面受害者的滑價空間用掉，所以通常只有前幾筆攻擊得到；
    # 這組參數下 v-big、v-mid 會被夾，v-small 的滑價空間已經不夠
    slippage = 0.20
    sizes = {"v-small": 5_000, "v-big": 20_000, "v-mid": 10_000}
    for tx_id, amount in sizes.items():
        submit_victim(mp, pool, tx_id, amount, slippage)

    # 各自單獨被攻擊時的利潤，最大者應該最先處理
    standalone = {}
    for tx_id, amount in sizes.items():
        solo_mp = Mempool()
        submit_victim(solo_mp, pool, tx_id, amount, slippage)
        solo_bot = SandwichBot()
        solo_bot.act(solo_mp, pool)
        standalone[tx_id] = solo_bot.decisions[0].expected_profit
    best_first = max(standalone, key=standalone.get)

    bot = SandwichBot()
    bundles = bot.act(mp, pool)
    assert len(bundles) == 1
    refs = [it.tx_id for it in bundles[0].items if isinstance(it, TxRef)]
    assert refs == ["v-big", "v-mid"]
    assert refs[0] == best_first
    assert len(bundles[0].items) == 3 * len(refs)

    skipped = [d for d in bot.decisions if not d.submitted]
    assert [d.victim_tx_id for d in skipped] == ["v-small"]
    assert skipped[0].reason

    record = execute_block(Builder().build(mp, bundles), pool)
    assert all(r.status == SUCCESS for r in record.results if r.bundle_id is not None)
    expected_total = sum(d.expected_profit for d in bot.decisions if d.submitted)
    usdc_flow = sum(
        (r.amount_out if r.token_in == ETH else -r.amount_in)
        for r in record.results if r.sender == bot.name
    )
    realized = usdc_flow - bot.gas_cost_usdc * 2 * len(refs)
    assert realized == pytest.approx(expected_total, rel=REL)


# ---------------------------------------------------------------------------
# 第三幕：串通的機器人
# ---------------------------------------------------------------------------

def _encrypted_victim_setup(seed=21):
    import random as _random

    from mev.chain import Committee

    committee = Committee(5, 3, rng=_random.Random(seed))
    pool = default_pool()
    mp = Mempool()
    tx = Victim("victim", 20_000, 0.01).make_tx(pool, "victim-1", pk=committee.pk)
    mp.submit(tx)
    return committee, pool, mp


def test_honest_bot_cannot_read_encrypted_victim():
    committee, pool, mp = _encrypted_victim_setup()
    bot = SandwichBot()
    assert bot.act(mp, pool) == []
    assert any("無法解析" in line for line in bot.logs)


def test_colluding_bot_with_t_shares_attacks():
    committee, pool, mp = _encrypted_victim_setup()
    bot = SandwichBot(stolen_shares=committee.shares_of([1, 4, 5]), threshold_t=3)
    bundles = bot.act(mp, pool)
    assert len(bundles) == 1
    assert bot.colluded_tx_ids == ["victim-1"]
    assert any("串通" in line for line in bot.logs)

    record = execute_block(Builder().build(mp, bundles), pool, committee=committee)
    assert [r.sender for r in record.results] == ["bot", "victim", "bot"]
    assert all(r.status == SUCCESS for r in record.results)
    assert record.result("victim-1").decrypted


def test_colluding_bot_with_too_few_shares_gives_up():
    committee, pool, mp = _encrypted_victim_setup()
    bot = SandwichBot(stolen_shares=committee.shares_of([2, 3]), threshold_t=3)
    assert bot.act(mp, pool) == []
    assert any("不足門檻" in line for line in bot.logs)
