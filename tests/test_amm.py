"""amm.py 的測試：Uniswap v2 公式、手續費、滑價保護、投影片例子。"""

import pytest

from mev.amm import (
    DEFAULT_FEE,
    DEFAULT_RESERVE_ETH,
    DEFAULT_RESERVE_USDC,
    ETH,
    USDC,
    Pool,
    SlippageError,
    default_pool,
    get_amount_out,
)

REL = 1e-9  # 專案規定的浮點數相對誤差


# ---------------------------------------------------------------------------
# 投影片例子（fee = 0）
# ---------------------------------------------------------------------------

def test_fee0_victim_alone_gets_9_0909_eth():
    pool = Pool(100, 200_000, fee=0)
    out = pool.swap(USDC, 20_000, min_out=0)
    # 精確值 = 20000·100 / 220000 = 100/11
    assert out == pytest.approx(100 / 11, rel=REL)
    assert round(out, 4) == 9.0909


def test_fee0_sandwich_reproduces_slide_numbers():
    pool = Pool(100, 200_000, fee=0)

    # ① 攻擊者先買 20,000 USDC
    e1 = pool.swap(USDC, 20_000)
    assert e1 == pytest.approx(100 / 11, rel=REL)

    # ② 受害者用 20,000 USDC 買
    victim_out = pool.swap(USDC, 20_000)
    assert victim_out == pytest.approx(250 / 33, rel=REL)
    assert round(victim_out, 4) == 7.5758

    # ③ 攻擊者把 e1 全部賣回
    u = pool.swap(ETH, e1)
    profit = u - 20_000
    # 精確值 = 72,000,000 / 3,050 − 20,000
    assert profit == pytest.approx(72_000_000 / 3_050 - 20_000, rel=REL)
    assert round(profit, 1) == 3606.6


# ---------------------------------------------------------------------------
# 公式與報價
# ---------------------------------------------------------------------------

def test_default_pool_parameters():
    pool = default_pool()
    assert pool.reserve_eth == DEFAULT_RESERVE_ETH == 100
    assert pool.reserve_usdc == DEFAULT_RESERVE_USDC == 200_000
    assert pool.fee == DEFAULT_FEE == 0.003
    assert pool.spot_price() == pytest.approx(2000, rel=REL)


def test_quote_matches_hand_computed_value_with_fee():
    pool = default_pool()
    # 20000·0.997·100 / (200000 + 20000·0.997) = 1,994,000 / 219,940
    assert pool.quote(USDC, 20_000) == pytest.approx(1_994_000 / 219_940, rel=REL)


def test_quote_eth_to_usdc_direction():
    pool = default_pool()
    # 1·0.997·200000 / (100 + 0.997)
    expected = 0.997 * 200_000 / 100.997
    assert pool.quote(ETH, 1) == pytest.approx(expected, rel=REL)


def test_get_amount_out_pure_function():
    assert get_amount_out(20_000, 200_000, 100, 0) == pytest.approx(100 / 11, rel=REL)
    assert get_amount_out(0, 200_000, 100, 0.003) == 0.0


def test_quote_does_not_change_state():
    pool = default_pool()
    before = (pool.reserve_eth, pool.reserve_usdc)
    pool.quote(USDC, 50_000)
    pool.quote(ETH, 10)
    assert (pool.reserve_eth, pool.reserve_usdc) == before


def test_swap_returns_quote_and_updates_reserves():
    pool = default_pool()
    q = pool.quote(USDC, 10_000)
    out = pool.swap(USDC, 10_000)
    assert out == pytest.approx(q, rel=REL)
    # 手續費留在池中：輸入端加上完整的 amount_in
    assert pool.reserve_usdc == pytest.approx(210_000, rel=REL)
    assert pool.reserve_eth == pytest.approx(100 - q, rel=REL)


def test_zero_amount_returns_zero():
    pool = default_pool()
    assert pool.quote(USDC, 0) == 0.0


# ---------------------------------------------------------------------------
# 不變量 k
# ---------------------------------------------------------------------------

def test_k_strictly_increases_with_fee():
    pool = default_pool()
    trades = [(USDC, 20_000), (ETH, 5), (USDC, 1_000), (ETH, 0.5), (USDC, 50_000)]
    for token_in, amount in trades:
        k_before = pool.k
        pool.swap(token_in, amount)
        assert pool.k > k_before


def test_k_constant_without_fee():
    pool = Pool(100, 200_000, fee=0)
    k0 = pool.k
    for token_in, amount in [(USDC, 20_000), (ETH, 5), (USDC, 3_000)]:
        pool.swap(token_in, amount)
        assert pool.k == pytest.approx(k0, rel=REL)


# ---------------------------------------------------------------------------
# 滑價保護
# ---------------------------------------------------------------------------

def test_slippage_error_leaves_state_unchanged():
    pool = default_pool()
    before = (pool.reserve_eth, pool.reserve_usdc)
    q = pool.quote(USDC, 20_000)
    with pytest.raises(SlippageError) as exc_info:
        pool.swap(USDC, 20_000, min_out=q * 1.0001)
    assert (pool.reserve_eth, pool.reserve_usdc) == before

    err = exc_info.value
    assert err.token_in == USDC
    assert err.amount_in == 20_000
    assert err.amount_out == pytest.approx(q, rel=REL)
    assert err.min_out == pytest.approx(q * 1.0001, rel=REL)


def test_min_out_exactly_equal_succeeds():
    """amount_out == min_out 時要成交（M1 的 x_max 邊界依賴這點）。"""
    pool = default_pool()
    q = pool.quote(USDC, 20_000)
    assert pool.swap(USDC, 20_000, min_out=q) == q


# ---------------------------------------------------------------------------
# copy 與輸入檢查
# ---------------------------------------------------------------------------

def test_copy_is_independent():
    pool = default_pool()
    clone = pool.copy()
    clone.swap(USDC, 30_000)
    assert pool.reserve_usdc == 200_000
    assert pool.reserve_eth == 100
    assert clone.fee == pool.fee
    assert clone.reserve_usdc == pytest.approx(230_000, rel=REL)


@pytest.mark.parametrize("token", ["BTC", "eth", ""])
def test_invalid_token_raises(token):
    with pytest.raises(ValueError):
        default_pool().quote(token, 1)


def test_negative_amount_raises():
    with pytest.raises(ValueError):
        default_pool().swap(USDC, -1)


@pytest.mark.parametrize(
    "reserve_eth, reserve_usdc, fee",
    [(0, 1, 0.003), (1, 0, 0.003), (-1, 1, 0.003), (1, 1, -0.01), (1, 1, 1.0)],
)
def test_invalid_pool_parameters(reserve_eth, reserve_usdc, fee):
    with pytest.raises(ValueError):
        Pool(reserve_eth, reserve_usdc, fee)
