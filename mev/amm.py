"""交易池：Uniswap v2 的 x·y = k 加手續費。

金額一律用 float。真實 Uniswap 用整數加最小單位（wei），這個差異會在報告中註明。
"""

from __future__ import annotations

ETH = "ETH"
USDC = "USDC"
TOKENS = (ETH, USDC)

DEFAULT_RESERVE_ETH = 100.0
DEFAULT_RESERVE_USDC = 200_000.0
DEFAULT_FEE = 0.003


class SlippageError(Exception):
    """成交量低於 min_out（超過滑價容忍度）。丟出時池子狀態保證沒有改變。"""

    def __init__(self, token_in: str, amount_in: float, amount_out: float, min_out: float):
        self.token_in = token_in
        self.amount_in = amount_in
        self.amount_out = amount_out
        self.min_out = min_out
        super().__init__(
            f"滑價超過容忍度：用 {amount_in:,.6f} {token_in} 交換，"
            f"預期至少 {min_out:,.6f}，實際只有 {amount_out:,.6f}"
        )


def get_amount_out(amount_in: float, reserve_in: float, reserve_out: float, fee: float) -> float:
    """Uniswap v2 公式（純函式，不碰任何狀態）。

    amount_out = amount_in·(1 − fee)·R_out / (R_in + amount_in·(1 − fee))
    """
    if amount_in < 0:
        raise ValueError(f"amount_in 不可為負數：{amount_in}")
    if amount_in == 0:
        return 0.0
    effective_in = amount_in * (1 - fee)
    return effective_in * reserve_out / (reserve_in + effective_in)


class Pool:
    """ETH/USDC 交易池。"""

    def __init__(self, reserve_eth: float, reserve_usdc: float, fee: float = DEFAULT_FEE):
        if reserve_eth <= 0 or reserve_usdc <= 0:
            raise ValueError(f"存量必須大於 0：ETH={reserve_eth}, USDC={reserve_usdc}")
        if not 0 <= fee < 1:
            raise ValueError(f"手續費必須在 [0, 1) 之間：{fee}")
        self.reserve_eth = float(reserve_eth)
        self.reserve_usdc = float(reserve_usdc)
        self.fee = float(fee)

    # --- 內部工具 ---------------------------------------------------------

    def _reserves(self, token_in: str) -> tuple[float, float]:
        """回傳 (R_in, R_out)。"""
        if token_in == USDC:
            return self.reserve_usdc, self.reserve_eth
        if token_in == ETH:
            return self.reserve_eth, self.reserve_usdc
        raise ValueError(f"未知的代幣：{token_in!r}，只接受 {TOKENS}")

    # --- 公開方法 ---------------------------------------------------------

    def quote(self, token_in: str, amount_in: float) -> float:
        """只計算能換到多少，不改變狀態。"""
        reserve_in, reserve_out = self._reserves(token_in)
        return get_amount_out(amount_in, reserve_in, reserve_out, self.fee)

    def swap(self, token_in: str, amount_in: float, min_out: float = 0.0) -> float:
        """實際成交並改變存量。

        amount_out < min_out 時丟出 SlippageError；檢查在寫入狀態之前，所以失敗時池子不變。
        amount_out == min_out 視為成交。手續費留在池中（輸入端加上完整的 amount_in），所以 k 只增不減。
        """
        amount_out = self.quote(token_in, amount_in)
        if amount_out < min_out:
            raise SlippageError(token_in, amount_in, amount_out, min_out)

        if token_in == USDC:
            self.reserve_usdc += amount_in
            self.reserve_eth -= amount_out
        else:
            self.reserve_eth += amount_in
            self.reserve_usdc -= amount_out
        return amount_out

    def spot_price(self) -> float:
        """即時價格（USDC/ETH），不含手續費。"""
        return self.reserve_usdc / self.reserve_eth

    @property
    def k(self) -> float:
        return self.reserve_eth * self.reserve_usdc

    def copy(self) -> Pool:
        """獨立副本，給機器人模擬用。"""
        return Pool(self.reserve_eth, self.reserve_usdc, self.fee)

    def __repr__(self) -> str:
        return (
            f"Pool(ETH={self.reserve_eth:,.6f}, USDC={self.reserve_usdc:,.2f}, "
            f"fee={self.fee}, price={self.spot_price():,.2f})"
        )


def default_pool() -> Pool:
    """預設池子：100 ETH / 200,000 USDC，手續費 0.3%。"""
    return Pool(DEFAULT_RESERVE_ETH, DEFAULT_RESERVE_USDC, DEFAULT_FEE)
