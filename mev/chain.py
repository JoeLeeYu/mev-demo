"""鏈的模擬：Tx、Mempool、Bundle、Builder、Block 執行。

區塊流程（先承諾順序，再解密）：
  1. 排序：Builder 決定最終順序（加密交易此時仍是密文）
  2. 承諾：公開 order_commitment
  3. 部分解密：委員確認承諾已公開後才交出部分解密（M3 實作）
  4. 合併並執行：依承諾的順序在 Pool 上執行

M1 只處理明文交易；加密交易在 M3 之前一律標記為 failed。
"""

from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Any, Union

from mev.amm import Pool, SlippageError

SWAP = "swap"
TRANSFER = "transfer"
KINDS = (SWAP, TRANSFER)

SUCCESS = "success"
FAILED = "failed"


# ---------------------------------------------------------------------------
# 交易
# ---------------------------------------------------------------------------

@dataclass
class Tx:
    """一筆交易。

    加密交易的 payload 必須是 None，執行時才由解密結果還原；
    kind 也屬於秘密內容，可以是 None。
    ciphertext 需要支援 len()（M1 用 bytes，M2 的 Ciphertext 會實作 __len__）。
    """

    tx_id: str
    sender: str
    kind: str | None
    payload: dict | None
    fee_bid: float
    encrypted: bool = False
    ciphertext: Any = None

    def __post_init__(self) -> None:
        if self.encrypted:
            if self.payload is not None:
                raise ValueError(f"{self.tx_id}：加密交易的 payload 必須是 None")
            if self.ciphertext is None:
                raise ValueError(f"{self.tx_id}：加密交易缺少 ciphertext")
            if self.kind is not None and self.kind not in KINDS:
                raise ValueError(f"{self.tx_id}：未知的交易類型 {self.kind!r}")
        else:
            if self.kind not in KINDS:
                raise ValueError(f"{self.tx_id}：未知的交易類型 {self.kind!r}")
            if self.payload is None:
                raise ValueError(f"{self.tx_id}：明文交易必須有 payload")


@dataclass(frozen=True)
class MempoolEntry:
    """攻擊者從 mempool 看得到的內容。加密交易只有 metadata。"""

    tx_id: str
    sender: str
    fee_bid: float
    encrypted: bool
    kind: str | None
    payload: dict | None
    ciphertext_len: int | None


class Mempool:
    """公開的待處理交易池，依送達順序保存。"""

    def __init__(self) -> None:
        self._txs: dict[str, Tx] = {}

    def submit(self, tx: Tx) -> None:
        if tx.tx_id in self._txs:
            raise ValueError(f"tx_id 重複：{tx.tx_id}")
        self._txs[tx.tx_id] = tx

    def view(self) -> list[MempoolEntry]:
        """攻擊者視角：明文給完整內容（深拷貝），加密只給 metadata。"""
        entries = []
        for tx in self._txs.values():
            if tx.encrypted:
                entries.append(MempoolEntry(
                    tx_id=tx.tx_id, sender=tx.sender, fee_bid=tx.fee_bid, encrypted=True,
                    kind=None, payload=None, ciphertext_len=len(tx.ciphertext),
                ))
            else:
                entries.append(MempoolEntry(
                    tx_id=tx.tx_id, sender=tx.sender, fee_bid=tx.fee_bid, encrypted=False,
                    kind=tx.kind, payload=copy.deepcopy(tx.payload), ciphertext_len=None,
                ))
        return entries

    def get(self, tx_id: str) -> Tx | None:
        return self._txs.get(tx_id)

    def pending(self) -> list[Tx]:
        """依送達順序回傳所有交易（給 Builder 用）。"""
        return list(self._txs.values())

    def __len__(self) -> int:
        return len(self._txs)


# ---------------------------------------------------------------------------
# Bundle
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TxRef:
    """在 bundle 中引用 mempool 裡的交易（例如受害者的交易）。"""

    tx_id: str


@dataclass
class Bundle:
    """必須照順序、原子性執行的一組交易。透過私有管道直接交給 Builder，不進公開 mempool。"""

    bundle_id: str
    sender: str
    items: list[Union[Tx, TxRef]]

    def total_bid(self) -> float:
        """整組的總出價。只有在 TxRef 都換成 Tx 之後才有意義。"""
        return sum(it.fee_bid for it in self.items if isinstance(it, Tx))


# ---------------------------------------------------------------------------
# 順序承諾
# ---------------------------------------------------------------------------

def compute_order_commitment(tx_ids: list[str]) -> str:
    """order_commitment = SHA256(tx_id_1 ‖ tx_id_2 ‖ …)。

    每個 tx_id 前面加 4 bytes 的長度前綴，避免串接歧義
    （例如 "ab"+"c" 和 "a"+"bc" 直接串接會一樣）。
    """
    h = hashlib.sha256()
    for tx_id in tx_ids:
        b = tx_id.encode("utf-8")
        h.update(len(b).to_bytes(4, "big"))
        h.update(b)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

Unit = Union[Tx, Bundle]


@dataclass
class Block:
    """Builder 決定好的區塊：順序和承諾都已固定。"""

    units: list[Unit]
    order: list[str]
    order_commitment: str
    builder_log: list[str] = field(default_factory=list)


def _unit_txs(unit: Unit) -> list[Tx]:
    return list(unit.items) if isinstance(unit, Bundle) else [unit]


class Builder:
    """排序規則：
    - 一般交易依 fee_bid 由高到低
    - Bundle 視為一個單位，用整組的總出價參與排序，內部順序不變
    - 出價相同時依送達順序（mempool 交易先於 bundle）
    - Bundle 引用的交易不會在 bundle 外重複出現
    """

    def build(self, mempool: Mempool, bundles: list[Bundle] | tuple = ()) -> Block:
        log: list[str] = []
        pending = mempool.pending()
        by_id = {tx.tx_id: tx for tx in pending}

        # 1. 把 TxRef 換成實際交易
        resolved: list[tuple[int, Bundle]] = []  # (送達順序, bundle)
        for idx, b in enumerate(bundles):
            items: list[Tx] = []
            problem = None
            for it in b.items:
                if isinstance(it, TxRef):
                    tx = by_id.get(it.tx_id)
                    if tx is None:
                        problem = f"引用的交易 {it.tx_id} 不在 mempool 中"
                        break
                    items.append(tx)
                else:
                    if it.tx_id in by_id:
                        problem = f"自帶交易 {it.tx_id} 和 mempool 中的交易 tx_id 重複"
                        break
                    items.append(it)
            ids = [tx.tx_id for tx in items]
            if problem is None and len(set(ids)) != len(ids):
                problem = "bundle 內有重複的交易"
            if problem:
                log.append(f"丟棄 bundle {b.bundle_id}：{problem}")
                continue
            resolved.append((idx, Bundle(b.bundle_id, b.sender, items)))

        # 2. 衝突處理：同一筆交易被多個 bundle 引用時，留總出價高的
        resolved.sort(key=lambda pair: -pair[1].total_bid())  # 穩定排序，平手時維持送達順序
        claimed: set[str] = set()
        accepted: list[tuple[int, Bundle]] = []
        for idx, b in resolved:
            ids = {tx.tx_id for tx in b.items}
            if ids & claimed:
                log.append(f"丟棄 bundle {b.bundle_id}：和出價更高的 bundle 衝突（{', '.join(sorted(ids & claimed))}）")
                continue
            claimed |= ids
            accepted.append((idx, b))
            log.append(f"收下 bundle {b.bundle_id}（{b.sender}），總出價 {b.total_bid():,.2f}")
        accepted.sort(key=lambda pair: pair[0])  # 恢復送達順序

        # 3. 一般交易與 bundle 一起依出價排序（穩定排序：平手時 mempool 交易在前，各自依送達順序）
        loose = [tx for tx in pending if tx.tx_id not in claimed]
        candidates: list[Unit] = [*loose, *(b for _, b in accepted)]
        units = sorted(candidates, key=lambda u: -(u.total_bid() if isinstance(u, Bundle) else u.fee_bid))

        order = [tx.tx_id for u in units for tx in _unit_txs(u)]
        commitment = compute_order_commitment(order)
        log.append(f"區塊順序已決定，共 {len(order)} 筆交易，order_commitment = {commitment[:16]}…")
        return Block(units=units, order=order, order_commitment=commitment, builder_log=log)


# ---------------------------------------------------------------------------
# 區塊執行
# ---------------------------------------------------------------------------

@dataclass
class TxResult:
    tx_id: str
    sender: str
    kind: str | None
    status: str
    token_in: str | None = None
    amount_in: float | None = None
    amount_out: float | None = None
    min_out: float | None = None
    error: str | None = None
    bundle_id: str | None = None
    encrypted: bool = False
    decrypted: bool = False


@dataclass
class BlockRecord:
    """區塊執行紀錄，給 UI 和報告使用。"""

    order: list[str]
    order_commitment: str
    results: list[TxResult]
    decrypted_by: list[int]
    pool_before: tuple[float, float]  # (ETH, USDC)
    pool_after: tuple[float, float]
    builder_log: list[str]

    def result(self, tx_id: str) -> TxResult:
        for r in self.results:
            if r.tx_id == tx_id:
                return r
        raise KeyError(tx_id)


def _apply_tx(tx: Tx, pool: Pool, bundle_id: str | None) -> TxResult:
    """執行一筆交易，永不丟出例外；失敗時池子不變。"""
    res = TxResult(tx_id=tx.tx_id, sender=tx.sender, kind=tx.kind, status=FAILED,
                   bundle_id=bundle_id, encrypted=tx.encrypted)

    if tx.encrypted and tx.payload is None:
        res.error = "加密交易：門檻解密尚未實作（M3）"
        return res

    if tx.kind == TRANSFER:
        # 本專案沒有帳戶餘額模型，轉帳只記錄、不改變池子
        res.status = SUCCESS
        return res

    p = tx.payload
    try:
        res.token_in = p["token_in"]
        res.amount_in = float(p["amount_in"])
        res.min_out = float(p.get("min_out", 0.0))
    except (KeyError, TypeError, ValueError):
        res.error = "payload 格式錯誤"
        return res

    try:
        res.amount_out = pool.swap(res.token_in, res.amount_in, res.min_out)
        res.status = SUCCESS
    except SlippageError as e:
        res.error = str(e)
    except ValueError as e:
        res.error = f"交易參數錯誤：{e}"
    return res


def execute_block(block: Block, pool: Pool) -> BlockRecord:
    """依承諾的順序在 pool 上執行（會直接改變 pool）。

    一般交易失敗只影響自己；bundle 中任一筆失敗，整組回滾、池子狀態還原。
    """
    pool_before = (pool.reserve_eth, pool.reserve_usdc)
    results: list[TxResult] = []

    for unit in block.units:
        if isinstance(unit, Tx):
            results.append(_apply_tx(unit, pool, None))
            continue

        snapshot = (pool.reserve_eth, pool.reserve_usdc)
        group = []
        failed = None
        for tx in unit.items:
            r = _apply_tx(tx, pool, unit.bundle_id)
            group.append(r)
            if r.status == FAILED:
                failed = r
                break
        if failed is not None:
            pool.reserve_eth, pool.reserve_usdc = snapshot
            reason = f"bundle {unit.bundle_id} 回滾：{failed.tx_id} 失敗（{failed.error}）"
            group = []
            for tx in unit.items:
                p = tx.payload or {}
                group.append(TxResult(tx_id=tx.tx_id, sender=tx.sender, kind=tx.kind,
                                      status=FAILED, token_in=p.get("token_in"),
                                      amount_in=p.get("amount_in"), min_out=p.get("min_out"),
                                      error=reason, bundle_id=unit.bundle_id,
                                      encrypted=tx.encrypted))
        results.extend(group)

    executed = [r.tx_id for r in results]
    assert executed == block.order, "執行順序必須和承諾的順序一致"

    return BlockRecord(
        order=list(block.order),
        order_commitment=block.order_commitment,
        results=results,
        decrypted_by=[],
        pool_before=pool_before,
        pool_after=(pool.reserve_eth, pool.reserve_usdc),
        builder_log=list(block.builder_log),
    )
