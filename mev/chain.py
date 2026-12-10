"""鏈的模擬：Tx、Mempool、Bundle、Builder、Block 執行。

區塊流程（先承諾順序，再解密）：
  1. 排序：Builder 決定最終順序（加密交易此時仍是密文）
  2. 承諾：公開 order_commitment
  3. 部分解密：委員確認承諾已公開、且交易在承諾的順序裡，才交出部分解密（附 DLEQ 證明）
  4. 合併並執行：湊滿 t 份合格的部分解密就合併、解密，依承諾的順序在 Pool 上執行
"""

from __future__ import annotations

import copy
import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any, Union

from mev import threshold as th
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
    """攻擊者從 mempool 看得到的內容。

    加密交易只有 metadata 和密文本身（密文本來就公開廣播，只是看不懂）；kind、payload 是 None。
    """

    tx_id: str
    sender: str
    fee_bid: float
    encrypted: bool
    kind: str | None
    payload: dict | None
    ciphertext_len: int | None
    ciphertext: Any = None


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
                    ciphertext=tx.ciphertext,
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
# 加密交易
# ---------------------------------------------------------------------------

def tx_aad(tx_id: str, sender: str, fee_bid: float) -> bytes:
    """加密交易的 AAD：把公開的 metadata 綁進認證標籤。"""
    return th.encode_aad(tx_id, sender, fee_bid)


def encrypt_tx(tx_id: str, sender: str, kind: str, payload: dict, fee_bid: float,
               pk: int, rng: random.Random | None = None) -> Tx:
    """用委員會的門檻公鑰加密交易內容。

    明文 = json.dumps({"kind", "payload"}, sort_keys=True) 的 UTF-8 bytes；kind 也屬於秘密內容。
    """
    if kind not in KINDS:
        raise ValueError(f"{tx_id}：未知的交易類型 {kind!r}")
    plaintext = json.dumps({"kind": kind, "payload": payload}, sort_keys=True).encode("utf-8")
    ct = th.encrypt(pk, plaintext, tx_aad(tx_id, sender, fee_bid), rng=rng)
    return Tx(tx_id=tx_id, sender=sender, kind=None, payload=None, fee_bid=fee_bid,
              encrypted=True, ciphertext=ct)


def decode_plaintext(plaintext: bytes) -> tuple[str, dict]:
    """把解密結果還原成 (kind, payload)；格式不對時丟出 ValueError。"""
    obj = json.loads(plaintext.decode("utf-8"))
    kind, payload = obj["kind"], obj["payload"]
    if kind not in KINDS or not isinstance(payload, dict):
        raise ValueError("解密內容格式錯誤")
    return kind, payload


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


class CommitmentBoard:
    """公告板：Builder 在這裡公開 order_commitment 和它對應的交易順序。"""

    def __init__(self) -> None:
        self._orders: dict[str, tuple[str, ...]] = {}

    def publish(self, commitment: str, order: list[str]) -> None:
        if compute_order_commitment(order) != commitment:
            raise ValueError("order_commitment 和公布的順序不一致")
        self._orders[commitment] = tuple(order)

    def is_published(self, commitment: str) -> bool:
        return commitment in self._orders

    def order_of(self, commitment: str) -> tuple[str, ...]:
        return self._orders[commitment]


# ---------------------------------------------------------------------------
# 委員會
# ---------------------------------------------------------------------------

class CommitteeRefusalError(Exception):
    """委員拒絕交出部分解密。"""


class CommitmentNotPublishedError(CommitteeRefusalError):
    """順序承諾尚未公開。"""


class TxNotCommittedError(CommitteeRefusalError):
    """要解密的交易不在已承諾的順序裡。"""


class CommitteeMember:
    def __init__(self, index: int, share: int, vk: int, malicious: bool = False):
        self.index = index
        self._share = share
        self.vk = vk
        self.malicious = malicious  # 測試用：交出錯誤的部分解密

    def partial_decrypt(self, tx: Tx, commitment: str, board: CommitmentBoard,
                        rng: random.Random | None = None) -> tuple[int, th.DLEQProof]:
        """先檢查順序承諾已公開、交易在承諾的順序裡，才交出 d_i 和 DLEQ 證明。"""
        if not board.is_published(commitment):
            raise CommitmentNotPublishedError(
                f"委員 {self.index}：順序承諾尚未公開，拒絕對 {tx.tx_id} 部分解密")
        if tx.tx_id not in board.order_of(commitment):
            raise TxNotCommittedError(
                f"委員 {self.index}：{tx.tx_id} 不在已承諾的順序裡，拒絕部分解密")
        d_i, proof = th.partial_decrypt_with_proof(self._share, tx.ciphertext.c1, rng)
        if self.malicious:
            d_i = d_i * th.G % th.P  # 交出錯誤的份額，DLEQ 會對不上
        return d_i, proof


@dataclass
class DecryptOutcome:
    ok: bool
    kind: str | None = None
    payload: dict | None = None
    used: list[int] = field(default_factory=list)
    rejected: list[int] = field(default_factory=list)
    error: str | None = None


class Committee:
    """n 位委員、門檻 t。金鑰由 dealer 產生（報告中說明真實系統用 DKG 或 Silent Setup）。"""

    def __init__(self, n: int = 5, t: int = 3, rng: random.Random | None = None):
        self.n, self.t = n, t
        self.pk, shares, self.vks = th.keygen(n, t, rng=rng)
        self.members = {i: CommitteeMember(i, shares[i], self.vks[i]) for i in shares}

    def shares_of(self, indices) -> dict[int, int]:
        """第三幕用：串通的委員把份額交給攻擊者。"""
        return {i: self.members[i]._share for i in indices}

    def decrypt_tx(self, tx: Tx, commitment: str, board: CommitmentBoard,
                   member_order: list[int], rng: random.Random | None = None) -> DecryptOutcome:
        """依 member_order 逐位收集部分解密，DLEQ 不通過的丟掉、找下一位補上，湊滿 t 份就合併解密。"""
        out = DecryptOutcome(ok=False)
        partials: dict[int, int] = {}
        try:
            c1 = tx.ciphertext.c1
        except AttributeError:
            out.error = "密文格式錯誤"
            return out

        for i in member_order:
            if len(partials) == self.t:
                break
            member = self.members[i]
            d_i, proof = member.partial_decrypt(tx, commitment, board, rng)
            if th.dleq_verify(member.vk, c1, d_i, proof):
                partials[i] = d_i
            else:
                out.rejected.append(i)

        out.used = sorted(partials)
        if len(partials) < self.t:
            out.error = f"合格的部分解密只有 {len(partials)} 份，不足門檻 {self.t}"
            return out
        try:
            K = th.combine(partials, self.t)
            plaintext = th.decrypt(K, tx.ciphertext, tx_aad(tx.tx_id, tx.sender, tx.fee_bid))
            out.kind, out.payload = decode_plaintext(plaintext)
        except th.DecryptionError:
            out.error = "解密失敗：密文被竄改或 metadata（tx_id、sender、fee_bid）被改過"
            return out
        except (ValueError, KeyError, UnicodeDecodeError):
            out.error = "解密內容格式錯誤"
            return out
        out.ok = True
        return out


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
    decrypted_by: list[int] = field(default_factory=list)
    # 這筆交易處理完後的池子存量 (ETH, USDC)；bundle 回滾時是回滾後的存量。給 UI 畫價格走勢
    pool_after: tuple[float, float] | None = None


@dataclass
class BlockRecord:
    """區塊執行紀錄，給 UI 和報告使用。"""

    order: list[str]
    order_commitment: str
    results: list[TxResult]
    decrypted_by: list[int]          # 這個區塊中參與解密的委員（聯集）
    rejected_members: list[int]      # DLEQ 驗證沒通過、被丟掉的委員
    pool_before: tuple[float, float]  # (ETH, USDC)
    pool_after: tuple[float, float]
    builder_log: list[str]
    decrypt_log: list[str]

    def result(self, tx_id: str) -> TxResult:
        for r in self.results:
            if r.tx_id == tx_id:
                return r
        raise KeyError(tx_id)


def _apply_tx(tx: Tx, kind: str | None, payload: dict | None, pool: Pool,
              bundle_id: str | None) -> TxResult:
    """執行一筆交易（加密交易傳入解密後的 kind、payload），永不丟出例外；失敗時池子不變。"""
    res = TxResult(tx_id=tx.tx_id, sender=tx.sender, kind=kind, status=FAILED,
                   bundle_id=bundle_id, encrypted=tx.encrypted)

    if kind == TRANSFER:
        # 本專案沒有帳戶餘額模型，轉帳只記錄、不改變池子
        res.status = SUCCESS
        return res

    try:
        res.token_in = payload["token_in"]
        res.amount_in = float(payload["amount_in"])
        res.min_out = float(payload.get("min_out", 0.0))
    except (KeyError, TypeError, ValueError, AttributeError):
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


def _decrypt_phase(block: Block, committee: Committee | None, board: CommitmentBoard,
                   rng: random.Random | None, log: list[str]) -> dict[str, DecryptOutcome]:
    """第 3 步：對區塊中每筆加密交易收集部分解密並解密（此時順序承諾已公開）。"""
    outcomes: dict[str, DecryptOutcome] = {}
    encrypted = [tx for u in block.units for tx in _unit_txs(u) if tx.encrypted]
    if not encrypted:
        return outcomes
    if committee is None:
        for tx in encrypted:
            outcomes[tx.tx_id] = DecryptOutcome(ok=False, error="沒有委員會，加密交易無法解密")
        log.append("區塊中有加密交易，但沒有委員會可以解密")
        return outcomes

    member_order = sorted(committee.members)
    if rng is not None:
        rng.shuffle(member_order)
    for tx in encrypted:
        out = committee.decrypt_tx(tx, block.order_commitment, board, member_order, rng)
        outcomes[tx.tx_id] = out
        for i in out.rejected:
            log.append(f"{tx.tx_id}：委員 {i} 的部分解密沒通過 DLEQ 驗證，已丟棄，改找下一位委員")
        names = "、".join(str(i) for i in out.used)
        if out.ok:
            log.append(f"{tx.tx_id}：委員 {names} 確認順序承諾已公開後交出部分解密（DLEQ 驗證通過），"
                       f"合併 {committee.t} 份後解密成功")
        else:
            log.append(f"{tx.tx_id}：{out.error}")
    return outcomes


def execute_block(block: Block, pool: Pool, committee: Committee | None = None,
                  board: CommitmentBoard | None = None,
                  rng: random.Random | None = None) -> BlockRecord:
    """先承諾順序，再解密，最後依承諾的順序在 pool 上執行（會直接改變 pool）。

    2. 在公告板公開 order_commitment
    3. 委員對加密交易交出部分解密（rng 決定委員的回應順序）
    4. 依承諾的順序執行：一般交易失敗只影響自己；bundle 中任一筆失敗，整組回滾、池子狀態還原。
       解密失敗的交易標記為 failed。
    """
    board = board if board is not None else CommitmentBoard()
    board.publish(block.order_commitment, block.order)
    decrypt_log = [f"順序承諾已公開：{block.order_commitment[:16]}…"]
    outcomes = _decrypt_phase(block, committee, board, rng, decrypt_log)

    def plain(tx: Tx) -> tuple[str | None, dict | None, DecryptOutcome | None]:
        if not tx.encrypted:
            return tx.kind, tx.payload, None
        out = outcomes[tx.tx_id]
        return out.kind, out.payload, out

    def run(tx: Tx, bundle_id: str | None) -> TxResult:
        kind, payload, out = plain(tx)
        if out is not None and not out.ok:
            r = TxResult(tx_id=tx.tx_id, sender=tx.sender, kind=None, status=FAILED,
                         error=out.error, bundle_id=bundle_id, encrypted=True,
                         decrypted_by=list(out.used))
            return r
        r = _apply_tx(tx, kind, payload, pool, bundle_id)
        if out is not None:
            r.decrypted, r.decrypted_by = True, list(out.used)
        return r

    pool_before = (pool.reserve_eth, pool.reserve_usdc)
    results: list[TxResult] = []

    for unit in block.units:
        if isinstance(unit, Tx):
            r = run(unit, None)
            r.pool_after = (pool.reserve_eth, pool.reserve_usdc)
            results.append(r)
            continue

        snapshot = (pool.reserve_eth, pool.reserve_usdc)
        group = []
        failed = None
        for tx in unit.items:
            r = run(tx, unit.bundle_id)
            r.pool_after = (pool.reserve_eth, pool.reserve_usdc)
            group.append(r)
            if r.status == FAILED:
                failed = r
                break
        if failed is not None:
            pool.reserve_eth, pool.reserve_usdc = snapshot
            reason = f"bundle {unit.bundle_id} 回滾：{failed.tx_id} 失敗（{failed.error}）"
            group = []
            for tx in unit.items:
                kind, payload, out = plain(tx)
                p = payload or {}
                group.append(TxResult(tx_id=tx.tx_id, sender=tx.sender, kind=kind,
                                      status=FAILED, token_in=p.get("token_in"),
                                      amount_in=p.get("amount_in"), min_out=p.get("min_out"),
                                      error=reason, bundle_id=unit.bundle_id,
                                      encrypted=tx.encrypted,
                                      decrypted=bool(out and out.ok),
                                      decrypted_by=list(out.used) if out else [],
                                      pool_after=snapshot))
        results.extend(group)

    executed = [r.tx_id for r in results]
    assert executed == block.order, "執行順序必須和承諾的順序一致"

    return BlockRecord(
        order=list(block.order),
        order_commitment=block.order_commitment,
        results=results,
        decrypted_by=sorted({i for o in outcomes.values() if o.ok for i in o.used}),
        rejected_members=sorted({i for o in outcomes.values() for i in o.rejected}),
        pool_before=pool_before,
        pool_after=(pool.reserve_eth, pool.reserve_usdc),
        builder_log=list(block.builder_log),
        decrypt_log=decrypt_log,
    )
