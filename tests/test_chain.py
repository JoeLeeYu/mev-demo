"""Mempool、Builder、Bundle 原子性、順序承諾、委員會解密流程的測試。"""

import random

import pytest

from mev import threshold as th
from mev.amm import ETH, USDC, default_pool
from mev.chain import (
    FAILED,
    SUCCESS,
    Builder,
    Bundle,
    Committee,
    CommitmentBoard,
    CommitmentNotPublishedError,
    Mempool,
    Tx,
    TxNotCommittedError,
    TxRef,
    compute_order_commitment,
    encrypt_tx,
    execute_block,
)


def swap_tx(tx_id, sender="alice", token_in=USDC, amount=1_000.0, min_out=0.0, fee_bid=1.0):
    return Tx(
        tx_id=tx_id,
        sender=sender,
        kind="swap",
        payload={"token_in": token_in, "amount_in": amount, "min_out": min_out},
        fee_bid=fee_bid,
    )


def encrypted_tx(tx_id, sender="carol", fee_bid=1.0):
    return Tx(tx_id=tx_id, sender=sender, kind=None, payload=None, fee_bid=fee_bid,
              encrypted=True, ciphertext=b"\x01" * 64)


# ---------------------------------------------------------------------------
# Tx 與 Mempool
# ---------------------------------------------------------------------------

def test_encrypted_tx_must_not_carry_payload():
    with pytest.raises(ValueError):
        Tx("t", "a", "swap", {"token_in": USDC}, 1.0, encrypted=True, ciphertext=b"x")


def test_plaintext_tx_needs_valid_kind_and_payload():
    with pytest.raises(ValueError):
        Tx("t", "a", "mint", {"x": 1}, 1.0)
    with pytest.raises(ValueError):
        Tx("t", "a", "swap", None, 1.0)


def test_mempool_rejects_duplicate_tx_id():
    mp = Mempool()
    mp.submit(swap_tx("t1"))
    with pytest.raises(ValueError):
        mp.submit(swap_tx("t1"))


def test_view_hides_encrypted_content():
    mp = Mempool()
    mp.submit(swap_tx("plain", amount=500.0))
    mp.submit(encrypted_tx("secret"))
    plain, secret = mp.view()

    assert plain.encrypted is False
    assert plain.kind == "swap"
    assert plain.payload["amount_in"] == 500.0

    assert secret.encrypted is True
    assert secret.tx_id == "secret"
    assert secret.sender == "carol"
    assert secret.fee_bid == 1.0
    assert secret.ciphertext_len == 64
    assert secret.ciphertext == b"\x01" * 64  # 密文本身公開，只是看不懂
    assert secret.kind is None
    assert secret.payload is None
    assert plain.ciphertext is None


def test_view_returns_copies():
    mp = Mempool()
    mp.submit(swap_tx("t1", amount=500.0))
    mp.view()[0].payload["amount_in"] = 1e9
    assert mp.get("t1").payload["amount_in"] == 500.0


# ---------------------------------------------------------------------------
# Builder 排序
# ---------------------------------------------------------------------------

def test_loose_txs_sorted_by_fee_bid_with_stable_ties():
    mp = Mempool()
    mp.submit(swap_tx("low", fee_bid=1))
    mp.submit(swap_tx("high", fee_bid=9))
    mp.submit(swap_tx("mid_a", fee_bid=5))
    mp.submit(swap_tx("mid_b", fee_bid=5))
    block = Builder().build(mp)
    assert block.order == ["high", "mid_a", "mid_b", "low"]


def test_bundle_ranked_by_total_bid_and_keeps_internal_order():
    mp = Mempool()
    mp.submit(swap_tx("victim", fee_bid=5))
    mp.submit(swap_tx("whale", fee_bid=50))
    mp.submit(swap_tx("small", fee_bid=30))
    bundle = Bundle("b1", "bot", [
        swap_tx("front", sender="bot", fee_bid=20),
        TxRef("victim"),
        swap_tx("back", sender="bot", token_in=ETH, amount=0.1, fee_bid=20),
    ])
    block = Builder().build(mp, [bundle])
    # bundle 總出價 = 20 + 5 + 20 = 45：排在 whale(50) 之後、small(30) 之前
    assert block.order == ["whale", "front", "victim", "back", "small"]


def test_referenced_victim_not_duplicated():
    mp = Mempool()
    mp.submit(swap_tx("victim", fee_bid=100))
    bundle = Bundle("b1", "bot", [swap_tx("front", sender="bot"), TxRef("victim")])
    block = Builder().build(mp, [bundle])
    assert block.order.count("victim") == 1


def test_bundle_with_missing_ref_is_dropped():
    mp = Mempool()
    mp.submit(swap_tx("t1"))
    bundle = Bundle("b1", "bot", [swap_tx("front", sender="bot"), TxRef("ghost")])
    block = Builder().build(mp, [bundle])
    assert block.order == ["t1"]
    assert any("ghost" in line for line in block.builder_log)


def test_conflicting_bundles_keep_higher_bid():
    mp = Mempool()
    mp.submit(swap_tx("victim", fee_bid=5))
    cheap = Bundle("cheap", "bot1", [swap_tx("c_front", sender="bot1", fee_bid=1), TxRef("victim")])
    rich = Bundle("rich", "bot2", [swap_tx("r_front", sender="bot2", fee_bid=10), TxRef("victim")])
    block = Builder().build(mp, [cheap, rich])
    assert block.order == ["r_front", "victim"]
    assert any("cheap" in line for line in block.builder_log)


def test_bundle_reusing_mempool_tx_id_is_dropped():
    mp = Mempool()
    mp.submit(swap_tx("t1"))
    bundle = Bundle("b1", "bot", [swap_tx("t1", sender="bot", fee_bid=99)])
    block = Builder().build(mp, [bundle])
    assert block.order == ["t1"]
    assert block.units[0].sender == "alice"


# ---------------------------------------------------------------------------
# 區塊執行
# ---------------------------------------------------------------------------

def test_bundle_atomicity_rolls_back_pool():
    pool = default_pool()
    before = (pool.reserve_eth, pool.reserve_usdc)

    mp = Mempool()
    mp.submit(swap_tx("victim", amount=10_000.0, fee_bid=5))
    bundle = Bundle("b1", "bot", [
        swap_tx("front", sender="bot", amount=5_000.0, fee_bid=20),
        TxRef("victim"),
        # 賣回的 min_out 不可能達到 → 整組回滾
        swap_tx("back", sender="bot", token_in=ETH, amount=1.0, min_out=1e12, fee_bid=20),
    ])
    record = execute_block(Builder().build(mp, [bundle]), pool)

    for tx_id in ("front", "victim", "back"):
        r = record.result(tx_id)
        assert r.status == FAILED
        assert r.bundle_id == "b1"
        assert "回滾" in r.error
    # 存量必須和執行前完全相同（不是近似）
    assert (pool.reserve_eth, pool.reserve_usdc) == before
    assert record.pool_after == before
    # 回滾後每筆紀錄的池子狀態也都是原狀
    assert all(r.pool_after == before for r in record.results)


def test_loose_tx_continues_after_failed_bundle():
    pool = default_pool()
    mp = Mempool()
    mp.submit(swap_tx("later", amount=1_000.0, fee_bid=1))
    bundle = Bundle("b1", "bot", [
        swap_tx("front", sender="bot", amount=5_000.0, fee_bid=20),
        swap_tx("back", sender="bot", token_in=ETH, amount=1.0, min_out=1e12, fee_bid=20),
    ])
    record = execute_block(Builder().build(mp, [bundle]), pool)
    assert record.result("later").status == SUCCESS
    assert record.result("later").amount_out == pytest.approx(
        default_pool().quote(USDC, 1_000.0), rel=1e-9
    )


def test_failed_loose_tx_does_not_affect_others():
    pool = default_pool()
    mp = Mempool()
    mp.submit(swap_tx("greedy", amount=1_000.0, min_out=1e6, fee_bid=9))
    mp.submit(swap_tx("normal", amount=1_000.0, fee_bid=1))
    record = execute_block(Builder().build(mp), pool)

    greedy = record.result("greedy")
    assert greedy.status == FAILED
    assert "滑價" in greedy.error
    assert record.result("normal").status == SUCCESS
    # greedy 失敗沒動到池子，normal 拿到的量等於在原始池子上的報價
    assert record.result("normal").amount_out == pytest.approx(
        default_pool().quote(USDC, 1_000.0), rel=1e-9
    )


def test_execution_order_matches_commitment():
    pool = default_pool()
    mp = Mempool()
    for i, bid in enumerate([3, 7, 1, 5]):
        mp.submit(swap_tx(f"t{i}", fee_bid=bid))
    block = Builder().build(mp)
    record = execute_block(block, pool)

    executed = [r.tx_id for r in record.results]
    assert executed == record.order == block.order
    assert record.order_commitment == block.order_commitment
    assert compute_order_commitment(executed) == record.order_commitment
    # 順序不同，承諾就不同
    assert compute_order_commitment(list(reversed(executed))) != record.order_commitment


def test_pool_after_tracks_each_tx():
    pool = default_pool()
    mp = Mempool()
    mp.submit(swap_tx("a", amount=1_000.0, fee_bid=3))
    mp.submit(swap_tx("fail", amount=1_000.0, min_out=1e6, fee_bid=2))
    mp.submit(swap_tx("b", sender="bob", token_in=ETH, amount=0.5, fee_bid=1))
    record = execute_block(Builder().build(mp), pool)

    replay = default_pool()
    replay.swap(USDC, 1_000.0)
    assert record.result("a").pool_after == pytest.approx((replay.reserve_eth, replay.reserve_usdc), rel=1e-12)
    # 失敗的交易不動池子，紀錄的是和前一筆相同的狀態
    assert record.result("fail").pool_after == record.result("a").pool_after
    replay.swap(ETH, 0.5)
    assert record.result("b").pool_after == pytest.approx((replay.reserve_eth, replay.reserve_usdc), rel=1e-12)
    assert record.results[-1].pool_after == record.pool_after


def test_commitment_is_unambiguous():
    assert compute_order_commitment(["ab", "c"]) != compute_order_commitment(["a", "bc"])


def test_encrypted_tx_without_committee_fails_and_others_continue():
    pool = default_pool()
    mp = Mempool()
    mp.submit(encrypted_tx("secret", fee_bid=9))
    mp.submit(swap_tx("plain", fee_bid=1))
    record = execute_block(Builder().build(mp), pool)
    assert record.result("secret").status == FAILED
    assert record.result("secret").encrypted is True
    assert "委員會" in record.result("secret").error
    assert record.result("plain").status == SUCCESS


def test_transfer_succeeds_without_touching_pool():
    pool = default_pool()
    before = (pool.reserve_eth, pool.reserve_usdc)
    mp = Mempool()
    mp.submit(Tx("tr", "alice", "transfer", {"to": "bob", "token": USDC, "amount": 5.0}, 1.0))
    record = execute_block(Builder().build(mp), pool)
    assert record.result("tr").status == SUCCESS
    assert (pool.reserve_eth, pool.reserve_usdc) == before


# ---------------------------------------------------------------------------
# 委員會：先承諾順序，再解密
# ---------------------------------------------------------------------------

SWAP_PAYLOAD = {"token_in": USDC, "amount_in": 2_000.0, "min_out": 0.0}


@pytest.fixture(scope="module")
def committee():
    return Committee(5, 3, rng=random.Random(11))


def enc_swap(committee, tx_id="enc", sender="carol", fee_bid=3.0, payload=SWAP_PAYLOAD):
    return encrypt_tx(tx_id, sender, "swap", payload, fee_bid, committee.pk, rng=random.Random(5))


def test_encrypt_tx_hides_payload(committee):
    tx = enc_swap(committee)
    assert tx.encrypted and tx.payload is None and tx.kind is None
    assert isinstance(tx.ciphertext, th.Ciphertext)
    assert b"2000" not in tx.ciphertext.to_bytes()


def test_member_refuses_before_commitment_published(committee):
    tx = enc_swap(committee)
    board = CommitmentBoard()
    commitment = compute_order_commitment([tx.tx_id])
    member = committee.members[1]
    with pytest.raises(CommitmentNotPublishedError):
        member.partial_decrypt(tx, commitment, board)

    board.publish(commitment, [tx.tx_id])
    d_1, proof = member.partial_decrypt(tx, commitment, board)
    assert th.dleq_verify(member.vk, tx.ciphertext.c1, d_1, proof)


def test_member_refuses_tx_not_in_committed_order(committee):
    tx = enc_swap(committee)
    board = CommitmentBoard()
    commitment = compute_order_commitment(["other"])
    board.publish(commitment, ["other"])
    with pytest.raises(TxNotCommittedError):
        committee.members[1].partial_decrypt(tx, commitment, board)


def test_board_rejects_mismatched_commitment():
    with pytest.raises(ValueError):
        CommitmentBoard().publish(compute_order_commitment(["a", "b"]), ["b", "a"])


def test_encrypted_tx_decrypted_after_commitment_and_executed(committee):
    pool = default_pool()
    mp = Mempool()
    mp.submit(enc_swap(committee, fee_bid=3.0))
    mp.submit(swap_tx("plain", amount=1_000.0, fee_bid=1.0))
    block = Builder().build(mp)
    board = CommitmentBoard()
    record = execute_block(block, pool, committee=committee, board=board, rng=random.Random(0))

    assert board.is_published(block.order_commitment)
    enc = record.result("enc")
    assert enc.status == SUCCESS
    assert enc.encrypted and enc.decrypted
    assert len(enc.decrypted_by) == 3
    assert enc.amount_out == pytest.approx(default_pool().quote(USDC, 2_000.0), rel=1e-12)
    assert record.decrypted_by == enc.decrypted_by
    assert [r.tx_id for r in record.results] == record.order == ["enc", "plain"]
    assert compute_order_commitment(record.order) == record.order_commitment
    assert any("解密成功" in line for line in record.decrypt_log)


def test_moved_ciphertext_with_changed_fee_bid_fails(committee):
    """把密文搬到改過 fee_bid 的交易底下：AAD 不符，解密失敗，其他交易照常執行。"""
    pool = default_pool()
    original = enc_swap(committee, fee_bid=3.0)
    forged = Tx(original.tx_id, original.sender, None, None, 50.0,
                encrypted=True, ciphertext=original.ciphertext)
    mp = Mempool()
    mp.submit(forged)
    mp.submit(swap_tx("plain", fee_bid=1.0))
    record = execute_block(Builder().build(mp), pool, committee=committee)
    assert record.result("enc").status == FAILED
    assert "解密失敗" in record.result("enc").error
    assert record.result("plain").status == SUCCESS


def test_malicious_member_is_caught_by_dleq_and_replaced():
    committee = Committee(5, 3, rng=random.Random(12))
    committee.members[1].malicious = True
    mp = Mempool()
    mp.submit(enc_swap(committee))
    block = Builder().build(mp)

    # rng=None 時委員依編號 1, 2, 3, … 回應：委員 1 第一個交出錯誤份額
    record = execute_block(block, default_pool(), committee=committee)
    enc = record.result("enc")
    assert enc.status == SUCCESS
    assert enc.decrypted_by == [2, 3, 4]
    assert record.rejected_members == [1]
    assert any("委員 1" in line and "DLEQ" in line for line in record.decrypt_log)


def test_too_few_honest_members_fails():
    committee = Committee(5, 3, rng=random.Random(13))
    for i in (1, 2, 3):
        committee.members[i].malicious = True
    mp = Mempool()
    mp.submit(enc_swap(committee))
    mp.submit(swap_tx("plain", fee_bid=1.0))
    record = execute_block(Builder().build(mp), default_pool(), committee=committee)
    assert record.result("enc").status == FAILED
    assert "不足門檻" in record.result("enc").error
    assert record.result("plain").status == SUCCESS
    assert record.decrypted_by == []
