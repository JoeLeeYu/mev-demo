"""門檻加密的測試：群參數、Shamir、門檻 ElGamal KEM、AES-GCM、DLEQ 證明。"""

import itertools
import json
import random

import pytest

from mev.threshold import (
    G,
    P,
    Q,
    Ciphertext,
    DecryptionError,
    DLEQProof,
    InsufficientSharesError,
    combine,
    decrypt,
    dleq_prove,
    dleq_verify,
    encode_aad,
    encrypt,
    get_partial_decrypt_count,
    keygen,
    lagrange_at_zero,
    partial_decrypt,
    partial_decrypt_with_proof,
    reset_partial_decrypt_count,
)

N, T = 5, 3
AAD = encode_aad("victim-1", "victim", 5.0)
PLAINTEXT = json.dumps(
    {"token_in": "USDC", "amount_in": 20000.0, "min_out": 8.975448}, sort_keys=True
).encode("utf-8")


@pytest.fixture(scope="module")
def keys():
    return keygen(N, T, rng=random.Random(2026))


@pytest.fixture(scope="module")
def ct(keys):
    pk, _, _ = keys
    return encrypt(pk, PLAINTEXT, AAD, rng=random.Random(7))


@pytest.fixture(scope="module")
def partials(keys, ct):
    _, shares, _ = keys
    return {i: partial_decrypt(x_i, ct.c1) for i, x_i in shares.items()}


@pytest.fixture(scope="module")
def true_K(keys, ct):
    """直接用主秘密 x 算出的 K（只有測試能這樣做）：K = c1^x。"""
    _, shares, _ = keys
    S = sorted(shares)
    x = sum(lagrange_at_zero(i, S) * shares[i] for i in S) % Q
    return pow(ct.c1, x, P)


# ---------------------------------------------------------------------------
# 群參數：確認 RFC 3526 的質數沒有抄錯
# ---------------------------------------------------------------------------

def _is_probable_prime(n, rounds=20):
    if n < 4:
        return n in (2, 3)
    if n % 2 == 0:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(0)
    for _ in range(rounds):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _floor_pi_times_2_pow(bits):
    """floor(2^bits · π)，用 Machin 公式 π = 16·arctan(1/5) − 4·arctan(1/239) 的整數定點運算。"""
    guard = 64
    one = 1 << (bits + guard)

    def arctan_inv(x):
        total, term, k, x2 = 0, one // x, 0, x * x
        while term:
            total += term // (2 * k + 1) if k % 2 == 0 else -(term // (2 * k + 1))
            term //= x2
            k += 1
        return total

    return (16 * arctan_inv(5) - 4 * arctan_inv(239)) >> guard


def test_p_matches_rfc3526_definition():
    # RFC 3526：p = 2^2048 − 2^1984 − 1 + 2^64 · ( [2^1918 · π] + 124476 )
    expected = 2**2048 - 2**1984 - 1 + 2**64 * (_floor_pi_times_2_pow(1918) + 124476)
    assert P == expected
    assert P.bit_length() == 2048


def test_p_is_safe_prime_and_g_generates_order_q_subgroup():
    assert Q == (P - 1) // 2
    assert _is_probable_prime(P)
    assert _is_probable_prime(Q)
    assert G == 4
    assert pow(G, Q, P) == 1  # g 的階是 q（q 是質數，且 g ≠ 1）


# ---------------------------------------------------------------------------
# 金鑰產生
# ---------------------------------------------------------------------------

def test_keygen_shapes(keys):
    pk, shares, vks = keys
    assert sorted(shares) == sorted(vks) == [1, 2, 3, 4, 5]
    assert pow(pk, Q, P) == 1
    for i, x_i in shares.items():
        assert 0 <= x_i < Q
        assert vks[i] == pow(G, x_i, P)


def test_verification_keys_combine_to_pk(keys):
    """Π vk_i^{λ_i} = g^{Σ λ_i·x_i} = g^x = pk，任選 3 位都成立。"""
    pk, _, vks = keys
    for S in itertools.combinations(range(1, N + 1), T):
        acc = 1
        for i in S:
            acc = acc * pow(vks[i], lagrange_at_zero(i, list(S)), P) % P
        assert acc == pk


def test_keygen_is_reproducible_with_seed():
    assert keygen(5, 3, rng=random.Random(1)) == keygen(5, 3, rng=random.Random(1))
    assert keygen(5, 3, rng=random.Random(1)) != keygen(5, 3, rng=random.Random(2))


@pytest.mark.parametrize("n, t", [(5, 0), (5, 6), (0, 0)])
def test_keygen_rejects_bad_parameters(n, t):
    with pytest.raises(ValueError):
        keygen(n, t)


# ---------------------------------------------------------------------------
# 拉格朗日係數
# ---------------------------------------------------------------------------

def test_lagrange_interpolates_random_polynomial():
    rng = random.Random(3)
    coeffs = [rng.randrange(Q) for _ in range(T)]  # f(0) = coeffs[0]

    def f(z):
        return sum(c * pow(z, k, Q) for k, c in enumerate(coeffs)) % Q

    for S in itertools.combinations(range(1, N + 1), T):
        S = list(S)
        assert sum(lagrange_at_zero(i, S) * f(i) for i in S) % Q == coeffs[0]
        assert sum(lagrange_at_zero(i, S) for i in S) % Q == 1


def test_lagrange_requires_i_in_S():
    with pytest.raises(ValueError):
        lagrange_at_zero(4, [1, 2, 3])


# ---------------------------------------------------------------------------
# 門檻解密
# ---------------------------------------------------------------------------

def test_any_3_of_5_decrypts_and_gives_same_K(partials, ct, true_K):
    combos = list(itertools.combinations(range(1, N + 1), T))
    assert len(combos) == 10
    for S in combos:
        K = combine({i: partials[i] for i in S}, T)
        assert K == true_K
        assert decrypt(K, ct, AAD) == PLAINTEXT


@pytest.mark.parametrize("size", [4, 5])
def test_more_than_t_shares_also_work(partials, ct, size):
    for S in itertools.combinations(range(1, N + 1), size):
        K = combine({i: partials[i] for i in S}, T)
        assert decrypt(K, ct, AAD) == PLAINTEXT


def test_any_2_of_5_is_rejected(partials):
    combos = list(itertools.combinations(range(1, N + 1), 2))
    assert len(combos) == 10
    for S in combos:
        with pytest.raises(InsufficientSharesError):
            combine({i: partials[i] for i in S}, T)


def test_2_shares_give_wrong_K_even_if_check_is_bypassed(partials, ct, true_K):
    """謊報 t=2 繞過檢查：插值出來的 K 是錯的，解密失敗。安全性來自數學，不是 if 判斷。"""
    for S in itertools.combinations(range(1, N + 1), 2):
        K_wrong = combine({i: partials[i] for i in S}, 2)
        assert K_wrong != true_K
        with pytest.raises(DecryptionError):
            decrypt(K_wrong, ct, AAD)


def test_partial_decrypt_rejects_c1_outside_subgroup(keys):
    _, shares, _ = keys
    for bad in (0, 1, P - 1, P, 2 * P):
        with pytest.raises(ValueError):
            partial_decrypt(shares[1], bad)
    # −4 = (−1)·2²：p ≡ 3 (mod 4) 時 −1 不是二次剩餘，所以 −4 不在階為 q 的子群裡
    assert pow(P - 4, Q, P) != 1
    with pytest.raises(ValueError):
        partial_decrypt(shares[1], P - 4)


# ---------------------------------------------------------------------------
# 加解密與竄改
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("message", [
    b"",
    b"hello",
    json.dumps({"備註": "加密交易", "amount_in": 1.5}, sort_keys=True, ensure_ascii=False).encode("utf-8"),
    bytes(range(256)) * 8,
])
def test_roundtrip(keys, message):
    pk, shares, _ = keys
    c = encrypt(pk, message, AAD)
    K = combine({i: partial_decrypt(shares[i], c.c1) for i in (2, 4, 5)}, T)
    assert decrypt(K, c, AAD) == message


def test_ciphertext_length_and_is_not_plaintext(ct):
    assert len(ct) == 256 + 12 + len(PLAINTEXT) + 16  # c1 + nonce + 密文 + GCM 標籤
    assert PLAINTEXT not in ct.to_bytes()
    assert len(ct.to_bytes()) == len(ct)


def test_encrypt_is_reproducible_with_seed_and_random_otherwise(keys):
    pk, _, _ = keys
    a = encrypt(pk, PLAINTEXT, AAD, rng=random.Random(9))
    b = encrypt(pk, PLAINTEXT, AAD, rng=random.Random(9))
    assert a == b
    assert encrypt(pk, PLAINTEXT, AAD) != encrypt(pk, PLAINTEXT, AAD)


def _flip_bit(data: bytes, index: int) -> bytes:
    b = bytearray(data)
    b[index] ^= 0x01
    return bytes(b)


def test_tampered_aes_ct_fails(ct, true_K):
    for idx in (0, len(ct.aes_ct) // 2, len(ct.aes_ct) - 1):  # 開頭、中間、GCM 標籤
        bad = Ciphertext(ct.c1, ct.nonce, _flip_bit(ct.aes_ct, idx))
        with pytest.raises(DecryptionError):
            decrypt(true_K, bad, AAD)


def test_tampered_nonce_fails(ct, true_K):
    with pytest.raises(DecryptionError):
        decrypt(true_K, Ciphertext(ct.c1, _flip_bit(ct.nonce, 0), ct.aes_ct), AAD)


def test_tampered_c1_fails(ct, true_K):
    other_c1 = ct.c1 * G % P  # 仍在子群裡，但 HKDF 的 info 不同
    with pytest.raises(DecryptionError):
        decrypt(true_K, Ciphertext(other_c1, ct.nonce, ct.aes_ct), AAD)


@pytest.mark.parametrize("tx_id, sender, fee_bid", [
    ("victim-1", "victim", 50.0),   # 改 fee_bid
    ("victim-2", "victim", 5.0),    # 改 tx_id
    ("victim-1", "mallory", 5.0),   # 改 sender
])
def test_changed_aad_fails(ct, true_K, tx_id, sender, fee_bid):
    with pytest.raises(DecryptionError):
        decrypt(true_K, ct, encode_aad(tx_id, sender, fee_bid))


def test_encode_aad_is_unambiguous():
    assert encode_aad("ab", "c", 1.0) != encode_aad("a", "bc", 1.0)
    assert encode_aad("t", "s", 5) == encode_aad("t", "s", 5.0)


# ---------------------------------------------------------------------------
# 訊息計數器（圖三）
# ---------------------------------------------------------------------------

def test_partial_decrypt_counter(keys, ct):
    _, shares, _ = keys
    reset_partial_decrypt_count()
    assert get_partial_decrypt_count() == 0
    for i in (1, 3, 5):
        partial_decrypt(shares[i], ct.c1)
    assert get_partial_decrypt_count() == 3
    partial_decrypt_with_proof(shares[2], ct.c1)
    assert get_partial_decrypt_count() == 4
    reset_partial_decrypt_count()
    assert get_partial_decrypt_count() == 0


# ---------------------------------------------------------------------------
# DLEQ 證明（Chaum-Pedersen）
# ---------------------------------------------------------------------------

def test_dleq_honest_share_verifies(keys, ct):
    _, shares, vks = keys
    for i, x_i in shares.items():
        d_i, proof = partial_decrypt_with_proof(x_i, ct.c1, rng=random.Random(i))
        assert isinstance(proof, DLEQProof)
        assert dleq_verify(vks[i], ct.c1, d_i, proof)


def test_dleq_wrong_share_fails(keys, ct):
    _, shares, vks = keys
    d_1, proof = partial_decrypt_with_proof(shares[1], ct.c1)
    # 惡意委員交出錯誤的 d_i（例如乘上 g），證明對不上
    assert not dleq_verify(vks[1], ct.c1, d_1 * G % P, proof)
    # 用別人的份額算 d_i，卻宣稱是自己的
    d_2, proof_2 = partial_decrypt_with_proof(shares[2], ct.c1)
    assert not dleq_verify(vks[1], ct.c1, d_2, proof_2)


def test_dleq_tampered_proof_fails(keys, ct):
    _, shares, vks = keys
    d_1, proof = partial_decrypt_with_proof(shares[1], ct.c1)
    assert not dleq_verify(vks[1], ct.c1, d_1, DLEQProof(proof.A, proof.B, (proof.z + 1) % Q))
    assert not dleq_verify(vks[1], ct.c1, d_1, DLEQProof(proof.A * G % P, proof.B, proof.z))


def test_dleq_forged_proof_for_wrong_share_fails(keys, ct):
    """知道錯誤 d_i 對應的「假份額」也沒用：證明會對不上公開的 vk_i。"""
    _, shares, vks = keys
    fake_x = (shares[1] + 1) % Q
    d_fake = pow(ct.c1, fake_x, P)
    proof = dleq_prove(fake_x, ct.c1, d_fake)
    assert not dleq_verify(vks[1], ct.c1, d_fake, proof)


def test_dleq_rejects_d_outside_subgroup(keys, ct):
    _, shares, vks = keys
    _, proof = partial_decrypt_with_proof(shares[1], ct.c1)
    assert not dleq_verify(vks[1], ct.c1, P - 4, proof)
