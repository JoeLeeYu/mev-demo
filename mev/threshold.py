"""門檻加密：Shamir 秘密分享、門檻 ElGamal KEM、AES-GCM 混合加密、Chaum-Pedersen DLEQ 證明。

本專案用 dealer 產生金鑰，且是天真版的門檻解密（每筆交易每位委員各送一則部分解密），
不是批次門檻加密（BTE）。真實系統會用 DKG 或 Silent Setup 取代 dealer。

隨機數：每個需要隨機數的函式都接受可選的 rng（random.Random）。
  - 傳入 rng：結果可重現，給 demo 與實驗用。這「不安全」，只為了重現結果。
  - 不傳：使用作業系統的安全亂數（secrets / os.urandom）。
"""

from __future__ import annotations

import hashlib
import os
import random
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# 群參數（固定使用，不自己挑）
# ---------------------------------------------------------------------------

# RFC 3526 第 3 節：2048-bit MODP Group 14，p = 2^2048 − 2^1984 − 1 + 2^64·([2^1918·π] + 124476)
P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)
Q = (P - 1) // 2  # p 是安全質數，q 也是質數
G = 4             # 2 的平方，落在階為 q 的二次剩餘子群

ELEMENT_BYTES = (P.bit_length() + 7) // 8  # 256
NONCE_BYTES = 12
AES_KEY_BYTES = 32


# ---------------------------------------------------------------------------
# 例外
# ---------------------------------------------------------------------------

class InsufficientSharesError(ValueError):
    """部分解密的份數少於門檻 t。"""


class DecryptionError(Exception):
    """AES-GCM 驗證失敗：密文被竄改、AAD 不符，或 K 錯誤。"""


# ---------------------------------------------------------------------------
# 工具
# ---------------------------------------------------------------------------

def _rand_zq(rng: random.Random | None) -> int:
    """均勻取 [1, q−1] 的整數。"""
    if rng is None:
        return secrets.randbelow(Q - 1) + 1
    return rng.randrange(1, Q)


def _rand_bytes(n: int, rng: random.Random | None) -> bytes:
    return os.urandom(n) if rng is None else rng.randbytes(n)


def _int_to_bytes(x: int) -> bytes:
    return x.to_bytes(ELEMENT_BYTES, "big")


def in_subgroup(y: int) -> bool:
    """y 是否落在階為 q 的子群（且不是單位元素）。"""
    return 1 < y < P and pow(y, Q, P) == 1


def encode_aad(tx_id: str, sender: str, fee_bid: float) -> bytes:
    """AAD = tx_id ‖ sender ‖ fee_bid。

    每個欄位前加 4 bytes 長度前綴避免串接歧義；fee_bid 一律轉成 float 再用 repr，
    所以 5 和 5.0 會得到相同的 AAD。
    """
    out = bytearray()
    for field in (tx_id, sender, repr(float(fee_bid))):
        b = field.encode("utf-8")
        out += len(b).to_bytes(4, "big") + b
    return bytes(out)


# ---------------------------------------------------------------------------
# 金鑰產生（dealer 版本）
# ---------------------------------------------------------------------------

def keygen(n: int = 5, t: int = 3, rng: random.Random | None = None
           ) -> tuple[int, dict[int, int], dict[int, int]]:
    """回傳 (pk, shares, vks)。

    1. 隨機 x ∈ Z_q，pk = g^x mod p
    2. 隨機 c_1..c_{t−1}，f(z) = x + c_1·z + … + c_{t−1}·z^{t−1} (mod q)
    3. 份額 x_i = f(i)，i = 1..n
    4. 公開驗證金鑰 vk_i = g^{x_i} mod p（給 DLEQ 證明用）
    """
    if not 1 <= t <= n:
        raise ValueError(f"需要 1 ≤ t ≤ n，收到 n={n}, t={t}")
    x = _rand_zq(rng)
    coeffs = [x] + [_rand_zq(rng) for _ in range(t - 1)]

    def f(z: int) -> int:
        acc = 0
        for c in reversed(coeffs):  # Horner 法
            acc = (acc * z + c) % Q
        return acc

    shares = {i: f(i) for i in range(1, n + 1)}
    vks = {i: pow(G, x_i, P) for i, x_i in shares.items()}
    return pow(G, x, P), shares, vks


# ---------------------------------------------------------------------------
# 加密：門檻 ElGamal KEM + AES-GCM
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ciphertext:
    c1: int
    nonce: bytes
    aes_ct: bytes  # 含 16 bytes 的 GCM 認證標籤

    def to_bytes(self) -> bytes:
        return _int_to_bytes(self.c1) + self.nonce + self.aes_ct

    def __len__(self) -> int:
        return ELEMENT_BYTES + len(self.nonce) + len(self.aes_ct)

    def hex_prefix(self, n_bytes: int = 16) -> str:
        """給 UI 顯示的密文前綴。"""
        return self.to_bytes()[:n_bytes].hex()


def _derive_aes_key(K: int, c1: int) -> bytes:
    """aes_key = HKDF-SHA256(K, info = c1 的位元組)，取 32 bytes。"""
    return HKDF(algorithm=hashes.SHA256(), length=AES_KEY_BYTES, salt=None,
                info=_int_to_bytes(c1)).derive(_int_to_bytes(K))


def encrypt(pk: int, plaintext: bytes, aad: bytes, rng: random.Random | None = None) -> Ciphertext:
    """1. 隨機 r，c1 = g^r，K = pk^r
    2. aes_key = HKDF-SHA256(K, info = c1)
    3. AES-GCM 加密，nonce 隨機，AAD 綁定公開的 metadata（tx_id ‖ sender ‖ fee_bid）
    """
    r = _rand_zq(rng)
    c1 = pow(G, r, P)
    K = pow(pk, r, P)
    nonce = _rand_bytes(NONCE_BYTES, rng)
    aes_ct = AESGCM(_derive_aes_key(K, c1)).encrypt(nonce, plaintext, aad)
    return Ciphertext(c1, nonce, aes_ct)


def decrypt(K: int, ciphertext: Ciphertext, aad: bytes) -> bytes:
    """用合併出的 K 解密。密文、nonce、c1 或 AAD 任何一處不符都會丟出 DecryptionError。"""
    key = _derive_aes_key(K, ciphertext.c1)
    try:
        return AESGCM(key).decrypt(ciphertext.nonce, ciphertext.aes_ct, aad)
    except InvalidTag as e:
        raise DecryptionError("解密失敗：密文被竄改、AAD 不符，或部分解密不足／錯誤") from e


# ---------------------------------------------------------------------------
# 門檻解密
# ---------------------------------------------------------------------------

_partial_decrypt_count = 0


def get_partial_decrypt_count() -> int:
    """全域部分解密訊息數（圖三用）。"""
    return _partial_decrypt_count


def reset_partial_decrypt_count() -> None:
    global _partial_decrypt_count
    _partial_decrypt_count = 0


def partial_decrypt(share_i: int, c1: int) -> int:
    """委員 i 的部分解密：d_i = c1^{x_i} mod p。每呼叫一次，訊息計數器加 1。

    先檢查 c1 落在階為 q 的子群，擋掉惡意構造的密文。
    """
    global _partial_decrypt_count
    if not in_subgroup(c1):
        raise ValueError("c1 不在階為 q 的子群中，拒絕部分解密")
    _partial_decrypt_count += 1
    return pow(c1, share_i, P)


def lagrange_at_zero(i: int, S) -> int:
    """λ_i = Π_{j∈S, j≠i} j / (j − i)  (mod q)，除法用模反元素。"""
    S = list(S)
    if i not in S:
        raise ValueError(f"{i} 不在集合 {S} 中")
    num, den = 1, 1
    for j in S:
        if j != i:
            num = num * j % Q
            den = den * (j - i) % Q
    return num * pow(den, -1, Q) % Q


def combine(partials: dict[int, int], t: int) -> int:
    """K = Π_{i∈S} d_i^{λ_i} mod p。少於 t 份時丟出 InsufficientSharesError。

    正確性：
      Π d_i^{λ_i} = Π c1^{x_i·λ_i} = g^{r·Σ λ_i·x_i} = g^{r·f(0)} = g^{r·x} = pk^r = K
    其中 Σ_{i∈S} λ_i·f(i) = f(0) 是拉格朗日插值；f 的次數是 t−1，所以需要至少 t 個點。
    """
    if len(partials) < t:
        raise InsufficientSharesError(f"需要至少 {t} 份部分解密，只收到 {len(partials)} 份")
    S = sorted(partials)
    K = 1
    for i in S:
        K = K * pow(partials[i], lagrange_at_zero(i, S), P) % P
    return K


# ---------------------------------------------------------------------------
# Chaum-Pedersen DLEQ 證明
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DLEQProof:
    """證明 log_g(vk_i) = log_{c1}(d_i)，也就是 d_i 確實是用 vk_i 對應的份額 x_i 算出來的。"""

    A: int
    B: int
    z: int


def _dleq_challenge(vk_i: int, c1: int, d_i: int, A: int, B: int) -> int:
    """e = Hash(g, vk_i, c1, d_i, A, B) mod q（Fiat-Shamir）。"""
    h = hashlib.sha256()
    for v in (G, vk_i, c1, d_i, A, B):
        h.update(_int_to_bytes(v))
    return int.from_bytes(h.digest(), "big") % Q


def dleq_prove(share_i: int, c1: int, d_i: int, rng: random.Random | None = None) -> DLEQProof:
    """隨機 w，A = g^w，B = c1^w，e = Hash(...)，z = w + e·x_i (mod q)。"""
    w = _rand_zq(rng)
    A, B = pow(G, w, P), pow(c1, w, P)
    vk_i = pow(G, share_i, P)
    e = _dleq_challenge(vk_i, c1, d_i, A, B)
    return DLEQProof(A, B, (w + e * share_i) % Q)


def dleq_verify(vk_i: int, c1: int, d_i: int, proof: DLEQProof) -> bool:
    """g^z == A · vk_i^e  且  c1^z == B · d_i^e  (mod p)。"""
    if not all(in_subgroup(v) for v in (vk_i, c1, d_i, proof.A, proof.B)):
        return False
    e = _dleq_challenge(vk_i, c1, d_i, proof.A, proof.B)
    return (pow(G, proof.z, P) == proof.A * pow(vk_i, e, P) % P
            and pow(c1, proof.z, P) == proof.B * pow(d_i, e, P) % P)


def partial_decrypt_with_proof(share_i: int, c1: int, rng: random.Random | None = None
                               ) -> tuple[int, DLEQProof]:
    """部分解密並附上 DLEQ 證明（計數器只加 1，因為還是同一則訊息）。"""
    d_i = partial_decrypt(share_i, c1)
    return d_i, dleq_prove(share_i, c1, d_i, rng)
