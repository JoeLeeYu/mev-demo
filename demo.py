"""三幕展示：從頭跑到尾並印出完整結果。

用法：
  python demo.py --act 1      第一幕：明文 mempool，被三明治攻擊
  python demo.py --act 2      第二幕：加密交易，攻擊失敗
  python demo.py --act 3      第三幕：3 位委員串通，攻擊又成功
其他參數：--amount 20000 --slippage 0.01 --seed 0
"""

import argparse

from mev.sim import run_scenario

ACTS = {
    1: ("第一幕：公開 mempool，三明治攻擊成功", False, False),
    2: ("第二幕：加密 mempool，攻擊失敗", True, False),
    3: ("第三幕：3 位委員串通，攻擊又成功", True, True),
}
ROLE = {"bot": "攻擊者", "victim": "受害者"}


def main() -> None:
    parser = argparse.ArgumentParser(description="MEV 三明治攻擊與門檻加密 mempool：三幕展示")
    parser.add_argument("--act", type=int, choices=[1, 2, 3], default=1)
    parser.add_argument("--amount", type=float, default=20_000, help="受害者花多少 USDC 買 ETH")
    parser.add_argument("--slippage", type=float, default=0.01, help="滑價容忍度，例如 0.01 = 1%%")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()

    title, encrypted, collusion = ACTS[args.act]
    res = run_scenario(args.amount, args.slippage, encrypted=encrypted, collusion=collusion,
                       seed=args.seed)
    rec = res.block

    print("=" * 64)
    print(title)
    print("=" * 64)

    eth0, usdc0 = rec.pool_before
    print(f"\n[池子初始狀態] {eth0:,.2f} ETH / {usdc0:,.2f} USDC，價格 {usdc0 / eth0:,.2f} USDC/ETH，手續費 0.3%")
    print(f"[受害者下單] 用 {res.amount:,.2f} USDC 買 ETH，滑價容忍度 {res.slippage:.2%}，"
          f"{'加密' if res.encrypted else '不加密'}")
    print(f"             沒被攻擊時應拿到 {res.victim_baseline:.6f} ETH，"
          f"最低可接受 {res.victim_baseline * (1 - res.slippage):.6f} ETH")

    print("\n[Mempool：攻擊者看到的內容]")
    for e in res.mempool_view:
        if e.encrypted:
            print(f"  - {e.tx_id}（{e.sender}，出價 {e.fee_bid}）：密文 {e.ciphertext_len} bytes，"
                  f"開頭 {e.ciphertext.hex_prefix(16)}…  → 無法解析")
        else:
            print(f"  - {e.tx_id}（{e.sender}，出價 {e.fee_bid}）：{e.payload}")

    if res.colluding_members:
        print(f"\n[串通] 委員 {'、'.join(map(str, res.colluding_members))} 把份額交給了攻擊機器人")

    print("\n[攻擊機器人日誌]")
    for line in res.bot_logs:
        print(f"  - {line}")

    print("\n[打包者]")
    for line in rec.builder_log:
        print(f"  - {line}")

    print("\n[委員會解密]")
    for line in rec.decrypt_log:
        print(f"  - {line}")
    if not res.committee:
        print("  - 沒有加密交易，委員會不需要解密")

    print(f"\n[區塊交易順序] order_commitment = {rec.order_commitment}")
    for i, r in enumerate(rec.results, 1):
        role = ROLE.get(r.sender, r.sender)
        tag = "（加密，承諾後解密）" if r.decrypted else ""
        if r.status == "success":
            token_out = "ETH" if r.token_in == "USDC" else "USDC"
            detail = f"{r.amount_in:,.6f} {r.token_in} -> {r.amount_out:,.6f} {token_out}{tag}"
        else:
            detail = f"失敗：{r.error}"
        print(f"  {i}. [{role}] {r.tx_id:<14} {detail}")

    eth1, usdc1 = rec.pool_after
    print(f"\n[池子最終狀態] {eth1:,.6f} ETH / {usdc1:,.2f} USDC")

    print("\n[結果]")
    print(f"  你實際拿到     {res.victim_received:.6f} ETH")
    print(f"  沒被攻擊應拿到 {res.victim_baseline:.6f} ETH")
    print(f"  少拿了         {res.loss_eth:.6f} ETH（{res.loss_pct:.3f}%）")
    print(f"  攻擊者獲利     {res.attacker_profit:,.4f} USDC（已扣 gas）")


if __name__ == "__main__":
    main()
