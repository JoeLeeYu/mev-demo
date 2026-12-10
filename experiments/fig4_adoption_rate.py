"""圖四：選擇加密的使用者比例 vs 攻擊者總利潤、未加密使用者的平均損失。

模型（sim.run_population）：1,000 個區塊，每個區塊一位隨機使用者，
交易大小 1,000–50,000 USDC、滑價 0.5%–5% 均勻隨機；每個區塊都從預設池子開始。
各個加密比例用同一批使用者（共同隨機數），只差在誰加密。
加密的區塊完整走「加密 → 排序 → 順序承諾 → 委員解密 → 執行」流程。

執行：python experiments/fig4_adoption_rate.py（多核心平行，約數分鐘）
"""

import os
import time

from _style import ATTACKER, REFERENCE, TEXT, TEXT_2, VICTIM, plt, save
from matplotlib.ticker import PercentFormatter, StrMethodFormatter

from mev.sim import POP_AMOUNT_RANGE, POP_SLIPPAGE_RANGE, run_population_sweep

N_BLOCKS = 1_000
RATES = [k / 10 for k in range(11)]
SEED = 0


def main() -> None:
    workers = max(1, (os.cpu_count() or 2) - 2)
    print(f"圖四：加密比例 vs 攻擊者總利潤（{N_BLOCKS:,} 個區塊，seed {SEED}，{workers} 個行程平行）")
    t0 = time.time()

    def progress(done: int, total: int) -> None:
        if done % 200 == 0 or done == total:
            print(f"  已模擬 {done:,} / {total:,} 個區塊情境（{time.time() - t0:.0f} 秒）", flush=True)

    results = run_population_sweep(N_BLOCKS, RATES, seed=SEED, workers=workers, progress=progress)

    print(f"\n{'加密比例':>8} {'加密人數':>8} {'被夾人數':>8} {'攻擊者總利潤 (USDC)':>20} "
          f"{'未加密者平均損失':>14} {'全體平均損失':>12}")
    for r in results:
        ml = r.mean_loss_pct_unencrypted
        print(f"{r.encrypt_rate:>8.0%} {r.n_encrypted:>8} {r.n_sandwiched:>8} "
              f"{r.total_attacker_profit:>20,.2f} {('—' if ml is None else f'{ml:.4f}%'):>14} "
              f"{r.mean_loss_pct_all:>11.4f}%")

    p0 = results[0].total_attacker_profit
    print("\n與「完全線性下降」的差距（實際利潤 − 線性參考）：")
    for r in results:
        print(f"  {r.encrypt_rate:>4.0%}：{r.total_attacker_profit - p0 * (1 - r.encrypt_rate):>+10,.2f} USDC")
    print(f"\n全部完成，共 {time.time() - t0:.0f} 秒")

    xs = [r.encrypt_rate for r in results]
    fig, (a, b) = plt.subplots(1, 2, figsize=(12, 4.8))

    profits = [r.total_attacker_profit for r in results]
    a.plot([0, 1], [p0, 0], color=REFERENCE, linestyle=(0, (5, 4)), linewidth=1.5,
           label="參考：完全線性下降")
    a.plot(xs, profits, "-o", color=ATTACKER, markersize=7, markeredgecolor="white",
           markeredgewidth=1.5, label="攻擊者總利潤")
    for x, y in [(xs[0], profits[0]), (xs[5], profits[5])]:
        a.annotate(f"{y:,.0f}", xy=(x, y), xytext=(8, 6), textcoords="offset points", fontsize=10, color=TEXT)
    a.set_xlim(-0.03, 1.05)
    a.set_ylim(0, p0 * 1.12)
    a.xaxis.set_major_formatter(PercentFormatter(1.0))
    a.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    a.set_xlabel("選擇加密的使用者比例")
    a.set_ylabel(f"攻擊者總利潤（USDC，{N_BLOCKS:,} 個區塊）")
    a.set_title("攻擊者總利潤隨加密比例下降")
    a.legend(loc="upper right")

    pts = [(r.encrypt_rate, r.mean_loss_pct_unencrypted) for r in results
           if r.mean_loss_pct_unencrypted is not None]
    bx, by = zip(*pts)
    b.plot(bx, by, "-o", color=VICTIM, markersize=7, markeredgecolor="white", markeredgewidth=1.5)
    for x, y in [pts[0], pts[len(pts) // 2], pts[-1]]:
        b.annotate(f"{y:.2f}%", xy=(x, y), xytext=(4 if x == 0 else 0, 10), textcoords="offset points",
                   ha="left" if x == 0 else "center", fontsize=10, color=TEXT)
    b.set_xlim(-0.03, 1.05)
    b.set_ylim(0, max(by) * 1.4)
    b.xaxis.set_major_formatter(PercentFormatter(1.0))
    b.set_xlabel("選擇加密的使用者比例")
    b.set_ylabel("未加密使用者的平均損失（%）")
    b.set_title("沒加密的人，平均損失幾乎不變")

    lo, hi = POP_AMOUNT_RANGE
    fig.text(0.0, -0.05, f"每個區塊一位隨機使用者：交易 {lo:,.0f}–{hi:,.0f} USDC、滑價 "
             f"{POP_SLIPPAGE_RANGE[0]:.1%}–{POP_SLIPPAGE_RANGE[1]:.0%} 均勻隨機；每個區塊從 100 ETH / 200,000 USDC 開始；"
             f"seed {SEED}。100% 時沒有未加密的人，右圖不畫該點。", fontsize=9, color=TEXT_2, ha="left")
    fig.tight_layout(w_pad=3)
    save(fig, "fig4_adoption_rate.png")


if __name__ == "__main__":
    main()
