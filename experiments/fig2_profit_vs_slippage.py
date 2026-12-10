"""圖二：滑價容忍度 vs 攻擊者利潤（USDC），受害者交易固定 20,000 USDC。

執行：python experiments/fig2_profit_vs_slippage.py
"""

from _style import ATTACKER, TEXT, TEXT_2, boundary_summary, plt, save
from matplotlib.ticker import StrMethodFormatter

from mev.sim import run_scenario

AMOUNT = 20_000
SLIPPAGES = [round(0.005 + 0.0025 * k, 4) for k in range(39)]   # 0.5% 到 10%，每 0.25%
SEED = 0
MARK = [0.005, 0.01, 0.03, 0.05, 0.10]


def main() -> None:
    print(f"圖二：滑價容忍度 vs 攻擊者利潤（受害者 {AMOUNT:,} USDC，明文 mempool）")
    profits, losses, decisions = [], [], []
    for s in SLIPPAGES:
        res = run_scenario(AMOUNT, s, encrypted=False, collusion=False, seed=SEED)
        profits.append(res.attacker_profit)
        losses.append(res.loss_pct)
        decisions += res.bot_decisions

    print(f"\n{'滑價':>6} {'攻擊者利潤 (USDC)':>18} {'受害者損失':>10}")
    for s, p, l in zip(SLIPPAGES, profits, losses):
        print(f"{s:>6.2%} {p:>18,.2f} {l:>9.3f}%")
    print()
    print(boundary_summary(decisions))

    xs = [s * 100 for s in SLIPPAGES]
    fig, ax = plt.subplots(figsize=(8, 4.8))
    ax.plot(xs, profits, color=ATTACKER)
    for s in MARK:
        i = SLIPPAGES.index(s)
        ax.plot(xs[i], profits[i], "o", color=ATTACKER, markersize=7,
                markeredgecolor="white", markeredgewidth=1.5)
        ax.annotate(f"{profits[i]:,.0f}", xy=(xs[i], profits[i]), xytext=(0, 9),
                    textcoords="offset points", ha="center", fontsize=10, color=TEXT)
    ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, max(profits) * 1.12)
    ax.set_xlabel("受害者的滑價容忍度（%）")
    ax.set_ylabel("攻擊者利潤（USDC，已扣 gas）")
    ax.set_title(f"滑價設得越寬，攻擊者從 {AMOUNT:,} USDC 的買單裡拿走越多")
    fig.text(0.0, -0.04, "池子 100 ETH / 200,000 USDC，手續費 0.3%；攻擊者兩筆交易 gas 共 40 USDC。",
             fontsize=9, color=TEXT_2, ha="left")
    save(fig, "fig2_profit_vs_slippage.png")


if __name__ == "__main__":
    main()
