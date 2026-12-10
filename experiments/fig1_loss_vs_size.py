"""圖一：受害者交易大小 vs 受害者損失（%），滑價 0.5%、1%、3% 三條線。

執行：python experiments/fig1_loss_vs_size.py
"""

from _style import RAMP3, TEXT, TEXT_2, boundary_summary, plt, save

from mev.sim import run_scenario

SIZES = list(range(1_000, 50_001, 1_000))
SLIPPAGES = [0.005, 0.01, 0.03]
SEED = 0


def main() -> None:
    print("圖一：受害者交易大小 vs 損失（明文 mempool，每次從預設池子開始）")
    curves: dict[float, list[float]] = {}
    decisions = []
    for s in SLIPPAGES:
        losses = []
        for a in SIZES:
            res = run_scenario(a, s, encrypted=False, collusion=False, seed=SEED)
            losses.append(res.loss_pct)
            decisions += res.bot_decisions
        curves[s] = losses

    print(f"\n{'交易大小 (USDC)':>14} " + " ".join(f"{f'滑價 {s:.1%}':>10}" for s in SLIPPAGES))
    for i, a in enumerate(SIZES):
        if a % 5_000 == 0 or a == SIZES[0]:
            print(f"{a:>14,} " + " ".join(f"{curves[s][i]:>9.3f}%" for s in SLIPPAGES))

    print()
    for s in SLIPPAGES:
        first = next((a for a, l in zip(SIZES, curves[s]) if l > 1e-9), None)
        if first is None:
            print(f"滑價 {s:.1%}：整個範圍內都沒有被攻擊")
        else:
            attacked = [l for l in curves[s] if l > 1e-9]
            print(f"滑價 {s:.1%}：從 {first:,} USDC 開始被攻擊；被攻擊時損失 "
                  f"{min(attacked):.4f}% ~ {max(attacked):.4f}%")
    print(boundary_summary(decisions))

    fig, ax = plt.subplots(figsize=(8, 4.8))
    for s, color in zip(SLIPPAGES, RAMP3):
        ax.plot([a / 1000 for a in SIZES], curves[s], color=color, label=f"滑價 {s:.1%}")
        ax.annotate(f"滑價 {s:.1%}", xy=(SIZES[-1] / 1000, curves[s][-1]), xytext=(6, 0),
                    textcoords="offset points", va="center", fontsize=10, color=TEXT)
    ax.set_xlim(0, SIZES[-1] / 1000 * 1.13)
    ax.set_ylim(bottom=-0.08, top=max(SLIPPAGES) * 100 * 1.3)
    ax.set_xlabel("受害者交易大小（千 USDC）")
    ax.set_ylabel("受害者損失（%，相對於沒被攻擊）")
    ax.set_title("交易大到值得攻擊後，損失剛好等於滑價容忍度")
    ax.legend(loc="upper center", ncol=3)
    fig.text(0.0, -0.04, "池子 100 ETH / 200,000 USDC，手續費 0.3%；攻擊者每筆交易 gas 20 USDC；"
             "損失 0 代表攻擊不划算、機器人放棄。", fontsize=9, color=TEXT_2, ha="left")
    save(fig, "fig1_loss_vs_size.png")


if __name__ == "__main__":
    main()
