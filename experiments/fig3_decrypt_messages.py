"""圖三：委員數 n、批次大小 B 與解密時的訊息數。

以計數模型為主：天真門檻解密每筆加密交易需要 t 到 n 則訊息（每位回應的委員送一則部分解密），
一批 B 筆就是 B·t 到 B·n 則，隨 n × B 成長。門檻 t 取過半數：t = ⌊n/2⌋ + 1（n = 5 時 t = 3）。

小規模（n ≤ 10、B ≤ 20）實際執行 partial_decrypt，用全域計數器數出訊息數，驗證模型。

對照線「批次門檻加密（BTE）為 O(n)」取自文獻（Choudhuri et al., USENIX Security 2024）：
每位委員對整批只送一則部分解密，與 B 無關。這條線不是本專案實作。

執行：python experiments/fig3_decrypt_messages.py（實測約需 2 分鐘）
"""

import time

from _style import ORANGE, REFERENCE, TEXT, TEXT_2, VICTIM, plt, save
from matplotlib.ticker import StrMethodFormatter

from mev.sim import measure_decrypt_messages

B_FIXED = 20          # 左圖固定的批次大小
N_FIXED = 10          # 右圖固定的委員數
N_RANGE = list(range(3, 51))
B_RANGE = list(range(1, 101))
N_MEASURED = [3, 5, 7, 10]
B_MEASURED = [1, 5, 10, 20]
SEED = 0


def threshold(n: int) -> int:
    return n // 2 + 1


def model_all(n: int, B: int) -> int:
    return B * n


def model_t(n: int, B: int) -> int:
    return B * threshold(n)


def model_bte(n: int, B: int) -> int:   # 文獻：每位委員每批 1 則
    return n


_cache: dict[tuple[int, int, bool], int] = {}


def measured(n: int, B: int, all_members: bool) -> int:
    key = (n, B, all_members)
    if key not in _cache:
        _cache[key] = measure_decrypt_messages(n, threshold(n), B, all_members=all_members, seed=SEED)
    return _cache[key]


def run_measurements() -> list[tuple[int, int, int, int, int, int]]:
    rows = []
    points = [(n, B_FIXED) for n in N_MEASURED] + [(N_FIXED, b) for b in B_MEASURED]
    for n, B in dict.fromkeys(points):
        t0 = time.time()
        m_t, m_all = measured(n, B, False), measured(n, B, True)
        rows.append((n, threshold(n), B, m_t, m_all, round(time.time() - t0, 1)))
        ok = m_t == model_t(n, B) and m_all == model_all(n, B)
        print(f"  n={n:>2} t={threshold(n)} B={B:>2}：實測 t 人 {m_t:>4} 則（模型 {model_t(n, B):>4}）、"
              f"全員 {m_all:>4} 則（模型 {model_all(n, B):>4}）{'✓' if ok else '✗ 不一致'}"
              f"  [{rows[-1][-1]} 秒]")
        if not ok:
            raise SystemExit("實測訊息數與計數模型不一致")
    return rows


def label_end(ax, x, y, text, color):
    ax.annotate(text, xy=(x, y), xytext=(6, 0), textcoords="offset points", va="center",
                fontsize=9.5, color=TEXT)


def panel(ax, xs, x_measured, fixed_kw, xlabel, title):
    def args(x):
        return (x, fixed_kw["B"]) if "B" in fixed_kw else (fixed_kw["n"], x)

    y_all = [model_all(*args(x)) for x in xs]
    y_t = [model_t(*args(x)) for x in xs]
    y_bte = [model_bte(*args(x)) for x in xs]
    ax.plot(xs, y_all, color=VICTIM, label="天真版：n 位委員全部回應（B·n）")
    ax.plot(xs, y_t, color=ORANGE, label="天真版：剛好 t 位回應（B·t，本專案）")
    ax.plot(xs, y_bte, color=REFERENCE, linestyle=(0, (5, 4)), label="BTE 論文結果：O(n)（取自文獻）")

    mx = x_measured
    ax.plot(mx, [measured(*args(x), True) for x in mx], "o", color=VICTIM, markersize=7,
            markeredgecolor="white", markeredgewidth=1.5, zorder=5)
    ax.plot(mx, [measured(*args(x), False) for x in mx], "o", color=ORANGE, markersize=7,
            markeredgecolor="white", markeredgewidth=1.5, zorder=5)
    ax.plot([], [], "o", color=TEXT_2, markersize=7, markeredgecolor="white",
            label="實測（實際執行 partial_decrypt）")

    label_end(ax, xs[-1], y_all[-1], "B·n", VICTIM)
    label_end(ax, xs[-1], y_t[-1], "B·t", ORANGE)
    label_end(ax, xs[-1], y_bte[-1], "BTE（文獻）", REFERENCE)
    ax.set_xlim(0, xs[-1] * 1.18)
    ax.set_ylim(0, max(y_all) * 1.08)
    ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    ax.set_xlabel(xlabel)
    ax.set_title(title)


def main() -> None:
    print("圖三：解密時的訊息數（t = ⌊n/2⌋ + 1）")
    print("\n小規模實測（實際執行 partial_decrypt，用全域計數器計數）：")
    run_measurements()

    print("\n計數模型（每批總訊息數）：")
    print(f"{'n':>4} {'t':>3} {'B':>4} {'B·t':>7} {'B·n':>7} {'BTE(文獻)':>10}")
    for n, B in [(5, 20), (10, 20), (20, 20), (50, 20), (10, 1), (10, 50), (10, 100), (50, 100)]:
        print(f"{n:>4} {threshold(n):>3} {B:>4} {model_t(n, B):>7,} {model_all(n, B):>7,} {model_bte(n, B):>10,}")

    fig, (a, b) = plt.subplots(1, 2, figsize=(12, 4.8))
    panel(a, N_RANGE, N_MEASURED, {"B": B_FIXED}, "委員數 n",
          f"固定批次 B = {B_FIXED}：訊息數隨委員數成長")
    panel(b, B_RANGE, B_MEASURED, {"n": N_FIXED}, "批次大小 B（一批幾筆加密交易）",
          f"固定 n = {N_FIXED}（t = {threshold(N_FIXED)}）：天真版隨批次成長，BTE 不變")
    a.set_ylabel("一批交易解密的總訊息數")
    handles, labels = a.get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.06))
    fig.text(0.0, -0.13, "實線與圓點為本專案（天真門檻解密，每則訊息 = 一位委員對一筆交易的部分解密）；"
             "虛線取自文獻（Choudhuri et al., USENIX Security 2024），不是本專案實作。",
             fontsize=9, color=TEXT_2, ha="left")
    fig.tight_layout(w_pad=3)
    save(fig, "fig3_decrypt_messages.png")


if __name__ == "__main__":
    main()
