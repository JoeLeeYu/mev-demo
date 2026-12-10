"""四張實驗圖共用的設定：字型、顏色、存檔。

顏色取自 dataviz 參考色盤，已用 validate_palette.js 驗證（白底）：
  - 攻擊者紅 / 受害者藍：色盲可分（CVD ΔE 23.1），對白底對比皆 ≥ 3:1
  - 滑價三條線：同一藍色系由淺到深（序數色階，最淺一階對白底 2.06:1）
  - 圖三的藍 / 橘：色盲可分（ΔE 26.6）；橘色對白底只有 2.88:1，所以線上一律直接標文字
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:          # 讓 `python experiments/figX.py` 也找得到 mev 套件
    sys.path.insert(0, str(ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

FIG_DIR = ROOT / "figures"

TEXT = "#191919"
TEXT_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"

ATTACKER = "#ec4647"
VICTIM = "#257de0"
ORANGE = "#f47230"
REFERENCE = "#8a8a8a"           # 取自文獻的對照線
RAMP3 = ["#84b9f3", "#257de0", "#0f4a96"]   # 由淺到深：滑價小 → 大

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Microsoft JhengHei", "Noto Sans TC", "PingFang TC", "Heiti TC",
                        "Arial Unicode MS", "DejaVu Sans"],
    "axes.unicode_minus": False,
    "figure.dpi": 110,
    "savefig.dpi": 200,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.edgecolor": AXIS,
    "axes.labelcolor": TEXT_2,
    "axes.titlecolor": TEXT,
    "axes.titlesize": 13,
    "axes.titleweight": "bold",
    "axes.titlelocation": "left",
    "axes.titlepad": 12,
    "axes.labelsize": 11,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "axes.axisbelow": True,
    "grid.color": GRID,
    "grid.linewidth": 0.8,
    "xtick.color": TEXT_2,
    "ytick.color": TEXT_2,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "lines.linewidth": 2,
    "legend.frameon": False,
    "legend.fontsize": 10,
})


def save(fig, name: str) -> Path:
    FIG_DIR.mkdir(exist_ok=True)
    path = FIG_DIR / name
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print(f"\n已輸出 {path.relative_to(ROOT)}")
    return path


def boundary_summary(decisions) -> str:
    """統計有送出攻擊的決策中，最佳先買量 x* 等於邊界 x_max 的比例。"""
    attacked = [d for d in decisions if d.submitted]
    if not attacked:
        return "沒有任何一筆被攻擊，無法統計 x* 是否落在邊界"
    at = sum(1 for d in attacked if d.at_boundary)
    return (f"有攻擊的 {len(attacked)} 筆中，x* = x_max（落在邊界）的有 {at} 筆，"
            f"比例 {at / len(attacked):.1%}")
