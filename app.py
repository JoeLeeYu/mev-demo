"""MEV 攻擊與門檻加密雙視角展示平台（不更動 mev/ 底層核心邏輯）。

執行：streamlit run app.py

架構設計（雙視角分離）：
  1. 【交易所前台】仿主流 DEX（Uniswap / 機構級亮色金融介面）：
     交易者在此輸入金額、滑價並選擇是否開啟「門檻加密保護（速度換安全）」。
     前台僅呈現交易者當下看得到的正常成交收據，不劇透任何 MEV 攻擊細節。
  2. 【工程師監控後台】獨立深色遙測控制台（Grafana / 鏈上節點監控風格）：
     並排對比前台送出的多筆歷史交易，揭露隱性滑點損失、Mempool 明文/密文封包、
     區塊排序承諾雜湊、委員會門檻解密狀態，並整合四張量化實驗圖。
"""

from __future__ import annotations

import html
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from mev import sim
from mev.amm import default_pool

USDC, ETH = "USDC", "ETH"
FIG_DIR = Path(__file__).resolve().parent / "figures"

# ---------------------------------------------------------------------------
# 雙視角 CSS：亮色金融交易所前台 vs. 深色工程師監控後台
# ---------------------------------------------------------------------------

CSS = """
<style>
:root {
  --font-sans: "Inter", "Noto Sans TC", "Microsoft JhengHei", sans-serif;
  --font-mono: "JetBrains Mono", Consolas, monospace;
}
.block-container { padding-top: 2.2rem; padding-bottom: 2.5rem; max-width: 1360px; }
div[data-testid="stTabs"] button[role="tab"] {
  font-family: var(--font-sans);
  font-weight: 600;
  font-size: 1rem;
  padding: 0.65rem 1.25rem;
}

/* ===== Tab 1：交易所前台（亮色金融風格） ===== */
.dex-banner {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; padding: 14px 20px; background: #FFFFFF; border: 1px solid #E2E8F0;
  border-radius: 12px; margin-bottom: 16px;
}
.dex-brand { font-size: 1.25rem; font-weight: 700; color: #0F172A; letter-spacing: -0.01em; }
.dex-pair { font-size: 0.88rem; color: #64748B; margin-top: 2px; }
.dex-stats { display: flex; flex-wrap: wrap; gap: 24px; }
.dex-stat-label { font-size: 0.78rem; color: #64748B; }
.dex-stat-val { font-family: var(--font-mono); font-size: 1.02rem; font-weight: 600; color: #0F172A; }

.swap-card-hdr {
  font-size: 1.08rem; font-weight: 700; color: #0F172A; margin-bottom: 10px;
  display: flex; justify-content: space-between; align-items: center;
}
.swap-badge {
  font-size: 0.75rem; font-weight: 600; padding: 3px 10px; border-radius: 999px;
  background: #EFF6FF; color: #1D4ED8; border: 1px solid #BFDBFE;
}
.quote-box {
  background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 10px;
  padding: 12px 14px; margin: 10px 0 14px;
}
.quote-row {
  display: flex; justify-content: space-between; font-size: 0.88rem; color: #475569; margin: 4px 0;
}
.quote-row b { font-family: var(--font-mono); color: #0F172A; }
.receipt-ok {
  background: #F0FDF4; border: 1px solid #BBF7D0; border-left: 4px solid #16A34A;
  border-radius: 10px; padding: 12px 16px; margin-top: 12px; color: #14532D; font-size: 0.92rem;
}
.receipt-fail {
  background: #FEF2F2; border: 1px solid #FECACA; border-left: 4px solid #DC2626;
  border-radius: 10px; padding: 12px 16px; margin-top: 12px; color: #7F1D1D; font-size: 0.92rem;
}
.ledger-scroll {
  max-height: 220px; overflow-y: auto; padding-right: 4px;
}
.ledger-row {
  display: grid; grid-template-columns: 54px 1fr 1.1fr 0.95fr 0.9fr 0.75fr; gap: 6px; align-items: center;
  padding: 9px 12px; background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 8px;
  margin-bottom: 6px; font-size: 0.84rem; color: #1E293B;
}
.ledger-hdr {
  display: grid; grid-template-columns: 54px 1fr 1.1fr 0.95fr 0.9fr 0.75fr; gap: 6px;
  padding: 4px 12px; font-size: 0.76rem; font-weight: 600; color: #64748B;
}
.ob-wrap { font-family: var(--font-mono); font-size: 0.78rem; }
.ob-hdr {
  display: grid; grid-template-columns: 1fr 1fr 0.9fr;
  font-size: 0.72rem; color: #94A3B8; padding-bottom: 6px; border-bottom: 1px solid #F1F5F9;
}
.ob-row {
  position: relative; display: grid; grid-template-columns: 1fr 1fr 0.9fr;
  padding: 4px 6px; border-radius: 4px; overflow: hidden; margin: 2px 0;
}
.ob-mid {
  display: flex; justify-content: space-between; align-items: center;
  background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 8px;
  padding: 6px 10px; margin: 6px 0;
}
.tag-std {
  display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.76rem; font-weight: 600;
  background: #F1F5F9; color: #334155;
}
.tag-enc {
  display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 0.76rem; font-weight: 600;
  background: #ECFDF5; color: #047857; border: 1px solid #A7F3D0;
}

/* ===== Tab 2：工程師監控後台（深色遙測風格） ===== */
.eng-shell {
  background: #0B1120; color: #E2E8F0; border: 1px solid #1E293B;
  border-radius: 14px; padding: 20px 24px; margin-top: 4px;
}
.eng-top {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  border-bottom: 1px solid #1E293B; padding-bottom: 14px; margin-bottom: 18px;
}
.eng-title {
  font-family: var(--font-mono); font-size: 1.12rem; font-weight: 600; color: #F8FAFC;
}
.eng-sub { font-size: 0.84rem; color: #94A3B8; margin-top: 3px; }
.eng-pill-ok {
  font-family: var(--font-mono); font-size: 0.8rem; padding: 4px 12px; border-radius: 6px;
  background: rgba(16, 185, 129, 0.12); color: #34D399; border: 1px solid rgba(52, 211, 153, 0.35);
}
.eng-pill-bad {
  font-family: var(--font-mono); font-size: 0.8rem; padding: 4px 12px; border-radius: 6px;
  background: rgba(248, 113, 113, 0.14); color: #F87171; border: 1px solid rgba(248, 113, 113, 0.4);
}
.eng-sec-title {
  font-family: var(--font-mono); font-size: 0.86rem; font-weight: 600; color: #93C5FD;
  text-transform: uppercase; letter-spacing: 0.05em; margin: 16px 0 8px;
}
.eng-grid-4 {
  display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 16px;
}
.eng-kpi {
  background: #111827; border: 1px solid #1F2937; border-radius: 8px; padding: 12px 14px;
}
.eng-kpi-lbl { font-size: 0.78rem; color: #94A3B8; }
.eng-kpi-val { font-family: var(--font-mono); font-size: 1.32rem; font-weight: 600; color: #F8FAFC; margin-top: 4px; }
.eng-kpi-val.red { color: #F87171; }
.eng-kpi-val.green { color: #34D399; }
.eng-kpi-val.amber { color: #FBBF24; }
.eng-kpi-sub { font-size: 0.75rem; color: #64748B; margin-top: 2px; font-family: var(--font-mono); }

.eng-panel {
  background: #111827; border: 1px solid #1F2937; border-radius: 8px; padding: 14px 16px;
  margin-bottom: 12px;
}
.eng-cmp-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
.eng-cmp-table th {
  text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155;
  color: #94A3B8; font-family: var(--font-mono); font-size: 0.78rem;
}
.eng-cmp-table td {
  padding: 9px 10px; border-bottom: 1px solid #1E293B; color: #E2E8F0;
  font-family: var(--font-mono);
}
.eng-cmp-table tr.row-bad td.loss { color: #F87171; font-weight: 600; }
.eng-cmp-table tr.row-ok td.loss { color: #34D399; font-weight: 600; }

.pkt-box {
  background: #030712; border: 1px solid #1E293B; border-radius: 6px; padding: 10px 12px;
  font-family: var(--font-mono); font-size: 0.8rem; color: #CBD5E1; word-break: break-all;
  margin-bottom: 8px;
}
.trace-item {
  border-left: 3px solid #334155; padding: 7px 12px; margin-bottom: 8px; background: #0F172A;
  border-radius: 0 6px 6px 0; font-size: 0.84rem;
}
.trace-item.bot { border-left-color: #F87171; }
.trace-item.victim { border-left-color: #60A5FA; }
.trace-item.ok { border-left-color: #34D399; }
.trace-mono { font-family: var(--font-mono); font-size: 0.78rem; color: #94A3B8; }

.quorum-bar { display: flex; flex-wrap: wrap; gap: 10px; margin: 8px 0; }
.q-node {
  font-family: var(--font-mono); font-size: 0.78rem; padding: 5px 10px; border-radius: 6px;
  border: 1px solid #334155; color: #94A3B8; background: #0F172A;
}
.q-node.ok { border-color: #10B981; color: #34D399; background: rgba(16, 185, 129, 0.1); }
.q-node.bad { border-color: #EF4444; color: #F87171; background: rgba(239, 68, 68, 0.12); }

@media (max-width: 768px) {
  .eng-grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .ledger-row, .ledger-hdr { grid-template-columns: 1fr 1fr; }
}
</style>
"""


def esc(s) -> str:
    return html.escape(str(s))


def price(reserves: tuple[float, float]) -> float:
    eth, usdc = reserves
    return usdc / eth


def was_sandwiched(res) -> bool:
    return any(r.sender == sim.BOT_NAME and r.status == "success" for r in res.block.results)


def mode_label(res) -> str:
    if not res.encrypted:
        return "公開 Mempool"
    return "門檻加密（委員串通）" if res.collusion else "門檻加密保護"


@st.cache_data(show_spinner=False, max_entries=64)
def run_cached(amount: float, slippage: float, encrypted: bool, collusion: bool, seed: int):
    return sim.run_scenario(amount, slippage, encrypted=encrypted, collusion=collusion, seed=seed)


def init_state() -> None:
    st.session_state.setdefault("history", [])
    st.session_state.setdefault("amount", 20_000.0)
    st.session_state.setdefault("slippage_pct", 1.0)
    st.session_state.setdefault("encrypted", False)
    st.session_state.setdefault("seed", 0)
    st.session_state.setdefault("test_collusion", False)


def append_trade(amount: float, slippage: float, encrypted: bool, collusion: bool, seed: int) -> None:
    res = run_cached(amount, slippage, encrypted, collusion, seed)
    idx = len(st.session_state.history) + 1
    st.session_state.history.append({"id": idx, "res": res})


# ---------------------------------------------------------------------------
# Tab 1: 交易所前台（亮色金融風格，不劇透攻擊）
# ---------------------------------------------------------------------------

def _build_market_candles(history: list[dict], count: int = 28) -> pd.DataFrame:
    """產生與單筆測試池脫鉤之大盤市場 K 線（維持自然波動，不被個人大額測試拉出垂直假線）。"""
    import math
    rows = []
    p = 1978.0
    for i in range(count):
        drift = (math.sin(i * 0.62) + math.cos(i * 0.29)) * 4.2 + 0.85
        op = p
        cl = max(1945.0, op + drift) if i < count - 1 else 2000.0 + (len(history) * 0.35 if history else 0.0)
        hi = max(op, cl) + 2.8 + ((i * 7) % 5)
        lo = min(op, cl) - 2.6 - ((i * 5) % 5)
        vol = 18.0 + ((i * 13) % 32) + (min(20.0, len(history) * 2.5) if i == count - 1 else 0.0)
        rows.append({
            "idx": i + 1,
            "open": round(op, 2),
            "high": round(hi, 2),
            "low": round(lo, 2),
            "close": round(cl, 2),
            "vol": round(vol, 2),
            "up": cl >= op,
        })
        p = cl
    df = pd.DataFrame(rows)
    df["ma7"] = df["close"].rolling(7, min_periods=1).mean()
    df["ma25"] = df["close"].rolling(25, min_periods=1).mean()
    return df


def render_dex_price_chart(history: list[dict]) -> alt.LayerChart:
    """K 線＋成交量合成單一圖層（vconcat 不支援隨容器縮放，會撐破卡片外框）。

    價格軸下方預留約 30% 空白給成交量柱，刻度只標在 K 棒實際價格範圍內。
    """
    import math
    df = _build_market_candles(history)
    color_scale = alt.Scale(domain=[True, False], range=["#10B981", "#EF4444"])

    lo, hi = float(df["low"].min()), float(df["high"].max())
    span = max(hi - lo, 1.0)
    price_scale = alt.Scale(domain=[lo - span * 0.45, hi + span * 0.05], zero=False, nice=False)
    tick_step = 10 if span <= 120 else 20
    ticks = list(range(int(math.ceil(lo / tick_step) * tick_step), int(hi) + 1, tick_step))
    price_axis = alt.Axis(values=ticks, orient="left", title="ETH / USDC")

    base = alt.Chart(df).encode(x=alt.X("idx:O", axis=None))
    rule = base.mark_rule(strokeWidth=1.2).encode(
        y=alt.Y("low:Q", scale=price_scale, axis=price_axis),
        y2="high:Q",
        color=alt.Color("up:N", scale=color_scale, legend=None),
    )
    bar = base.mark_bar(size=8).encode(
        y=alt.Y("open:Q", scale=price_scale),
        y2="close:Q",
        color=alt.Color("up:N", scale=color_scale, legend=None),
        tooltip=[
            alt.Tooltip("open:Q", title="開盤", format=",.2f"),
            alt.Tooltip("high:Q", title="最高", format=",.2f"),
            alt.Tooltip("low:Q", title="最低", format=",.2f"),
            alt.Tooltip("close:Q", title="收盤", format=",.2f"),
        ],
    )
    ma7 = base.mark_line(color="#2563EB", strokeWidth=1.4).encode(y=alt.Y("ma7:Q", scale=price_scale))
    ma25 = base.mark_line(color="#9333EA", strokeWidth=1.1).encode(y=alt.Y("ma25:Q", scale=price_scale))
    price_layer = alt.layer(rule, bar, ma7, ma25)

    vol_max = float(df["vol"].max())
    vol_layer = base.mark_bar(size=8, opacity=0.38).encode(
        y=alt.Y("vol:Q", scale=alt.Scale(domain=[0, vol_max * 3.4]), axis=None),
        color=alt.Color("up:N", scale=color_scale, legend=None),
    )

    return (
        alt.layer(vol_layer, price_layer)
        .resolve_scale(y="independent")
        .properties(height=240)
        .configure(background="#FFFFFF")
        .configure_axis(labelColor="#64748B", titleColor="#64748B", gridColor="#F1F5F9", domainColor="#E2E8F0")
        .configure_view(stroke=None)
    )


def render_order_book_html(mid: float) -> str:
    import math
    asks = []
    ask_cum = 0.0
    for i in range(5):
        px = mid + 0.4 + i * 1.15
        sz = 1.1 + (math.sin(mid * 0.7 + i * 1.9) + 1.0) * 1.65
        ask_cum += sz
        asks.append((px, sz, ask_cum))
    max_ask = asks[-1][2] or 1.0

    bids = []
    bid_cum = 0.0
    for i in range(5):
        px = mid - 0.4 - i * 1.15
        sz = 1.25 + (math.cos(mid * 0.6 + i * 2.1) + 1.0) * 1.75
        bid_cum += sz
        bids.append((px, sz, bid_cum))
    max_bid = bids[-1][2] or 1.0

    ask_html = "".join(
        f'<div class="ob-row">'
        f'<div style="position:absolute;inset:0 0 0 auto;width:{min(100, cum/max_ask*100):.0f}%;background:rgba(239,68,68,0.10)"></div>'
        f'<span style="position:relative;color:#DC2626;font-weight:600">{px:,.2f}</span>'
        f'<span style="position:relative;text-align:right;color:#334155">{sz:.3f}</span>'
        f'<span style="position:relative;text-align:right;color:#94A3B8">{cum:.2f}</span></div>'
        for px, sz, cum in reversed(asks)
    )
    bid_html = "".join(
        f'<div class="ob-row">'
        f'<div style="position:absolute;inset:0 0 0 auto;width:{min(100, cum/max_bid*100):.0f}%;background:rgba(16,185,129,0.10)"></div>'
        f'<span style="position:relative;color:#059669;font-weight:600">{px:,.2f}</span>'
        f'<span style="position:relative;text-align:right;color:#334155">{sz:.3f}</span>'
        f'<span style="position:relative;text-align:right;color:#94A3B8">{cum:.2f}</span></div>'
        for px, sz, cum in bids
    )
    buy_pct = round(bid_cum / (bid_cum + ask_cum) * 100)
    return (
        '<div class="ob-wrap">'
        '<div class="ob-hdr"><span>價格(USDC)</span><span style="text-align:right">數量(ETH)</span><span style="text-align:right">累計</span></div>'
        f'{ask_html}'
        f'<div class="ob-mid"><span style="color:#059669;font-weight:700;font-size:0.92rem">{mid:,.2f} ↑</span>'
        '<span style="color:#94A3B8;font-size:0.72rem">點差 0.04%</span></div>'
        f'{bid_html}'
        f'<div style="display:flex;justify-content:space-between;font-size:0.72rem;margin-top:8px">'
        f'<span style="color:#059669;font-weight:600">買盤 {buy_pct}%</span>'
        f'<span style="color:#DC2626;font-weight:600">賣盤 {100 - buy_pct}%</span></div>'
        f'<div style="height:5px;border-radius:99px;background:#FEE2E2;overflow:hidden;margin-top:3px">'
        f'<div style="height:100%;width:{buy_pct}%;background:#10B981"></div></div>'
        '</div>'
    )


def render_exchange_tab() -> None:
    pool0 = default_pool()
    history = st.session_state.history
    candles_df = _build_market_candles(history)
    latest_price = float(candles_df.iloc[-1]["close"])

    st.html(
        f"""
        <div class="dex-banner">
          <div>
            <div class="dex-brand">AuroraDEX · 即時去中心化交易平台</div>
            <div class="dex-pair">ETH / USDC 流動性池（Uniswap v2 · 0.30% Fee）</div>
          </div>
          <div class="dex-stats">
            <div><div class="dex-stat-label">市場現價</div><div class="dex-stat-val">{latest_price:,.2f} USDC</div></div>
            <div><div class="dex-stat-label">池內深度</div><div class="dex-stat-val">{pool0.reserve_eth:,.0f} ETH / {pool0.reserve_usdc:,.0f} USDC</div></div>
            <div><div class="dex-stat-label">手續費率</div><div class="dex-stat-val">0.30%</div></div>
            <div><div class="dex-stat-label">已成交筆數</div><div class="dex-stat-val">{len(history)}</div></div>
          </div>
        </div>
        """
    )

    col_kline, col_ob, col_right = st.columns([1.45, 0.9, 1.0], gap="medium")

    with col_right:
        with st.container(border=True):
            st.html(
                '<div class="swap-card-hdr"><span>閃兌 Swap</span>'
                '<span class="swap-badge">ETH / USDC</span></div>'
            )
            amount = st.number_input(
                "賣出金額 (USDC)", min_value=100.0, max_value=100_000.0, step=1_000.0,
                format="%.0f", key="amount",
            )
            slippage_pct = st.slider(
                "滑價容忍度 (Slippage Tolerance)", min_value=0.5, max_value=10.0, step=0.5,
                format="%.1f%%", key="slippage_pct",
                help="交易可接受的最大滑價範圍；超過此下限交易將自動撤回。",
            )
            encrypted = st.toggle(
                "隱私交易保護（門檻加密 Mempool）",
                key="encrypted",
                help="開啟後交易在排序完成前保持加密，可防範搶跑，但會增加 1 輪順序承諾與委員會解密延遲。",
            )

            est_out = pool0.quote(USDC, float(amount))
            min_out = est_out * (1.0 - float(slippage_pct) / 100.0)
            est_avg = float(amount) / est_out if est_out > 0 else 0.0
            mode_txt = "門檻加密排序（+承諾/解密延遲）" if encrypted else "標準公開 Mempool（即時廣播）"

            st.html(
                f"""
                <div class="quote-box">
                  <div class="quote-row"><span>買入（預估）</span><b>{est_out:,.4f} ETH</b></div>
                  <div class="quote-row"><span>預估成交均價</span><b>{est_avg:,.2f} USDC / ETH</b></div>
                  <div class="quote-row"><span>最低保底到帳</span><b>{min_out:,.4f} ETH</b></div>
                  <div class="quote-row"><span>送單通道</span><b>{esc(mode_txt)}</b></div>
                </div>
                """
            )

            if st.button("確認兌換 (Swap)", type="primary", use_container_width=True, key="submit"):
                with st.spinner("交易廣播與區塊打包中…" if not encrypted else "門檻加密排序與委員會解密中…"):
                    append_trade(float(amount), float(slippage_pct) / 100.0, bool(encrypted), False, int(st.session_state.seed))
                st.rerun()

            if history:
                last = history[-1]
                r = last["res"]
                if r.victim_status == "success":
                    avg_exec = r.amount / r.victim_received if r.victim_received > 0 else 0.0
                    enc_note = "｜已透過門檻加密排序" if r.encrypted else ""
                    st.html(
                        f'<div class="receipt-ok"><b>交易 #{last["id"]} 已上鏈確認</b><br>'
                        f'支付 <b>{r.amount:,.2f} USDC</b> → 實際入帳 <b>{r.victim_received:,.4f} ETH</b>'
                        f'（成交均價 {avg_exec:,.2f} USDC{esc(enc_note)}）</div>'
                    )
                else:
                    st.html(
                        f'<div class="receipt-fail"><b>交易 #{last["id"]} 未成交（已觸發滑價保護撤回）</b><br>'
                        f'市場價格波動超過您設定的 {r.slippage * 100:.1f}% 上限，資金未扣除。</div>'
                    )

    with col_ob:
        with st.container(border=True):
            st.markdown("**最佳五檔盤口 (Order Book)**")
            st.html(render_order_book_html(latest_price))

    with col_kline:
        with st.container(border=True):
            st.markdown("**ETH / USDC 市場 K 線圖（MA7 / MA25）**")
            st.altair_chart(render_dex_price_chart(history), theme=None, use_container_width=True)

        with st.container(border=True):
            st.markdown("**近期成交紀錄（前台可見資訊）**")
            if not history:
                st.caption("尚未送出交易。請於右側輸入金額並按下「確認兌換 (Swap)」。")
            else:
                st.html(
                    '<div class="ledger-hdr"><span>序號</span><span>賣出</span>'
                    '<span>實收</span><span>成交均價</span><span>通道</span><span>狀態</span></div>'
                )
                rows_html = []
                for item in reversed(history):
                    r = item["res"]
                    recv = f"{r.victim_received:,.4f} ETH" if r.victim_status == "success" else "滑價撤回"
                    avg_p = f"{r.amount / r.victim_received:,.1f}" if (r.victim_status == "success" and r.victim_received > 0) else "-"
                    tag = '<span class="tag-enc">門檻加密</span>' if r.encrypted else '<span class="tag-std">標準通道</span>'
                    status = "已成交" if r.victim_status == "success" else "已退回"
                    rows_html.append(
                        f'<div class="ledger-row"><span><b>#{item["id"]}</b></span>'
                        f'<span>{r.amount:,.0f}</span><span><b>{recv}</b></span>'
                        f'<span>{avg_p}</span><span>{tag}</span><span>{status}</span></div>'
                    )
                st.html(f'<div class="ledger-scroll">{"".join(rows_html)}</div>')


# ---------------------------------------------------------------------------
# Tab 2: 工程師後台監控與損失鑑識（深色遙測風格）
# ---------------------------------------------------------------------------

def render_eng_price_chart(res) -> alt.LayerChart:
    rec = res.block
    rows = [{"order": 0, "step": "0.初始", "price": price(rec.pool_before), "who": "初始"}]
    for i, r in enumerate(rec.results, start=1):
        if r.sender == sim.BOT_NAME:
            lbl = f"{i}.Bot買入" if r.token_in == USDC else f"{i}.Bot倒貨"
            who = "攻擊者"
        elif r.sender == sim.VICTIM_NAME:
            lbl = f"{i}.用戶成交"
            who = "用戶"
        else:
            lbl = f"{i}.{r.tx_id}"
            who = "其他"
        rows.append({"order": i, "step": lbl, "price": price(r.pool_after or rec.pool_before), "who": who})

    df = pd.DataFrame(rows)
    order = list(df["step"])
    palette = {"初始": "#94A3B8", "攻擊者": "#F87171", "用戶": "#60A5FA", "無攻擊基準": "#34D399"}
    present = set(df["who"])
    sandwiched = was_sandwiched(res) and res.victim_status == "success"
    if sandwiched:
        present.add("無攻擊基準")
    domain = [k for k in palette if k in present]

    x = alt.X("step:N", sort=order, title=None, axis=alt.Axis(labelAngle=0))
    y = alt.Y("price:Q", scale=alt.Scale(zero=False, nice=True), title="池內價格 (USDC/ETH)")
    color = alt.Color("who:N", title=None, scale=alt.Scale(domain=domain, range=[palette[k] for k in domain]),
                      legend=alt.Legend(orient="bottom"))

    layers = [
        alt.Chart(df).mark_line(color="#475569", strokeWidth=2).encode(x=x, y=y),
        alt.Chart(df).mark_circle(size=140, opacity=1).encode(x=x, y=y, color=color),
        alt.Chart(df).mark_text(dy=-14, color="#F8FAFC", fontSize=12).encode(x=x, y=y, text=alt.Text("price:Q", format=",.0f")),
    ]

    if sandwiched:
        eth0, usdc0 = rec.pool_before
        base_p = (usdc0 + res.amount) / (eth0 - res.victim_baseline)
        user_step = next(r["step"] for r in rows if r["who"] == "用戶")
        bdf = pd.DataFrame([
            {"step": "0.初始", "price": price(rec.pool_before), "who": "無攻擊基準"},
            {"step": user_step, "price": base_p, "who": "無攻擊基準"},
        ])
        layers.insert(0, alt.Chart(bdf).mark_line(strokeDash=[5, 4], strokeWidth=2).encode(x=x, y=y, color=color))

    return (
        alt.layer(*layers)
        .properties(height=260)
        .configure(background="#111827")
        .configure_view(stroke=None)
        .configure_axis(labelColor="#94A3B8", titleColor="#94A3B8", gridColor="#1F2937", domainColor="#334155")
        .configure_legend(labelColor="#E2E8F0", labelFontSize=12)
    )


def render_monitor_tab() -> None:
    history = st.session_state.history

    # 控制列：一鍵產生對照組 + 進階串通測試 + seed
    ctrl1, ctrl2, ctrl3, ctrl4 = st.columns([1.4, 1.4, 0.9, 0.9])
    with ctrl1:
        if st.button("載入標準對照組（公開 vs. 門檻加密）", use_container_width=True, key="load_pair"):
            st.session_state.history = []
            s = int(st.session_state.seed)
            append_trade(20_000.0, 0.01, False, False, s)
            append_trade(20_000.0, 0.01, True, False, s)
            st.rerun()
    with ctrl2:
        if st.button("壓力測試：模擬 3 位委員串通（Act 3）", use_container_width=True, key="load_collusion"):
            append_trade(float(st.session_state.amount), float(st.session_state.slippage_pct) / 100.0,
                         True, True, int(st.session_state.seed))
            st.rerun()
    with ctrl3:
        st.number_input("Seed", min_value=0, max_value=10_000, step=1, key="seed")
    with ctrl4:
        if st.button("清除監控紀錄", use_container_width=True, key="clear_hist"):
            st.session_state.history = []
            st.rerun()

    if not history:
        st.html(
            '<div class="eng-shell"><div class="eng-top">'
            '<div><div class="eng-title">MEV_TELEMETRY_CONSOLE // 鏈上監控與損失鑑識</div>'
            '<div class="eng-sub">目前尚無交易紀錄。請先至「交易所前台」送出交易，或點擊上方「載入標準對照組」。</div></div>'
            '<span class="eng-pill-ok">IDLE</span></div></div>'
        )
        return

    # 1. 多筆交易並排對比矩陣
    rows_html = []
    for item in history:
        r = item["res"]
        sand = was_sandwiched(r)
        row_cls = "row-bad" if sand else "row-ok"
        recv_txt = f"{r.victim_received:,.4f}" if r.victim_status == "success" else "FAILED"
        loss_txt = f"-{r.loss_eth:,.4f} ETH ({r.loss_pct:.2f}%)" if r.loss_eth > 1e-12 else "0.0000 ETH (0.00%)"
        cost_txt = f"順序承諾 + {len(r.committee)}/5 委員解密" if r.encrypted else "0 (明文即時廣播)"
        rows_html.append(
            f'<tr class="{row_cls}">'
            f'<td>#{item["id"]}</td>'
            f'<td>{esc(mode_label(r))}</td>'
            f'<td>{r.amount:,.0f} USDC</td>'
            f'<td>{r.victim_baseline:,.4f} ETH</td>'
            f'<td>{recv_txt}</td>'
            f'<td class="loss">{loss_txt}</td>'
            f'<td>{r.attacker_profit:,.2f} USDC</td>'
            f'<td>{esc(cost_txt)}</td>'
            f'</tr>'
        )

    latest_item = history[-1]
    sel_ids = [item["id"] for item in history]
    selected_id = st.selectbox(
        "選擇要深入鑑識的交易序號",
        options=sel_ids,
        index=len(sel_ids) - 1,
        format_func=lambda i: f"Tx #{i} — {mode_label(history[i - 1]['res'])}",
        # key 綁定交易筆數：每新增一筆就重建選單，自動選到最新交易（否則 Streamlit 會沿用上次選的序號）
        key=f"inspect_id_{len(history)}",
    )
    res = history[selected_id - 1]["res"]
    sand = was_sandwiched(res)
    status_pill = (
        '<span class="eng-pill-bad">ALERT // SANDWICH DETECTED</span>'
        if sand else '<span class="eng-pill-ok">VERIFIED // ZERO MEV LOSS</span>'
    )

    loss_cls = "red" if res.loss_eth > 1e-12 else "green"
    profit_cls = "red" if res.attacker_profit > 1e-9 else "green"
    comm_txt = f"1 承諾 + {len(res.committee)} 解密" if res.encrypted else "0 輪 (無保護)"

    st.html(
        f"""
        <div class="eng-shell">
          <div class="eng-top">
            <div>
              <div class="eng-title">MEV_TELEMETRY_CONSOLE // 鏈上監控與損失鑑識</div>
              <div class="eng-sub">監控對象：Uniswap v2 Pool (100 ETH / 200,000 USDC, 0.3% Fee) ｜ Seed {res.seed}</div>
            </div>
            {status_pill}
          </div>

          <div class="eng-sec-title">[01] 多筆交易並排對比矩陣（前台未揭露之隱性損失）</div>
          <div class="eng-panel" style="overflow-x:auto;">
            <table class="eng-cmp-table">
              <thead>
                <tr>
                  <th>ID</th><th>加密模式</th><th>投入金額</th><th>無攻擊基準</th>
                  <th>實際入帳</th><th>隱性滑點損失</th><th>攻擊者淨利</th><th>安全延遲代價</th>
                </tr>
              </thead>
              <tbody>{"".join(rows_html)}</tbody>
            </table>
          </div>

          <div class="eng-sec-title">[02] 單筆深度鑑識：Tx #{selected_id}（{esc(mode_label(res))}）</div>
          <div class="eng-grid-4">
            <div class="eng-kpi">
              <div class="eng-kpi-lbl">無攻擊應得 (Baseline)</div>
              <div class="eng-kpi-val">{res.victim_baseline:,.4f} ETH</div>
              <div class="eng-kpi-sub">pool.quote()</div>
            </div>
            <div class="eng-kpi">
              <div class="eng-kpi-lbl">交易者隱性損失</div>
              <div class="eng-kpi-val {loss_cls}">-{res.loss_eth:,.4f} ETH</div>
              <div class="eng-kpi-sub">-{res.loss_pct:.2f}% slippage</div>
            </div>
            <div class="eng-kpi">
              <div class="eng-kpi-lbl">攻擊者抽取淨利</div>
              <div class="eng-kpi-val {profit_cls}">{res.attacker_profit:,.2f} USDC</div>
              <div class="eng-kpi-sub">已扣除雙向 Gas 40 USDC</div>
            </div>
            <div class="eng-kpi">
              <div class="eng-kpi-lbl">密碼學通訊代價</div>
              <div class="eng-kpi-val amber">{esc(comm_txt)}</div>
              <div class="eng-kpi-sub">order_commit: {esc(res.block.order_commitment[:10])}…</div>
            </div>
          </div>
        </div>
        """
    )

    # Mempool 封包視圖 + 區塊執行軌跡
    c_left, c_right = st.columns([1, 1], gap="medium")
    with c_left:
        pkt_blocks = []
        for e in res.mempool_view:
            if e.encrypted:
                hx = e.ciphertext.hex_prefix(24)
                hx_sp = " ".join(hx[i:i + 4] for i in range(0, len(hx), 4))
                pkt_blocks.append(
                    f'<div class="pkt-box"><b>[{esc(e.tx_id)}]</b> sender={esc(e.sender)} fee_bid={e.fee_bid:g} '
                    f'| <span style="color:#34D399;">ENCRYPTED ({e.ciphertext_len}B + AAD)</span><br>'
                    f'c1||nonce||ct: {esc(hx_sp)} …</div>'
                )
            else:
                pkt_blocks.append(
                    f'<div class="pkt-box"><b>[{esc(e.tx_id)}]</b> sender={esc(e.sender)} fee_bid={e.fee_bid:g} '
                    f'| <span style="color:#F87171;">PLAINTEXT EXPOSED</span><br>'
                    f'payload: {esc(e.payload)}</div>'
                )
        logs_html = "<br>".join(f"&gt; {esc(line)}" for line in res.bot_logs)
        st.html(
            f'<div class="eng-shell" style="margin-top:0; padding:16px;">'
            f'<div class="eng-sec-title" style="margin-top:0;">[03] Mempool 封包監聽與 Bot 決策日誌</div>'
            f'{"".join(pkt_blocks)}'
            f'<div class="pkt-box" style="color:#94A3B8;">{logs_html}</div>'
            f'</div>'
        )

    with c_right:
        trace_items = []
        for i, r in enumerate(res.block.results, 1):
            cls = "bot" if r.sender == sim.BOT_NAME else ("victim" if r.sender == sim.VICTIM_NAME else "ok")
            if r.status == "success":
                out_tok = "ETH" if r.token_in == USDC else "USDC"
                detail = f"{r.amount_in:,.2f} {r.token_in} → {r.amount_out:,.4f} {out_tok}"
            else:
                detail = f"FAILED ({r.error})"
            dec_tag = f" | 解密委員: {r.decrypted_by}" if r.decrypted else ""
            trace_items.append(
                f'<div class="trace-item {cls}">'
                f'<div><b>#{i} [{esc(r.sender)}] {esc(r.tx_id)}</b></div>'
                f'<div class="trace-mono">{esc(detail)}{esc(dec_tag)}</div>'
                f'</div>'
            )

        # 委員會 5 節點門檻狀態
        nodes_html = []
        coll = set(res.colluding_members) if res.encrypted else set()
        dec = set(res.committee) if res.encrypted else set()
        for m in range(1, sim.COMMITTEE_N + 1):
            if m in coll:
                nodes_html.append(f'<span class="q-node bad">Node #{m} [LEAKED]</span>')
            elif m in dec:
                nodes_html.append(f'<span class="q-node ok">Node #{m} [DECRYPTED]</span>')
            else:
                nodes_html.append(f'<span class="q-node">Node #{m} [IDLE]</span>')

        st.html(
            f'<div class="eng-shell" style="margin-top:0; padding:16px;">'
            f'<div class="eng-sec-title" style="margin-top:0;">[04] 區塊執行序與 (3,5) 門檻節點遙測</div>'
            f'{"".join(trace_items)}'
            f'<div class="eng-sec-title">委員會狀態（t={sim.COMMITTEE_T}, n={sim.COMMITTEE_N}）</div>'
            f'<div class="quorum-bar">{"".join(nodes_html)}</div>'
            f'</div>'
        )

    # 價格衝擊軌跡 + 實驗圖表
    st.html('<div class="eng-shell" style="padding:14px 16px;"><div class="eng-sec-title" style="margin:0;">[05] 池價衝擊軌跡（實線：實際執行｜虛線：無攻擊基準）</div></div>')
    st.altair_chart(render_eng_price_chart(res), theme=None, use_container_width=True)

    with st.expander("[06] 系統壓測與文獻對照實驗圖（fig1 ~ fig4）", expanded=False):
        figs = [
            ("fig1_loss_vs_size.png", "Fig 1｜交易規模與損失率：跨過門檻後損失被吃滿至滑價上限"),
            ("fig2_profit_vs_slippage.png", "Fig 2｜滑價容忍度與攻擊者淨利（20,000 USDC 買單）"),
            ("fig3_decrypt_messages.png", "Fig 3｜通訊複雜度：本實作 B·t 則訊息 vs. BTE O(n) 常數級訊息"),
            ("fig4_adoption_rate.png", "Fig 4｜1,000 區塊模擬：加密採用率上升使總攻擊利潤線性下降"),
        ]
        f_col1, f_col2 = st.columns(2, gap="medium")
        for idx, (fname, cap) in enumerate(figs):
            fpath = FIG_DIR / fname
            target_col = f_col1 if idx % 2 == 0 else f_col2
            if fpath.exists():
                target_col.image(str(fpath), caption=cap, use_container_width=True)


def main() -> None:
    st.set_page_config(page_title="AuroraDEX & MEV Telemetry", page_icon="⚖️", layout="wide")
    st.html(CSS)
    init_state()

    tab_dex, tab_eng = st.tabs([
        "交易所前台（即時交易）",
        "工程師監控後台（鏈上鑑識與損失對比）",
    ])
    with tab_dex:
        render_exchange_tab()
    with tab_eng:
        render_monitor_tab()


main()
