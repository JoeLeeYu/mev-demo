"""Streamlit 介面（M4）：三明治攻擊與門檻加密 mempool 的三幕展示。

執行：streamlit run app.py

介面與邏輯分離：這裡只呼叫 sim.run_scenario()，不直接操作 Pool、Mempool、Builder。
每次「送出交易」都從預設池子（100 ETH / 200,000 USDC，手續費 0.3%）重新開始。

色票（顏色只用來表示角色）：
  攻擊者紅 #FF4D5E、受害者藍 #4DA3FF、委員會綠 #3DF5A0、順序承諾琥珀 #F5B84D
"""

from __future__ import annotations

import html

import altair as alt
import pandas as pd
import streamlit as st

from mev import sim

INK = "#0A1020"
PANEL = "#141C33"
LINE = "#25304D"
TEXT = "#E8EEF9"
MUTED = "#9AA6C1"
ATTACKER = "#FF4D5E"
VICTIM = "#4DA3FF"
COMMITTEE = "#3DF5A0"
COMMIT = "#F5B84D"

ACTS = {
    1: {"label": "第一幕", "name": "公開 mempool", "encrypted": False, "collusion": False,
        "button": "第一幕：公開交易"},
    2: {"label": "第二幕", "name": "加密 mempool", "encrypted": True, "collusion": False,
        "button": "第二幕：加密交易"},
    3: {"label": "第三幕", "name": "加密 mempool，3 位委員串通", "encrypted": True, "collusion": True,
        "button": "第三幕：委員串通"},
}
DEFAULTS = {"amount": 20_000.0, "slippage_pct": 1.0, "encrypted": False, "collusion": False, "seed": 0}

USDC, ETH = "USDC", "ETH"


# ---------------------------------------------------------------------------
# 計算（只透過 sim）
# ---------------------------------------------------------------------------

@st.cache_data(show_spinner=False, max_entries=64)
def run_cached(amount: float, slippage: float, encrypted: bool, collusion: bool, seed: int):
    return sim.run_scenario(amount, slippage, encrypted=encrypted, collusion=collusion, seed=seed)


def act_of(res) -> int:
    if not res.encrypted:
        return 1
    return 3 if res.collusion else 2


def role_of(sender: str) -> str:
    if sender == sim.BOT_NAME:
        return "attacker"
    if sender == sim.VICTIM_NAME:
        return "victim"
    return "other"


ROLE_TAG = {"attacker": "攻擊者", "victim": "受害者", "other": "其他使用者"}


def was_sandwiched(res) -> bool:
    return any(r.sender == sim.BOT_NAME and r.status == "success" for r in res.block.results)


def colluders(res) -> list[int]:
    """把份額交給機器人的委員；明文交易本來就不需要解密，串通沒有作用。"""
    return list(res.colluding_members) if res.encrypted else []


def price(reserves: tuple[float, float]) -> float:
    eth, usdc = reserves
    return usdc / eth


def members(indices) -> str:
    return "、".join(str(i) for i in indices)


def esc(s) -> str:
    return html.escape(str(s))


# ---------------------------------------------------------------------------
# 樣式
# ---------------------------------------------------------------------------

CSS = f"""
<style>
:root {{
  --ink: {INK}; --panel: {PANEL}; --line: {LINE}; --text: {TEXT}; --muted: {MUTED};
  --attacker: {ATTACKER}; --victim: {VICTIM}; --committee: {COMMITTEE}; --commit: {COMMIT};
  --display: "Chakra Petch", "Noto Sans TC", "Microsoft JhengHei", sans-serif;
  --mono: "JetBrains Mono", Consolas, monospace;
}}
/* 頂端工具列約 64px 高，內容要從它下面開始，否則標題會被蓋住 */
.block-container {{ padding-top: 4.5rem; padding-bottom: 2rem; max-width: 1400px; }}
h1, h2, h3 {{ letter-spacing: .01em; }}

/* 頁首 */
.hero {{ display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between;
  gap: 8px 32px; margin-bottom: 10px; }}
.hero-act {{ font-family: var(--display); font-weight: 600; font-size: 2rem; line-height: 1.15; }}
.hero-act .act-no {{ color: var(--muted); font-weight: 500; margin-right: .5em; }}
.hero-sub {{ color: var(--muted); font-size: .9rem; margin-top: 4px; }}
.verdict {{ font-family: var(--display); font-weight: 600; font-size: 1.15rem; padding: 8px 16px;
  border-radius: 999px; border: 1.5px solid; white-space: nowrap; }}
.verdict.bad {{ color: var(--attacker); border-color: var(--attacker); background: rgba(255,77,94,.08); }}
.verdict.ok {{ color: var(--committee); border-color: var(--committee); background: rgba(61,245,160,.07); }}
.verdict.neutral {{ color: var(--muted); border-color: var(--line); }}

/* 流程：排序 → 公開承諾 → 委員解密 → 執行 */
.flow {{ display: flex; gap: 0; margin: 0 0 10px; flex-wrap: wrap; }}
.flow .step {{ position: relative; flex: 1 1 170px; padding: 8px 18px 8px 30px; background: var(--panel);
  border-top: 2px solid var(--line); clip-path: polygon(0 0, calc(100% - 16px) 0, 100% 50%,
  calc(100% - 16px) 100%, 0 100%, 16px 50%); margin-right: -8px;
  animation: lit .45s ease-out both; animation-delay: calc(var(--i) * .3s); }}
.flow .step:first-child {{ clip-path: polygon(0 0, calc(100% - 16px) 0, 100% 50%, calc(100% - 16px) 100%,
  0 100%); padding-left: 18px; }}
.flow .step b {{ display: block; font-family: var(--display); font-size: 1.05rem; font-weight: 600; }}
.flow .step b .n {{ color: var(--muted); margin-right: 6px; }}
.flow .step small {{ display: block; color: var(--muted); font-size: .82rem; margin-top: 2px; }}
.flow .step.done {{ border-top-color: var(--victim); }}
.flow .step.commit {{ border-top-color: var(--commit); }}
.flow .step.commit code {{ color: var(--commit); background: none; padding: 0; font-family: var(--mono); font-size: .8rem; }}
.flow .step.decrypt {{ border-top-color: var(--committee); }}
.flow .step.skip {{ border-top-color: var(--line); }}
.flow .step.skip b {{ color: var(--muted); }}
.flow .step.leak {{ border-top-color: var(--attacker); background: rgba(255,77,94,.12); }}
.flow .step.leak b {{ color: var(--attacker); }}
@keyframes lit {{ from {{ opacity: .2; }} to {{ opacity: 1; }} }}

/* 區塊標題 */
.sec {{ display: flex; flex-wrap: wrap; align-items: baseline; gap: 2px 12px; margin: 0 0 4px; }}
.sec b {{ font-family: var(--display); font-weight: 600; font-size: 1.2rem; }}
.sec span {{ color: var(--muted); font-size: .85rem; }}

/* Mempool：攻擊者視角，像一個監視終端 */
.st-key-panel_mempool {{ background: #070C18; border: 1px solid var(--line); border-radius: 10px;
  padding: 14px 18px; }}
.tx {{ border: 1px solid var(--line); border-left: 3px solid var(--victim); border-radius: 0;
  padding: 10px 14px; margin-bottom: 10px; background: var(--panel); }}
.tx-head {{ display: flex; gap: 12px; align-items: baseline; font-size: .85rem; color: var(--muted); }}
.tx-head .who {{ color: var(--victim); font-weight: 700; }}
.tx-head .bid {{ margin-left: auto; }}
.tx-body {{ margin-top: 4px; font-size: 1rem; }}
.tx-body b {{ font-family: var(--display); font-weight: 600; }}
.cipher {{ font-family: var(--mono); font-size: .9rem; color: var(--muted); word-break: break-all; margin-top: 6px; }}
.unreadable {{ display: inline-block; margin-left: 10px; padding: 1px 10px; border: 1px solid var(--muted);
  border-radius: 999px; font-size: .8rem; color: var(--text); }}
.log-title {{ font-size: .85rem; color: var(--muted); margin: 12px 0 4px; }}
.log {{ font-family: var(--mono); font-size: .82rem; line-height: 1.5; color: #C9D3EA; }}
.log div {{ padding-left: 1.2em; text-indent: -1.2em; }}
.log .p {{ color: var(--attacker); margin-right: .5em; }}

/* 主視覺：區塊順序畫成三明治 */
.stack {{ display: flex; flex-direction: column; gap: 6px; }}
.layer {{ padding: 9px 20px; border: 1.5px solid; border-radius: 10px; animation: drop .4s ease-out both;
  animation-delay: calc(.9s + var(--i) * .18s); }}
.layer.attacker {{ color: var(--attacker); border-color: var(--attacker); background: rgba(255,77,94,.13); }}
.layer.victim {{ color: var(--victim); border-color: var(--victim); background: rgba(77,163,255,.14);
  margin: 0 22px; padding: 11px 22px; }}
.layer.other {{ color: var(--muted); border-color: var(--line); background: var(--panel); margin: 0 22px; }}
.layer.top {{ border-radius: 40px 40px 10px 10px; padding-top: 13px; }}
.layer.bottom {{ border-radius: 10px 10px 40px 40px; padding-bottom: 13px; }}
.layer.top.bottom {{ border-radius: 10px; }}
.layer-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; font-size: .85rem; }}
.layer-head .tag {{ font-weight: 700; padding: 1px 10px; border-radius: 999px; color: var(--ink); white-space: nowrap; }}
.layer-head .id {{ white-space: nowrap; }}
.layer-enc {{ font-size: .85rem; color: var(--committee); margin-top: 3px; }}
.layer.attacker .tag {{ background: var(--attacker); }}
.layer.victim .tag {{ background: var(--victim); }}
.layer.other .tag {{ background: var(--muted); }}
.layer-head .pos {{ font-family: var(--display); font-weight: 600; opacity: .8; }}
.layer-head .id {{ color: var(--muted); }}
.layer-head .enc {{ margin-left: auto; color: var(--committee); }}
.layer-main {{ font-family: var(--display); font-weight: 600; font-size: 1.22rem; color: var(--text); margin-top: 3px; }}
.layer-note {{ font-size: .88rem; color: var(--text); opacity: .85; margin-top: 1px; }}
.layer.failed .layer-main {{ text-decoration: line-through; opacity: .6; }}
.crumb {{ border: 1.5px dashed var(--line); color: var(--muted); padding: 10px 20px; font-size: .92rem; }}
.crumb.top {{ border-radius: 46px 46px 10px 10px; text-align: center; }}
.crumb.bottom {{ border-radius: 10px 10px 46px 46px; text-align: center; }}
@keyframes drop {{ from {{ opacity: 0; transform: translateY(-10px); }} to {{ opacity: 1; transform: none; }} }}

/* 結果：一條數字帶，用細線分隔，不做成四張卡片 */
.st-key-results {{ border-top: 1px solid var(--line); border-bottom: 1px solid var(--line);
  padding: 8px 0 4px; margin: 0 0 14px; }}
.st-key-results [data-testid="stColumn"] + [data-testid="stColumn"] {{ border-left: 1px solid var(--line); padding-left: 1.2rem; }}
[data-testid="stMetricLabel"] p {{ font-size: .95rem; color: var(--muted); }}
[data-testid="stMetricValue"] {{ font-family: var(--display); font-weight: 600; font-size: 1.9rem; }}
[class*="st-key-m_victim"] [data-testid="stMetricValue"] {{ color: var(--victim); }}
[class*="st-key-m_loss_bad"] [data-testid="stMetricValue"],
[class*="st-key-m_profit_bad"] [data-testid="stMetricValue"] {{ color: var(--attacker); }}
[class*="st-key-m_loss_ok"] [data-testid="stMetricValue"],
[class*="st-key-m_profit_ok"] [data-testid="stMetricValue"] {{ color: var(--committee); }}

/* 委員會 */
.committee {{ display: flex; gap: 18px; margin: 10px 0 14px; flex-wrap: wrap; }}
.member {{ display: flex; flex-direction: column; align-items: center; gap: 6px; font-size: .85rem; color: var(--muted); }}
.member .dot {{ width: 42px; height: 42px; border-radius: 50%; border: 2px solid var(--line); background: transparent; }}
.member.green .dot {{ background: var(--committee); border-color: var(--committee); box-shadow: 0 0 18px rgba(61,245,160,.55); }}
.member.red .dot {{ background: var(--attacker); border-color: var(--attacker); box-shadow: 0 0 18px rgba(255,77,94,.6); }}
.member.green, .member.red {{ color: var(--text); }}
.committee-note {{ font-size: .98rem; line-height: 1.7; max-width: 38em; }}
.committee-note .c {{ color: var(--commit); font-family: var(--mono); font-size: .9em; }}

.empty {{ border: 1.5px dashed var(--line); border-radius: 14px; padding: 36px 32px; max-width: 46em; }}
.empty p {{ font-size: 1.05rem; line-height: 1.8; margin: 0 0 8px; }}
.empty .k {{ color: var(--victim); font-weight: 700; }}

@media (max-width: 640px) {{
  .hero-act {{ font-size: 1.6rem; }}
  .layer-main {{ font-size: 1.15rem; }}
  .layer.victim, .layer.other {{ margin: 0 10px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  .flow .step, .layer {{ animation: none; }}
}}
</style>
"""


# ---------------------------------------------------------------------------
# 各區塊的 HTML
# ---------------------------------------------------------------------------

def describe_swap(token_in, amount_in, amount_out=None) -> str:
    if token_in == USDC:
        out = f" → {amount_out:,.4f} ETH" if amount_out is not None else ""
        return f"{amount_in:,.2f} USDC{out}"
    out = f" → {amount_out:,.2f} USDC" if amount_out is not None else ""
    return f"{amount_in:,.4f} ETH{out}"


def hero_html(res) -> str:
    a = ACTS[act_of(res)]
    eth0, usdc0 = res.block.pool_before
    if res.victim_status != "success":
        verdict = '<span class="verdict neutral">你的交易沒有成交</span>'
    elif was_sandwiched(res):
        verdict = f'<span class="verdict bad">被三明治攻擊，少拿 {res.loss_pct:.2f}%</span>'
    else:
        verdict = '<span class="verdict ok">沒有被夾，照報價成交</span>'
    sub = (f"用 {res.amount:,.0f} USDC 買 ETH，滑價容忍度 {res.slippage * 100:.1f}%"
           f"，{'加密' if res.encrypted else '不加密'}｜池子 {eth0:,.0f} ETH / {usdc0:,.0f} USDC，"
           f"手續費 0.3%｜seed {res.seed}")
    return (f'<div class="hero"><div><div class="hero-act"><span class="act-no">{a["label"]}</span>'
            f'{esc(a["name"])}</div><div class="hero-sub">{esc(sub)}</div></div>{verdict}</div>')


def flow_html(res) -> str:
    rec = res.block
    steps = []
    if colluders(res):
        steps.append(("leak", "排序前", "串通", f"委員 {members(colluders(res))} 把份額交給機器人"))
    n_enc = sum(1 for r in rec.results if r.encrypted)
    note = f"{len(rec.order)} 筆交易定好先後" + ("，加密交易仍是密文" if n_enc else "")
    steps.append(("done", "1", "排序", note))
    steps.append(("commit", "2", "公開承諾",
                  f'順序雜湊 <code>{esc(rec.order_commitment[:16])}…</code>'))
    if n_enc:
        steps.append(("decrypt", "3", "委員解密", f"委員 {members(rec.decrypted_by)} 各交 1 份，湊滿 {sim.COMMITTEE_T} 份"))
    else:
        steps.append(("skip", "3", "委員解密", "明文交易，不需要解密"))
    v = rec.result(sim.VICTIM_TX_ID)
    steps.append(("done", "4", "執行", "你的交易成交" if v.status == "success" else "你的交易失敗"))

    parts = []
    for i, (cls, n, title, small) in enumerate(steps):
        num = f'<span class="n">{esc(n)}</span>' if n.isdigit() else ""
        parts.append(f'<div class="step {cls}" style="--i:{i}"><b>{num}{esc(title)}</b><small>{small}</small></div>')
    return f'<div class="flow">{"".join(parts)}</div>'


def mempool_html(res) -> str:
    parts = []
    for e in res.mempool_view:
        role = role_of(e.sender)
        head = (f'<div class="tx-head"><span class="who">{ROLE_TAG[role]}</span>'
                f'<span>{esc(e.tx_id)}</span><span class="bid">出價 {e.fee_bid:g}</span></div>')
        if e.encrypted:
            prefix = e.ciphertext.hex_prefix(24)
            spaced = " ".join(prefix[i:i + 4] for i in range(0, len(prefix), 4))
            body = (f'<div class="cipher">{esc(spaced)} …</div>'
                    f'<div class="tx-body">密文 {e.ciphertext_len} bytes<span class="unreadable">無法解析</span></div>')
        else:
            p = e.payload or {}
            if e.kind == "swap" and p.get("token_in") == USDC:
                body = (f'<div class="tx-body">用 <b>{p["amount_in"]:,.2f} USDC</b> 買 ETH，'
                        f'最少要拿到 <b>{p["min_out"]:,.4f} ETH</b></div>')
            elif e.kind == "swap":
                body = (f'<div class="tx-body">用 <b>{p["amount_in"]:,.4f} ETH</b> 換 USDC，'
                        f'最少要拿到 <b>{p["min_out"]:,.2f} USDC</b></div>')
            else:
                body = f'<div class="tx-body">{esc(e.kind)}：{esc(p)}</div>'
        parts.append(f'<div class="tx">{head}{body}</div>')
    if not parts:
        parts.append('<div class="tx-body">mempool 是空的</div>')

    log = "".join(f'<div><span class="p">›</span>{esc(line)}</div>' for line in res.bot_logs)
    return f'{"".join(parts)}<div class="log-title">攻擊機器人日誌</div><div class="log">{log}</div>'


def no_attack_reason(res) -> str:
    if res.encrypted and not colluders(res):
        return "機器人看不懂密文，沒辦法夾"
    for d in res.bot_decisions:
        if d.victim_tx_id == sim.VICTIM_TX_ID and not d.submitted:
            return f"機器人放棄：{d.reason}"
    if any(r.sender == sim.BOT_NAME for r in res.block.results):
        return "攻擊整組回滾，沒有成交"
    return "機器人沒有送出攻擊"


def layer_note(res, r, p_before: float, p_after: float) -> str:
    role = role_of(r.sender)
    if r.status != "success":
        return f"失敗：{r.error}"
    if role == "attacker" and r.token_in == USDC:
        return f"把 ETH 價格從 {p_before:,.2f} 推高到 {p_after:,.2f} USDC"
    if role == "attacker":
        return f"用高價賣回，攻擊者淨賺 {res.attacker_profit:,.2f} USDC（已扣 gas）"
    if role == "victim":
        if was_sandwiched(res):
            msg = f"買在被推高的價格，比沒被攻擊少拿 {res.loss_eth:,.4f} ETH"
        else:
            msg = f"照原本的價格成交，ETH 價格 {p_before:,.2f} → {p_after:,.2f} USDC"
        return msg
    return f"ETH 價格 {p_before:,.2f} → {p_after:,.2f} USDC"


def stack_html(res) -> str:
    rec = res.block
    results = rec.results
    has_bread = any(r.sender == sim.BOT_NAME for r in results)
    parts = []
    if not has_bread:
        parts.append(f'<div class="crumb top">沒有上層麵包：{esc(no_attack_reason(res))}</div>')

    prev = rec.pool_before
    for i, r in enumerate(results):
        role = role_of(r.sender)
        after = r.pool_after or prev
        cls = [role]
        if has_bread and i == 0:
            cls.append("top")
        if has_bread and i == len(results) - 1:
            cls.append("bottom")
        if r.status != "success":
            cls.append("failed")
        if role == "attacker":
            verb = "先買" if r.token_in == USDC else "賣回"
            main = f"{verb}：{describe_swap(r.token_in, r.amount_in, r.amount_out)}"
        elif r.amount_in is not None:
            main = f"你的交易：{describe_swap(r.token_in, r.amount_in, r.amount_out)}" if role == "victim" \
                else describe_swap(r.token_in, r.amount_in, r.amount_out)
        else:
            main = "內容無法解密" if r.encrypted else esc(r.kind)
        enc, enc_line = "", ""
        if r.encrypted:
            enc = '<span class="enc">加密交易</span>'
            if r.decrypted:
                enc_line = f'<div class="layer-enc">順序承諾公開後，由委員 {members(r.decrypted_by)} 解密</div>'

        parts.append(
            f'<div class="layer {" ".join(cls)}" style="--i:{i}">'
            f'<div class="layer-head"><span class="pos">{i + 1}</span><span class="tag">{ROLE_TAG[role]}</span>'
            f'<span class="id">{esc(r.tx_id)}</span>{enc}</div>'
            f'<div class="layer-main">{esc(main)}</div>'
            f'<div class="layer-note">{esc(layer_note(res, r, price(prev), price(after)))}</div>{enc_line}</div>')
        prev = after

    if not has_bread:
        parts.append('<div class="crumb bottom">沒有下層麵包</div>')
    return f'<div class="stack">{"".join(parts)}</div>'


def committee_html(res) -> str:
    if colluders(res):
        lit, color = set(colluders(res)), "red"
        note = (f"委員 {members(colluders(res))} 在排序前就把份額交給攻擊機器人。"
                f"{sim.COMMITTEE_T} 份湊滿門檻，機器人自己算出解密金鑰，提前看到你的交易。"
                f"區塊之後照常由委員 {members(res.committee)} 解密執行，但已經來不及了。")
    elif res.encrypted:
        lit, color = set(res.committee), "green"
        note = (f'順序承諾 <span class="c">{esc(res.block.order_commitment[:16])}…</span> 公開之後，'
                f"委員 {members(res.committee)} 才各交出一份部分解密，湊滿 {sim.COMMITTEE_T} 份解開你的交易。"
                f"順序已經寫死，看到內容也來不及插隊。")
    else:
        lit, color = set(), ""
        note = "明文交易不需要委員會：內容一送進 mempool，所有人（包括攻擊機器人）都看得到。"
    dots = "".join(
        f'<div class="member {color if i in lit else ""}"><span class="dot"></span>委員 {i}</div>'
        for i in range(1, sim.COMMITTEE_N + 1))
    return f'<div class="committee">{dots}</div><p class="committee-note">{note}</p>'


def price_chart(res) -> alt.LayerChart:
    rec = res.block
    rows = [{"order": 0, "step": "開始", "price": price(rec.pool_before), "who": "開始"}]
    for i, r in enumerate(rec.results, start=1):
        role = role_of(r.sender)
        if role == "attacker":
            label = "攻擊者先買" if r.token_in == USDC else "攻擊者賣回"
        elif role == "victim":
            label = "你的交易"
        else:
            label = r.tx_id
        rows.append({"order": i, "step": label, "price": price(r.pool_after or rec.pool_before),
                     "who": ROLE_TAG[role]})
    df = pd.DataFrame(rows)
    order = list(df["step"])

    x = alt.X("step:N", sort=order, title=None, axis=alt.Axis(labelAngle=0))
    y = alt.Y("price:Q", scale=alt.Scale(zero=False, nice=True), title="ETH 價格（USDC）")
    sandwiched = was_sandwiched(res) and res.victim_status == "success"
    palette = {"開始": MUTED, "攻擊者": ATTACKER, "受害者": VICTIM, "其他使用者": "#6B7896", "沒被攻擊時": MUTED}
    present = set(df["who"]) | ({"沒被攻擊時"} if sandwiched else set())
    domain = [k for k in palette if k in present]
    color = alt.Color("who:N", title=None,
                      scale=alt.Scale(domain=domain, range=[palette[k] for k in domain]),
                      legend=alt.Legend(orient="bottom"))
    line = alt.Chart(df).mark_line(color="#5A6788", strokeWidth=2).encode(x=x, y=y)
    pts = alt.Chart(df).mark_circle(size=170, opacity=1).encode(
        x=x, y=y, color=color,
        tooltip=[alt.Tooltip("step:N", title="步驟"), alt.Tooltip("price:Q", title="價格", format=",.2f")])
    labels = alt.Chart(df).mark_text(dy=-16, color=TEXT, fontSize=13).encode(
        x=x, y=y, text=alt.Text("price:Q", format=",.0f"))
    layers = [line, pts, labels]

    if sandwiched:
        # 沒被攻擊時：只有你的交易，價格從起點直接走到這裡（手續費留在池中，輸入端加上完整的金額）
        eth0, usdc0 = rec.pool_before
        base_price = (usdc0 + res.amount) / (eth0 - res.victim_baseline)
        bdf = pd.DataFrame([{"step": "開始", "price": price(rec.pool_before), "who": "沒被攻擊時"},
                            {"step": "你的交易", "price": base_price, "who": "沒被攻擊時"}])
        layers.insert(0, alt.Chart(bdf).mark_line(strokeDash=[6, 5], strokeWidth=2).encode(
            x=x, y=y, color=color))
        tip = bdf.tail(1).assign(label=f"沒被攻擊時 {base_price:,.0f}")
        layers.append(alt.Chart(tip).mark_text(dx=-14, dy=4, align="right", color=MUTED, fontSize=13)
                      .encode(x=x, y=y, text="label:N"))

    return (alt.layer(*layers).properties(height=290)
            .configure(background="transparent", font="Noto Sans TC")
            .configure_view(stroke=None)
            .configure_axis(labelColor=MUTED, titleColor=MUTED, gridColor=LINE, domainColor=LINE,
                            tickColor=LINE, labelFontSize=13, titleFontSize=13)
            .configure_legend(labelColor=TEXT, labelFontSize=13, symbolSize=120))


# ---------------------------------------------------------------------------
# 下單區（側欄）
# ---------------------------------------------------------------------------

def submit() -> None:
    s = st.session_state
    s.result_args = (float(s.amount), float(s.slippage_pct) / 100, bool(s.encrypted),
                     bool(s.collusion), int(s.seed))


def load_act(n: int) -> None:
    a = ACTS[n]
    st.session_state.update(amount=DEFAULTS["amount"], slippage_pct=DEFAULTS["slippage_pct"],
                            encrypted=a["encrypted"], collusion=a["collusion"])
    submit()


def sidebar() -> None:
    for k, v in DEFAULTS.items():
        st.session_state.setdefault(k, v)

    with st.sidebar:
        st.subheader("下單", anchor=False)
        st.number_input("花多少 USDC 買 ETH", min_value=100.0, max_value=100_000.0, step=1_000.0,
                        format="%.0f", key="amount")
        st.slider("滑價容忍度", min_value=0.5, max_value=10.0, step=0.5, format="%.1f%%",
                  key="slippage_pct", help="最多願意比報價少拿多少。設得越高，攻擊者能夾的空間越大。")
        st.checkbox("加密交易", key="encrypted",
                    help="用委員會的門檻公鑰加密後才送進 mempool，攻擊者只看得到密文。")
        st.checkbox("模擬 3 位委員串通", key="collusion",
                    help="3 位委員在排序前把份額交給攻擊機器人。只在加密交易時有作用。")
        st.button("送出交易", type="primary", on_click=submit, width="stretch", key="submit")

        st.divider()
        st.subheader("直接看三幕", anchor=False)
        st.caption("20,000 USDC、滑價 1%，只差在加密和串通")
        for n, a in ACTS.items():
            st.button(a["button"], on_click=load_act, args=(n,), width="stretch", key=f"act{n}")

        with st.expander("進階"):
            st.number_input("隨機種子 seed", min_value=0, max_value=10_000, step=1, key="seed",
                            help="決定委員會金鑰、密文和串通的委員，同一個 seed 結果完全相同。")


# ---------------------------------------------------------------------------
# 主畫面
# ---------------------------------------------------------------------------

def empty_state() -> None:
    st.html('<div class="empty">'
            '<p>你要在一個去中心化交易所用 USDC 買 ETH。交易送出後會先在公開的排隊區（mempool）等著被打包，'
            '攻擊機器人一直盯著這裡。</p>'
            '<p>按左邊的 <span class="k">第一幕：公開交易</span> 開始，'
            '或自己填好金額和滑價後按 <span class="k">送出交易</span>。</p></div>')


def section(title: str, note: str | None = None) -> None:
    st.html(f'<div class="sec"><b>{esc(title)}</b>' + (f'<span>{esc(note)}</span>' if note else "") + '</div>')


def main() -> None:
    st.set_page_config(page_title="三明治攻擊與加密 mempool", page_icon="🥪", layout="wide",
                       initial_sidebar_state="auto")
    st.html(CSS)
    sidebar()

    args = st.session_state.get("result_args")
    if not args:
        st.title("三明治攻擊與加密 mempool", anchor=False)
        empty_state()
        return

    spinner = "委員會解密中…" if args[2] else "打包區塊中…"
    with st.spinner(spinner):
        res = run_cached(*args)

    st.html(hero_html(res))
    st.html(flow_html(res))

    left, right = st.columns([1, 1.15], gap="large")
    with left:
        with st.container(key="panel_mempool"):
            section("Mempool：攻擊者看到的內容", "交易打包前在這裡排隊，誰都能看")
            st.html(mempool_html(res))
    with right:
        section("區塊順序", "由上往下執行")
        st.html(stack_html(res))

    with st.container(key="results"):
        c1, c2, c3, c4 = st.columns(4)
        received = f"{res.victim_received:,.4f} ETH" if res.victim_status == "success" else "未成交"
        loss_state = "bad" if res.loss_eth > 1e-12 else "ok"
        profit_state = "bad" if res.attacker_profit > 1e-9 else "ok"
        with c1, st.container(key="m_victim"):
            st.metric("你實際拿到", received)
        with c2, st.container(key="m_baseline"):
            st.metric("沒被攻擊應拿到", f"{res.victim_baseline:,.4f} ETH")
        with c3, st.container(key=f"m_loss_{loss_state}"):
            st.metric("少拿了", f"{res.loss_eth:,.4f} ETH",
                      delta=f"-{res.loss_pct:.2f}%" if loss_state == "bad" else None)
        with c4, st.container(key=f"m_profit_{profit_state}"):
            st.metric("攻擊者獲利", f"{res.attacker_profit:,.2f} USDC")

    left, right = st.columns([1, 1.15], gap="large")
    with left:
        section("委員會解密", f"{sim.COMMITTEE_N} 位委員，任 {sim.COMMITTEE_T} 位合作才能解開")
        st.html(committee_html(res))
    with right:
        section("池子價格", "每筆交易執行後的 ETH 價格")
        st.altair_chart(price_chart(res), theme=None, width="stretch")


main()
