"""Streamlit 介面（app.py）的測試：用 AppTest 按下三幕按鈕，檢查畫面上的數字和情境結果一致。"""

from pathlib import Path

import pytest

st_testing = pytest.importorskip("streamlit.testing.v1")

from mev.sim import run_scenario  # noqa: E402

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def html_text(at) -> str:
    return "\n".join(el.proto.body for el in at.get("html"))


def press(at, key):
    at.button(key=key).click().run(timeout=60)
    assert not at.exception, at.exception
    return at


def metrics(at) -> dict[str, str]:
    return {m.label: m.value for m in at.metric}


@pytest.fixture
def at():
    app = st_testing.AppTest.from_file(APP, default_timeout=60)
    app.run()
    assert not app.exception
    return app


def test_empty_state_before_submit(at):
    assert not at.metric
    assert "送出交易" in html_text(at)


def test_act1_sandwiched(at):
    press(at, "act1")
    res = run_scenario(20_000, 0.01, encrypted=False, collusion=False, seed=0)
    m = metrics(at)
    assert m["你實際拿到"] == f"{res.victim_received:,.4f} ETH"
    assert m["沒被攻擊應拿到"] == f"{res.victim_baseline:,.4f} ETH"
    assert m["少拿了"] == f"{res.loss_eth:,.4f} ETH"
    assert m["攻擊者獲利"] == f"{res.attacker_profit:,.2f} USDC"
    assert res.attacker_profit > 0

    page = html_text(at)
    assert "被三明治攻擊" in page
    assert "layer attacker top" in page and "layer attacker bottom" in page
    assert "明文交易不需要委員會" in page
    assert 'member green' not in page and 'member red' not in page


def test_act2_encrypted_not_sandwiched(at):
    press(at, "act2")
    res = run_scenario(20_000, 0.01, encrypted=True, collusion=False, seed=0)
    m = metrics(at)
    assert m["你實際拿到"] == m["沒被攻擊應拿到"] == f"{res.victim_baseline:,.4f} ETH"
    assert m["攻擊者獲利"] == "0.00 USDC"

    page = html_text(at)
    assert "沒有被夾" in page
    assert "無法解析" in page
    # mempool 顯示的是真的 encrypt() 產生的密文前綴
    prefix = res.mempool_view[0].ciphertext.hex_prefix(24)
    assert prefix[:4] + " " + prefix[4:8] in page
    assert "layer attacker" not in page
    assert page.count("member green") == 3 and "member red" not in page


def test_act3_collusion_sandwiched(at):
    press(at, "act3")
    res = run_scenario(20_000, 0.01, encrypted=True, collusion=True, seed=0)
    m = metrics(at)
    assert m["你實際拿到"] == f"{res.victim_received:,.4f} ETH"
    assert m["攻擊者獲利"] == f"{res.attacker_profit:,.2f} USDC"
    assert res.attacker_profit > 0

    page = html_text(at)
    assert "被三明治攻擊" in page
    assert "step leak" in page
    assert page.count("member red") == 3 and "member green" not in page


def test_manual_order_uses_sidebar_inputs(at):
    at.number_input(key="amount").set_value(5_000.0)
    at.slider(key="slippage_pct").set_value(3.0)
    press(at, "submit")
    res = run_scenario(5_000, 0.03, encrypted=False, collusion=False, seed=0)
    assert metrics(at)["你實際拿到"] == f"{res.victim_received:,.4f} ETH"


def test_collusion_without_encryption_lights_nothing(at):
    at.checkbox(key="collusion").check()
    press(at, "submit")
    page = html_text(at)
    assert "member red" not in page and "step leak" not in page
