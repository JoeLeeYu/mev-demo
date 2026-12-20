"""Streamlit 介面（app.py）的測試：驗證交易所前台下單、對照組載入與監控後台數字一致。"""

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


@pytest.fixture
def at():
    app = st_testing.AppTest.from_file(APP, default_timeout=60)
    app.run()
    assert not app.exception
    return app


def test_initial_state(at):
    page = html_text(at)
    assert "AuroraDEX" in page
    assert "確認兌換" in page or at.button(key="submit") is not None


def test_exchange_swap_unencrypted_no_spoiler_and_monitor_detects(at):
    press(at, "submit")
    res = run_scenario(20_000, 0.01, encrypted=False, collusion=False, seed=0)
    page = html_text(at)
    # 前台收據顯示實際入帳，不劇透三明治攻擊
    assert f"{res.victim_received:,.4f} ETH" in page
    assert "已上鏈確認" in page
    # 工程師後台偵測到隱性損失與攻擊者淨利
    assert "SANDWICH DETECTED" in page
    assert f"{res.attacker_profit:,.2f} USDC" in page


def test_load_comparison_pair_and_collusion(at):
    press(at, "load_pair")
    r_pub = run_scenario(20_000, 0.01, encrypted=False, collusion=False, seed=0)
    r_enc = run_scenario(20_000, 0.01, encrypted=True, collusion=False, seed=0)
    page = html_text(at)
    assert f"{r_pub.victim_received:,.4f}" in page
    assert f"{r_enc.victim_received:,.4f}" in page
    assert "ZERO MEV LOSS" in page

    press(at, "load_collusion")
    page2 = html_text(at)
    assert "SANDWICH DETECTED" in page2
    assert "LEAKED" in page2
