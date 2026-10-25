"""The dashboard pages run without errors, both with no results at all (honest empty
states) and with the real pipeline results when they exist. The app is started from
its real entry point and each page is opened through the navigation, like a user."""

from pathlib import Path

import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from app.components import data

PAGES = ["overview", "asset_explorer", "explainability", "model_performance", "data_methodology"]
ENTRY_POINT = Path(__file__).resolve().parents[1] / "app" / "streamlit_app.py"
HAS_RESULTS = (data.ARTIFACTS / "risk" / "scoring_summary.json").exists()


def open_page(page):
    app = AppTest.from_file(str(ENTRY_POINT), default_timeout=120)
    app.run()
    app.switch_page(f"pages/{page}.py")
    return app.run()


@pytest.mark.parametrize("page", PAGES)
def test_pages_show_empty_states_without_results(page, tmp_path, monkeypatch):
    monkeypatch.setattr(data, "ARTIFACTS", tmp_path / "artifacts")
    monkeypatch.setattr(data, "PROJECT_ROOT", tmp_path)
    st.cache_data.clear()
    app = open_page(page)
    assert not app.exception, [e.value for e in app.exception]
    assert app.title[0].value  # the page still renders its heading
    if page != "data_methodology":  # the methodology page still explains the method without results
        assert len(app.info) >= 1, "an empty-state message should explain that results are missing"
    st.cache_data.clear()


@pytest.mark.skipif(not HAS_RESULTS, reason="pipeline results not present (run python -m src.services.pipeline)")
@pytest.mark.parametrize("page", PAGES)
def test_pages_render_real_results(page):
    st.cache_data.clear()
    app = open_page(page)
    assert not app.exception, [e.value for e in app.exception]
    assert app.title[0].value
