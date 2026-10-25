"""Cybersecurity Risk Prediction - interactive dashboard (Streamlit).

Run it from the project folder:
    streamlit run app/streamlit_app.py

The dashboard only READS the results saved by the pipeline (artifacts/ and
data/processed/). Run the pipeline first:  python -m src.services.pipeline
"""

import sys
from pathlib import Path

# Make `app` and `src` importable when Streamlit starts this file directly.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st  # noqa: E402

from app.components import data, ui  # noqa: E402

st.set_page_config(page_title="Cyber Risk Prediction", page_icon=":material/shield:", layout="wide")
ui.apply_style()

pages = [
    st.Page("pages/overview.py", title="Overview", icon=":material/dashboard:", default=True),
    st.Page("pages/asset_explorer.py", title="Asset Risk Explorer", icon=":material/dns:"),
    st.Page("pages/explainability.py", title="Explainability", icon=":material/psychology:"),
    st.Page("pages/model_performance.py", title="Model Performance", icon=":material/insights:"),
    st.Page("pages/data_methodology.py", title="Data & Methodology", icon=":material/description:"),
]
navigation = st.navigation(pages)

with st.sidebar:
    st.markdown("**Cybersecurity Risk Prediction**")
    st.caption("Research prototype for decision support. Scores are estimates, not verdicts.")
    ui.scoring_date_selector()
    manifest = data.read_raw_manifest()
    if manifest:
        kev = manifest.get("sources", {}).get("kev", {})
        st.caption(f"Public data snapshot: {manifest.get('snapshot_date')} · KEV catalogue {kev.get('catalog_version', 'n/a')}")
    st.caption("Asset inventory: **synthetic** (simulated organisation).")
    if st.button("Reload results", help="Read the files in artifacts/ again after re-running the pipeline"):
        data.clear_cache()
        st.rerun()

navigation.run()
