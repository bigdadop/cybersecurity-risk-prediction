"""Small, reusable interface pieces: page styling, stat tiles, badges and notices."""

import streamlit as st

from app.components import data

# Application-defined risk categories use the reserved status colours, always shown
# together with a text label and a shape so colour is never the only signal.
CATEGORY_STYLE = {
    "Critical": ("#d03b3b", "▲"),
    "High": ("#ec835a", "◆"),
    "Medium": ("#fab219", "●"),
    "Low": ("#0ca30c", "▼"),
}

CSS = """
<style>
  .block-container {padding-top: 2.2rem; max-width: 1380px;}
  h1, h2, h3 {letter-spacing: -0.01em;}
  [data-testid="stMetric"] {background: var(--secondary-background-color, #1a1a19);
      border: 1px solid rgba(255,255,255,0.08); border-radius: 10px; padding: 0.75rem 0.9rem;}
  [data-testid="stMetricLabel"] p {font-size: 0.82rem; color: #c3c2b7;}
  .note {border-left: 3px solid #3987e5; background: rgba(57,135,229,0.08); padding: 0.6rem 0.9rem;
      border-radius: 0 8px 8px 0; margin: 0.4rem 0 1rem 0; font-size: 0.92rem; color: #c3c2b7;}
  .note.warn {border-left-color: #fab219; background: rgba(250,178,25,0.08);}
  .note.synthetic {border-left-color: #9085e9; background: rgba(144,133,233,0.10);}
  .pill {display: inline-block; padding: 0.08rem 0.55rem; border-radius: 999px; font-size: 0.8rem;
      font-weight: 600; margin-right: 0.35rem; border: 1px solid rgba(255,255,255,0.18);}
  .pill.real {background: rgba(12,163,12,0.15); color: #b6e8b6;}
  .pill.synthetic {background: rgba(144,133,233,0.18); color: #d6d1fb;}
  .pill.model {background: rgba(57,135,229,0.18); color: #c7ddf8;}
  .small {font-size: 0.85rem; color: #898781;}
</style>
"""


def apply_style():
    st.markdown(CSS, unsafe_allow_html=True)


def note(text, kind="info"):
    css_class = {"info": "note", "warn": "note warn", "synthetic": "note synthetic"}[kind]
    st.markdown(f'<div class="{css_class}">{text}</div>', unsafe_allow_html=True)


def provenance_pills(*kinds):
    """Labels that say where the numbers on a page come from."""
    labels = {"real": ("real", "Real public data"), "synthetic": ("synthetic", "Synthetic assets"),
              "model": ("model", "Model predictions")}
    html = "".join(f'<span class="pill {labels[k][0]}">{labels[k][1]}</span>' for k in kinds)
    st.markdown(html, unsafe_allow_html=True)


def category_label(category):
    colour, shape = CATEGORY_STYLE.get(category, ("#898781", "○"))
    return f'<span style="color:{colour}">{shape}</span> {category}'


def category_text(category):
    """Plain-text version (for tables): shape + name."""
    return f"{CATEGORY_STYLE.get(category, ('', '○'))[1]} {category}"


def empty_state(title, message, command=None):
    st.info(f"**{title}**\n\n{message}")
    if command:
        st.code(command, language="bash")


def page_header(title, subtitle, *provenance):
    st.title(title)
    if provenance:
        provenance_pills(*provenance)
    st.caption(subtitle)


def scoring_date_selector():
    """Sidebar selector for the asset-ranking date; returns (name, info) or (None, None)."""
    dates = data.scoring_dates()
    if not dates:
        return None, None
    labels = {name: f"{info['date']} - {'outcome known (backtest)' if info.get('outcome_known') else 'current, outcome unknown'}"
              for name, info in dates.items()}
    names = list(dates)
    default = st.session_state.get("scoring_date", names[0])
    name = st.sidebar.radio("Scoring date", names, index=names.index(default) if default in names else 0,
                            format_func=labels.get, key="scoring_date",
                            help="The date on which assets are scored. Only information published before this "
                                 "date is used. For the backtest date we already know what happened next.")
    return name, dates[name]


def current_scoring_date():
    """The scoring date chosen in the sidebar (or the first available one)."""
    dates = data.scoring_dates()
    if not dates:
        return None, None
    name = st.session_state.get("scoring_date")
    if name not in dates:
        name = next(iter(dates))
    return name, dates[name]


def fmt_pct(value, digits=1):
    return "n/a" if value is None else f"{value * 100:.{digits}f}%"


def fmt_num(value, digits=4):
    return "n/a" if value is None else f"{value:.{digits}f}"
