"""Plotly chart builders for the dashboard.

Design rules (from the project's chart guidelines):
  * one fixed colour per method in every chart (colour follows the entity, not its rank)
  * a validated colour-blind-safe palette, with dark and light versions
  * a legend whenever there are two or more series; one y-axis per chart
  * thin marks, hairline gridlines, risk categories in the reserved status colours
    (always shown together with their text label)
Each chart has a table twin on its page, so no value is reachable only by hovering.
"""

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

THEMES = {
    "dark": {"surface": "#1a1a19", "ink": "#f0efec", "ink2": "#c3c2b7", "muted": "#898781", "grid": "#2c2c2a",
             "axis": "#383835", "series": ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181"],
             "positive": "#e66767", "negative": "#3987e5", "sequential": ["#184f95", "#9ec5f4"]},
    "light": {"surface": "#fcfcfb", "ink": "#0b0b0b", "ink2": "#52514e", "muted": "#898781", "grid": "#e1e0d9",
              "axis": "#c3c2b7", "series": ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"],
              "positive": "#e34948", "negative": "#2a78d6", "sequential": ["#b7d3f6", "#104281"]},
}
METHODS = [  # (key, label) in fixed colour order
    ("selected_calibrated", "Selected model (XGBoost)"),
    ("epss_ranking", "EPSS ranking (baseline)"),
    ("cvss_ranking", "CVSS ranking (baseline)"),
    ("logistic_regression", "Logistic regression"),
    ("random_forest", "Random forest"),
]
METHOD_LABELS = dict(METHODS)
STATUS = {"Critical": "#d03b3b", "High": "#ec835a", "Medium": "#fab219", "Low": "#0ca30c"}
PLOT_CONFIG = {"displayModeBar": False, "responsive": True}


def theme():
    """Chart colours that match the app: the theme set in .streamlit/config.toml wins;
    otherwise the viewer's light/dark setting."""
    kind = st.get_option("theme.base")
    if kind not in THEMES:
        try:
            kind = st.context.theme.type or "dark"
        except AttributeError:
            kind = "dark"
    return THEMES.get(kind, THEMES["dark"])


def method_colour(method):
    keys = [key for key, _ in METHODS]
    return theme()["series"][keys.index(method)] if method in keys else theme()["muted"]


def base_layout(fig, title=None, xtitle=None, ytitle=None, height=380, legend=True):
    t = theme()
    fig.update_layout(
        title={"text": title, "font": {"size": 15, "color": t["ink"]}, "x": 0, "xanchor": "left"} if title else None,
        paper_bgcolor=t["surface"], plot_bgcolor=t["surface"], height=height,
        font={"family": "system-ui, -apple-system, Segoe UI, sans-serif", "color": t["ink2"], "size": 12},
        margin={"l": 60, "r": 20, "t": 50 if title else 20, "b": 130 if legend else 50},
        # Legends sit below the plot so half-width charts keep their full plotting area.
        showlegend=legend, legend={"bgcolor": "rgba(0,0,0,0)", "font": {"color": t["ink2"]}, "orientation": "h",
                                   "x": 0, "xanchor": "left", "y": -0.22, "yanchor": "top"},
        hoverlabel={"bgcolor": t["surface"], "font": {"color": t["ink"]}, "bordercolor": t["axis"]},
    )
    fig.update_xaxes(title=xtitle, gridcolor=t["grid"], linecolor=t["axis"], zeroline=False, tickfont={"color": t["muted"]})
    fig.update_yaxes(title=ytitle, gridcolor=t["grid"], linecolor=t["axis"], zeroline=False, tickfont={"color": t["muted"]})
    return fig


def show(fig):
    st.plotly_chart(fig, width="stretch", config=PLOT_CONFIG)


# ---------------------------------------------------------------------------
# Overview / assets
# ---------------------------------------------------------------------------
def risk_histogram(assets, thresholds):
    t = theme()
    fig = go.Figure(go.Histogram(x=assets["risk_score"], xbins={"start": 0, "end": 100, "size": 5},
                                 marker={"color": t["series"][0], "line": {"color": t["surface"], "width": 2}},
                                 hovertemplate="Risk score %{x}<br>%{y} assets<extra></extra>"))
    for category, lower in thresholds.items():
        if lower > 0:
            fig.add_vline(x=lower, line={"color": t["muted"], "width": 1})
            fig.add_annotation(x=lower, y=1, yref="paper", text=f"{category} ≥ {lower}", showarrow=False,
                               xanchor="left", yanchor="bottom", font={"size": 10, "color": t["muted"]})
    return base_layout(fig, None, "Risk score (0-100)", "Number of assets", height=320, legend=False)


def category_bars(counts):
    t = theme()
    order = [c for c in ["Low", "Medium", "High", "Critical"] if c in counts.index]
    fig = go.Figure(go.Bar(y=order, x=[counts[c] for c in order], orientation="h", width=0.55,
                           marker={"color": [STATUS[c] for c in order]}, text=[int(counts[c]) for c in order],
                           textposition="outside", textfont={"color": t["ink2"]},
                           hovertemplate="%{y}: %{x} assets<extra></extra>"))
    fig.update_layout(bargap=0.4)
    fig.update_xaxes(range=[0, max(counts.max(), 1) * 1.18])  # room for the value labels
    return base_layout(fig, None, "Assets", None, height=240, legend=False)


def single_series_bars(labels, values, xtitle, height=360, hover_suffix=""):
    t = theme()
    fig = go.Figure(go.Bar(y=labels, x=values, orientation="h", width=0.6, marker={"color": t["series"][0]},
                           hovertemplate="%{y}: %{x}" + hover_suffix + "<extra></extra>"))
    fig.update_yaxes(autorange="reversed")
    return base_layout(fig, None, xtitle, None, height=height, legend=False)


# ---------------------------------------------------------------------------
# Model performance
# ---------------------------------------------------------------------------
def method_curves(curves, kind, summary, prevalence=None):
    t = theme()
    fig = go.Figure()
    for method, label in METHODS:
        points = (curves or {}).get(method, {}).get(kind)
        if not points:
            continue
        metric = summary.get(method, {}).get("pr_auc" if kind == "pr" else "roc_auc")
        name = f"{label} ({'PR' if kind == 'pr' else 'ROC'}-AUC {metric:.4f})" if metric is not None else label
        fig.add_trace(go.Scatter(x=points["x"], y=points["y"], mode="lines", name=name,
                                 line={"color": method_colour(method), "width": 2},
                                 hovertemplate="%{x:.3f}, %{y:.5f}<extra>" + label + "</extra>"))
    if kind == "roc":
        fig.add_trace(go.Scatter(x=[0, 1], y=[0, 1], mode="lines", name="Random ranking",
                                 line={"color": t["muted"], "width": 1}, hoverinfo="skip"))
        return base_layout(fig, None, "False positive rate", "True positive rate", height=480)
    if prevalence:
        fig.add_hline(y=prevalence, line={"color": t["muted"], "width": 1})
        fig.add_annotation(x=0.02, y=np.log10(prevalence), xref="paper", text=f"random ranking ({prevalence:.5f})",
                           showarrow=False, yanchor="top", xanchor="left", font={"size": 10, "color": t["muted"]})
    fig.update_yaxes(type="log")
    return base_layout(fig, None, "Recall", "Precision (log scale)", height=480)


def precision_at_k_chart(summary_rows, k_values):
    fig = go.Figure()
    for method, label in METHODS:
        row = summary_rows.get(method)
        if row is None:
            continue
        values = [100 * row[f"mean_precision_at_{k}"] for k in k_values]
        fig.add_trace(go.Scatter(x=[str(k) for k in k_values], y=values, mode="lines+markers", name=label,
                                 line={"color": method_colour(method), "width": 2}, marker={"size": 8},
                                 hovertemplate="top %{x}: %{y:.2f}%<extra>" + label + "</extra>"))
    return base_layout(fig, None, "k = top-ranked CVEs reviewed per quarter", "Share added to KEV within 90 days (%)",
                       height=380)


def per_cutoff_chart(per_cutoff, metric="pr_auc"):
    fig = go.Figure()
    for method, label in METHODS:
        rows = per_cutoff[per_cutoff["method"] == method]
        if rows.empty:
            continue
        fig.add_trace(go.Scatter(x=rows["cutoff"], y=rows[metric], mode="lines+markers", name=label,
                                 line={"color": method_colour(method), "width": 2}, marker={"size": 8},
                                 hovertemplate="%{x}: %{y:.4f}<extra>" + label + "</extra>"))
    return base_layout(fig, None, "Test cutoff", metric.replace("_", "-").upper(), height=360)


def calibration_chart(calibration):
    t = theme()
    fig = go.Figure()
    for key, label, colour in (("uncalibrated", "Before calibration", t["series"][1]),
                               ("calibrated", "After calibration", t["series"][0])):
        bins = pd.DataFrame(calibration[key]["bins"])
        fig.add_trace(go.Scatter(x=bins["mean_predicted"], y=bins["observed_rate"].clip(lower=1e-6), mode="lines+markers",
                                 name=f"{label} (Brier {calibration[key]['brier']:.2e})",
                                 line={"color": colour, "width": 2}, marker={"size": 8},
                                 hovertemplate="predicted %{x:.2e}<br>observed %{y:.2e}<extra>" + label + "</extra>"))
    fig.add_trace(go.Scatter(x=[1e-6, 1e-1], y=[1e-6, 1e-1], mode="lines", name="Perfect calibration",
                             line={"color": t["muted"], "width": 1}, hoverinfo="skip"))
    fig.update_xaxes(type="log")
    fig.update_yaxes(type="log")
    return base_layout(fig, None, "Mean predicted probability (bin)", "Observed share added to KEV", height=380)


def grouped_metric_bars(frame, label_column, value_column, xtitle, highlight=None):
    t = theme()
    colours = [t["series"][0] if (highlight is None or row == highlight) else t["muted"] for row in frame[label_column]]
    fig = go.Figure(go.Bar(y=frame[label_column], x=frame[value_column], orientation="h", width=0.55,
                           marker={"color": colours}, hovertemplate="%{y}: %{x:.4f}<extra></extra>"))
    fig.update_yaxes(autorange="reversed")
    return base_layout(fig, None, xtitle, None, height=60 + 38 * len(frame), legend=False)


def regression_chart(rows):
    t = theme()
    rows = pd.DataFrame(rows)
    rows = rows[rows["count"] >= 20]
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=rows["actual"], y=rows["mean_predicted"], mode="markers", name="Mean estimate",
                             marker={"size": 9, "color": t["series"][0]},
                             error_y={"type": "data", "symmetric": False, "array": rows["p75"] - rows["mean_predicted"],
                                      "arrayminus": rows["mean_predicted"] - rows["p25"], "color": t["series"][0], "thickness": 1.5},
                             hovertemplate="actual %{x}<br>mean estimate %{y:.2f}<extra></extra>"))
    fig.add_trace(go.Scatter(x=[0, 6], y=[0, 6], mode="lines", name="Perfect estimate",
                             line={"color": t["muted"], "width": 1}, hoverinfo="skip"))
    return base_layout(fig, None, "Actual NVD impact sub-score", "Estimated impact sub-score (bars: middle 50%)", height=380)


# ---------------------------------------------------------------------------
# Explainability
# ---------------------------------------------------------------------------
def shap_summary_chart(sample):
    """Beeswarm-style plot: one dot per CVE and feature; colour = feature value."""
    t = theme()
    order = sample.groupby("feature")["shap_value"].apply(lambda v: v.abs().mean()).sort_values(ascending=True).index.tolist()
    rng = np.random.default_rng(0)
    position = sample["feature"].map({f: i for i, f in enumerate(order)})
    jitter = position + rng.uniform(-0.3, 0.3, len(sample))
    fig = go.Figure(go.Scattergl(
        x=sample["shap_value"], y=jitter, mode="markers",
        marker={"size": 5, "color": sample["feature_value_scaled"], "colorscale": [[0, t["sequential"][0]], [1, t["sequential"][1]]],
                "colorbar": {"title": {"text": "Feature<br>value", "font": {"color": t["ink2"]}}, "tickvals": [0, 1],
                             "ticktext": ["low", "high"], "tickfont": {"color": t["muted"]}}, "opacity": 0.75},
        customdata=sample["feature"], hovertemplate="%{customdata}<br>SHAP %{x:.3f}<extra></extra>"))
    fig.update_yaxes(tickvals=list(range(len(order))), ticktext=order)
    fig.add_vline(x=0, line={"color": t["axis"], "width": 1})
    return base_layout(fig, None, "SHAP value (impact on the model's log-odds)", None, height=520, legend=False)


def local_explanation_chart(rows):
    """Horizontal bars: how each feature moved one prediction (red = raised, blue = lowered)."""
    t = theme()
    rows = rows.sort_values("shap_value", key=lambda s: s.abs(), ascending=True)
    labels = [f"{f} = {v}" for f, v in zip(rows["feature"], rows["value"])]
    colours = [t["positive"] if v > 0 else t["negative"] for v in rows["shap_value"]]
    fig = go.Figure(go.Bar(y=labels, x=rows["shap_value"], orientation="h", width=0.55, marker={"color": colours},
                           hovertemplate="%{y}<br>SHAP %{x:+.3f}<extra></extra>"))
    fig.add_vline(x=0, line={"color": t["axis"], "width": 1})
    return base_layout(fig, None, "SHAP contribution (log-odds): right = raised the estimate, left = lowered it", None,
                       height=80 + 42 * len(rows), legend=False)


# ---------------------------------------------------------------------------
# Data & methodology
# ---------------------------------------------------------------------------
def positives_chart(cutoffs):
    t = theme()
    frame = pd.DataFrame(cutoffs)
    fig = go.Figure()
    for i, split in enumerate(["train", "validation", "test"]):
        rows = frame[frame["split"] == split]
        fig.add_trace(go.Bar(x=rows["cutoff"], y=rows["positives"], name=f"{split} ({int(rows['positives'].sum())})",
                             marker={"color": t["series"][i]}, width=0.6 * 86400000 * 80,
                             customdata=rows["eligible_cves"],
                             hovertemplate="%{x}<br>%{y} positives among %{customdata:,} eligible CVEs<extra>" + split + "</extra>"))
    return base_layout(fig, None, "Cutoff date", "CVEs added to KEV within 90 days", height=340)


def coverage_chart(coverage):
    items = sorted(coverage.items(), key=lambda kv: kv[1], reverse=True)
    return single_series_bars([k for k, _ in items], [v for _, v in items], "Share of CVEs (%)",
                              height=60 + 32 * len(items), hover_suffix="%")
