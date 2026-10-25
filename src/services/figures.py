"""Draw the report figures (PNG) from the SAVED results in artifacts/.

Because the figures are drawn only from saved files, a figure can never disagree
with the numbers in the evaluation reports. Output: artifacts/figures/*.png
Run:  python -m src.services.figures
"""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402

from src.config import load_config, project_path  # noqa: E402
from src.services.artifacts import artifact_dir, load_json  # noqa: E402
from src.utils.logging_config import get_logger, setup_logging  # noqa: E402

log = get_logger(__name__)

# Validated categorical palette (light mode). Colour follows the method, never its rank.
METHOD_STYLE = {
    "selected_calibrated": ("Selected model (XGBoost, calibrated)", "#2a78d6"),
    "epss_ranking": ("EPSS ranking (baseline)", "#eb6834"),
    "cvss_ranking": ("CVSS ranking (baseline)", "#1baf7a"),
    "logistic_regression": ("Logistic regression", "#eda100"),
    "random_forest": ("Random forest", "#e87ba4"),
}
INK, INK_2, MUTED, GRID, AXIS, SURFACE = "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7", "#fcfcfb"


def style_axes(ax, title, xlabel, ylabel):
    ax.set_facecolor(SURFACE)
    ax.set_title(title, color=INK, fontsize=12, loc="left", pad=10)
    ax.set_xlabel(xlabel, color=INK_2)
    ax.set_ylabel(ylabel, color=INK_2)
    ax.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(colors=MUTED)


def new_figure(width=7.5, height=4.6):
    fig, ax = plt.subplots(figsize=(width, height), facecolor=SURFACE)
    return fig, ax


def save(fig, config, name):
    path = artifact_dir(config, "figures") / name
    fig.tight_layout()
    fig.savefig(path, dpi=140, facecolor=SURFACE)
    plt.close(fig)
    return path


def curves_figures(config):
    curves = load_json(artifact_dir(config, "evaluation") / "curves.json")
    summary = pd.read_csv(artifact_dir(config, "evaluation") / "metrics_summary.csv").set_index("method")
    if curves is None:
        return []
    paths = []
    for kind, title, xlabel, ylabel in (("pr", "Precision-recall on the test period (all 7 cutoffs pooled)", "Recall", "Precision (log scale)"),
                                        ("roc", "ROC curves on the test period (all 7 cutoffs pooled)", "False positive rate", "True positive rate")):
        fig, ax = new_figure()
        for method, (label, colour) in METHOD_STYLE.items():
            points = curves.get(method, {}).get(kind)
            if not points:
                continue
            metric = summary.loc[method, "pr_auc" if kind == "pr" else "roc_auc"]
            ax.plot(points["x"], points["y"], color=colour, linewidth=2, label=f"{label} ({'PR' if kind == 'pr' else 'ROC'}-AUC {metric:.4f})")
        if kind == "pr":
            ax.set_yscale("log")
            prevalence = summary["positives"].iloc[0] / summary["test_rows"].iloc[0]
            ax.axhline(prevalence, color=MUTED, linewidth=1)
            ax.annotate(f"random ranking (prevalence {prevalence:.5f})", (0.02, prevalence * 0.55),
                        xycoords=("axes fraction", "data"), ha="left", va="top", color=MUTED, fontsize=8)
        else:
            ax.plot([0, 1], [0, 1], color=MUTED, linewidth=1)
        style_axes(ax, title, xlabel, ylabel)
        ax.legend(frameon=False, fontsize=8, labelcolor=INK_2)
        paths.append(save(fig, config, f"{kind}_curves.png"))
    return paths


def precision_at_k_figure(config):
    summary = pd.read_csv(artifact_dir(config, "evaluation") / "metrics_summary.csv").set_index("method")
    k_values = config["study"]["k_values"]
    fig, ax = new_figure()
    for method, (label, colour) in METHOD_STYLE.items():
        if method in summary.index:
            values = [summary.loc[method, f"mean_precision_at_{k}"] * 100 for k in k_values]
            ax.plot(k_values, values, color=colour, linewidth=2, marker="o", markersize=5, label=label)
    ax.set_xscale("log")
    ax.set_xticks(k_values)
    ax.set_xticklabels([str(k) for k in k_values])
    style_axes(ax, "Precision@k on the test period (mean over 7 cutoffs)",
               "k = number of top-ranked CVEs reviewed per quarter", "Share added to KEV within 90 days (%)")
    ax.legend(frameon=False, fontsize=8, labelcolor=INK_2)
    return save(fig, config, "precision_at_k.png")


def per_cutoff_figure(config):
    per_cutoff = pd.read_csv(artifact_dir(config, "evaluation") / "metrics_per_cutoff.csv")
    fig, ax = new_figure()
    for method, (label, colour) in METHOD_STYLE.items():
        rows = per_cutoff[per_cutoff["method"] == method]
        ax.plot(rows["cutoff"], rows["pr_auc"], color=colour, linewidth=2, marker="o", markersize=5, label=label)
    style_axes(ax, "PR-AUC at each test cutoff (temporal stability)", "Cutoff date", "PR-AUC")
    ax.tick_params(axis="x", rotation=30)
    ax.legend(frameon=False, fontsize=8, labelcolor=INK_2)
    return save(fig, config, "pr_auc_by_cutoff.png")


def calibration_figure(config):
    calibration = load_json(artifact_dir(config, "evaluation") / "calibration.json")
    if calibration is None:
        return None
    fig, ax = new_figure(6.2, 5.0)
    for key, label, colour in (("uncalibrated", "Before calibration", "#eb6834"),
                               ("calibrated", "After calibration (fitted on validation)", "#2a78d6")):
        bins = pd.DataFrame(calibration[key]["bins"])
        ax.plot(bins["mean_predicted"], bins["observed_rate"].clip(lower=1e-6), color=colour, linewidth=2,
                marker="o", markersize=5, label=f"{label} - Brier {calibration[key]['brier']:.2e}")
    low = 1e-6
    ax.plot([low, 1e-1], [low, 1e-1], color=MUTED, linewidth=1)
    ax.set_xscale("log")
    ax.set_yscale("log")
    style_axes(ax, "Calibration on the test period (10 equal-size bins)", "Mean predicted probability",
               "Observed share added to KEV")
    ax.legend(frameon=False, fontsize=8, labelcolor=INK_2)
    return save(fig, config, "calibration.png")


def regression_figure(config):
    metrics = load_json(artifact_dir(config, "evaluation") / "regression_metrics.json")
    if metrics is None:
        return None
    rows = pd.DataFrame(metrics["test_predicted_by_actual"])
    rows = rows[rows["count"] >= 20]
    fig, ax = new_figure(6.2, 5.0)
    ax.vlines(rows["actual"], rows["p25"], rows["p75"], color="#86b6ef", linewidth=3, label="Middle 50% of estimates")
    ax.plot(rows["actual"], rows["mean_predicted"], "o", color="#2a78d6", markersize=6, label="Mean estimate")
    ax.plot([0, 6], [0, 6], color=MUTED, linewidth=1)
    selected = metrics["selected_model"]
    test = metrics["models"][selected]["test"]
    style_axes(ax, f"Impact estimation, test CVEs 2025-2026\n{selected}: RMSE {test['rmse']:.2f}, MAE {test['mae']:.2f}",
               "Actual NVD CVSS v3.x impact sub-score", "Estimated impact sub-score")
    ax.legend(frameon=False, fontsize=8, labelcolor=INK_2)
    return save(fig, config, "regression_impact.png")


def importance_figure(config):
    path = artifact_dir(config, "explainability") / "global_importance_by_feature.csv"
    if not path.exists():
        return None
    data = pd.read_csv(path).head(15).iloc[::-1]
    fig, ax = new_figure(7.5, 5.4)
    ax.barh(data["feature"], data["mean_abs_shap"], color="#2a78d6", height=0.55)
    style_axes(ax, "Global feature importance (mean |SHAP|, test sample)", "Mean |SHAP value| (log-odds)", "")
    ax.grid(axis="y", visible=False)
    return save(fig, config, "feature_importance.png")


def positives_figure(config):
    summary = load_json(project_path(config, "processed") / "dataset_summary.json")
    if summary is None:
        return None
    frame = pd.DataFrame(summary["cutoffs"])
    colours = {"train": "#2a78d6", "validation": "#eb6834", "test": "#1baf7a"}
    fig, ax = new_figure(8.0, 4.4)
    for split, colour in colours.items():
        rows = frame[frame["split"] == split]
        ax.bar(rows["cutoff"], rows["positives"], color=colour, width=0.6, label=f"{split} ({int(rows['positives'].sum())} positives)")
    style_axes(ax, "CVEs added to KEV within 90 days of each cutoff (eligible CVEs only)", "Cutoff date", "Positives")
    ax.tick_params(axis="x", rotation=45)
    ax.legend(frameon=False, fontsize=8, labelcolor=INK_2)
    return save(fig, config, "positives_per_cutoff.png")


def run_figures(config):
    paths = curves_figures(config)
    for function in (precision_at_k_figure, per_cutoff_figure, calibration_figure, regression_figure,
                     importance_figure, positives_figure):
        try:
            paths.append(function(config))
        except FileNotFoundError as error:
            log.warning("Skipped %s: %s", function.__name__, error)
    paths = [p for p in paths if p]
    log.info("Saved %d figures in %s", len(paths), artifact_dir(config, "figures"))
    return paths


def main():
    setup_logging()
    run_figures(load_config())


if __name__ == "__main__":
    main()
