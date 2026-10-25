"""Turn the feature table into the numeric matrix the models need (scikit-learn).

The preprocessor is the first step of every model pipeline, so:
  * it is fitted on the TRAINING rows only (medians, scaling, category lists), and
  * the saved pipeline applies exactly the same transformation at prediction time.

  numeric features      -> fill missing with the training median, add a "was missing"
                           indicator column, then standardise (mean 0, std 1)
  count features        -> the same, after log(1 + x) to shorten their long tails
  binary 0/1 features   -> used as they are
  categorical features  -> one-hot encoding of the most frequent training categories;
                           rare or unseen categories go into one "infrequent" column
"""

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from src.data.feature_engineering import CATEGORICAL_FEATURES, all_feature_names, feature_lists


def build_preprocessor(config, exclude=()):
    """ColumnTransformer for the model features, optionally leaving some features out."""
    groups = feature_lists(config)
    numeric = [c for c in groups["numeric"] if c not in exclude]
    counts = [c for c in groups["count"] if c not in exclude]
    binary = [c for c in groups["binary"] if c not in exclude]
    categorical = [c for c in groups["categorical"] if c not in exclude]

    numeric_steps = Pipeline([
        ("impute", SimpleImputer(strategy="median", add_indicator=True)),
        ("scale", StandardScaler()),
    ])
    count_steps = Pipeline([
        ("log", FunctionTransformer(np.log1p, feature_names_out="one-to-one")),
        ("impute", SimpleImputer(strategy="median", add_indicator=True)),
        ("scale", StandardScaler()),
    ])
    categorical_steps = Pipeline([
        ("impute", SimpleImputer(strategy="constant", fill_value="missing")),
        ("onehot", OneHotEncoder(handle_unknown="infrequent_if_exist",
                                 max_categories=config["features"]["max_categories"],
                                 sparse_output=False)),
    ])
    return ColumnTransformer([
        ("num", numeric_steps, numeric),
        ("cnt", count_steps, counts),
        ("bin", "passthrough", binary),
        ("cat", categorical_steps, categorical),
    ])


def input_columns(config, exclude=()):
    """The raw feature columns a pipeline built with `exclude` expects."""
    return [c for c in all_feature_names(config) if c not in exclude]


def source_feature(output_name):
    """The original feature a transformed column comes from (used to group SHAP values).
    e.g. 'cat__vendor_microsoft' -> 'vendor', 'num__missingindicator_cvss3_base' -> 'cvss3_base'."""
    group, _, name = output_name.partition("__")
    if name.startswith("missingindicator_"):
        return name[len("missingindicator_"):]
    if group == "cat":
        # Longest name first, so 'cvss3_source' is not matched by a shorter feature name.
        for feature in sorted(CATEGORICAL_FEATURES, key=len, reverse=True):
            if name.startswith(feature + "_"):
                return feature
    return name


def readable_name(output_name):
    """Readable label for a transformed column, e.g. 'cat__vendor_microsoft' -> 'vendor = microsoft'."""
    group, _, name = output_name.partition("__")
    if name.startswith("missingindicator_"):
        return f"{name[len('missingindicator_'):]} is missing"
    feature = source_feature(output_name)
    if group == "cat" and feature != name:
        value = name[len(feature) + 1:]
        return f"{feature} = {'other (infrequent)' if value == 'infrequent_sklearn' else value}"
    return name
