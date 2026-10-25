"""One shared logging setup so every pipeline stage prints messages the same way."""

import logging
import sys


def setup_logging(level=logging.INFO):
    """Configure the root logger once (calling it again does nothing harmful)."""
    root = logging.getLogger()
    if root.handlers:
        root.setLevel(level)
        return
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(name)s | %(message)s", "%H:%M:%S"))
    root.addHandler(handler)
    root.setLevel(level)
    # Third-party libraries are noisy at INFO level.
    for noisy in ("urllib3", "matplotlib", "numba", "shap", "PIL"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name):
    """Return a logger for one module, e.g. get_logger(__name__)."""
    return logging.getLogger(name)
