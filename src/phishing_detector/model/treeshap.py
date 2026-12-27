"""Exact TreeSHAP for scikit-learn's HistGradientBoosting, without `shap`.

The reasons panel needs one thing from SHAP: per-feature contributions to the
raw log-odds margin of a gradient-boosted model, for one feature vector at a
time. The `shap` package delivers that, and brings numba, llvmlite and pandas
with it -- about 285 MB of a Vercel function whose limit is 500.
This evaluates path-dependent Shapley values by integrating
the marginal contribution of each feature over random feature orderings.
Node sample counts give the cover, as in shap.TreeExplainer without a
background dataset.

It is exact, not an approximation: the contributions sum to the raw margin
minus the expected value, and `tests/test_treeshap.py` checks them against
`shap` itself on rows from the evidence table.

Only numeric splits are handled. The fitted model has no categorical
features; one that did would be refused rather than explained wrongly.
"""

from __future__ import annotations

import threading
from functools import lru_cache

import numpy as np


_COMPILE_LOCK = threading.Lock()


def prepare(model):
    """Build the path tables once, even if a request races web warm-up."""
    with _COMPILE_LOCK:
        return _compile(model)


@lru_cache(maxsize=1)
def _compile(model):
    return evaluator(tables(model))


def tables(model) -> dict[str, np.ndarray]:
    """The training covers and split tests shared by every row, as arrays."""
    predictors = model._predictors
    if any(len(per_iter) != 1 for per_iter in predictors):
        raise ValueError("only binary HistGradientBoosting models are supported")
    if any(p[0].nodes["is_categorical"].any() for p in predictors):
        raise ValueError("categorical splits are not supported")

    paths = []
    tests = []

    def visit(nodes, j, path):
        node = nodes[j]
        if node["is_leaf"]:
            if path:
                paths.append((path, float(node["value"])))
            return
        f = int(node["feature_idx"])
        for side in ("left", "right"):
            child = int(node[side])
            fraction = float(nodes[child]["count"]) / float(node["count"])
            # A repeated feature enters a coalition just once. Without
            # it, multiply the covers. With it, every split must agree.
            cover, splits = path.get(f, (1.0, ()))
            branch = path.copy()
            branch[f] = (cover * fraction, splits + (len(tests),))
            tests.append((f, node["num_threshold"], node["missing_go_to_left"], side == "left"))
            visit(nodes, child, branch)

    for (predictor,) in model._predictors:
        visit(predictor.nodes, 0, {})
    width = max((len(path) for path, _ in paths), default=0)
    shape = (len(paths), width)
    features = np.zeros(shape, dtype=np.int32)
    covers = np.ones(shape)
    slots, indices = [], []
    for i, (path, _) in enumerate(paths):
        for j, (feature, (cover, splits)) in enumerate(path.items()):
            features[i, j] = feature
            covers[i, j] = cover
            for split in splits:
                slots.append(i * width + j)
                indices.append(split)
    split_features, thresholds, missing, left = zip(*tests) if tests else ((),) * 4
    return {"features": features, "covers": covers,
            "values": np.array([v for _, v in paths]),
            "slots": np.array(slots, np.int32), "indices": np.array(indices, np.int32),
            "split_features": np.array(split_features, np.int32),
            "thresholds": np.array(thresholds, float),
            "missing": np.array(missing, bool), "left": np.array(left, bool)}


def evaluator(tables: dict[str, np.ndarray]):
    """A function from one row to its contributions."""
    features, covers = tables["features"].ravel(), tables["covers"]
    values = tables["values"][:, None]
    slots, indices = tables["slots"], tables["indices"]
    split_features, thresholds = tables["split_features"], tables["thresholds"]
    missing, left = tables["missing"], tables["left"]
    if not len(covers):
        return lambda x: np.zeros(x.size)
    points, weights = np.polynomial.legendre.leggauss((covers.shape[1] + 1) // 2)
    points, weights = (points + 1) / 2, weights / 2

    def evaluate(x):
        v = x[split_features]
        matches = np.where(np.isnan(v), missing, v <= thresholds) == left
        # Each split occurs in multiple leaves. One failed test on a path is
        # enough to miss it.
        hits = np.ones(covers.size, dtype=bool)
        hits[slots[~matches[indices]]] = False
        delta = hits.reshape(covers.shape) - covers

        # In a random ordering, condition on feature i arriving at time t.
        # Every other feature independently arrived earlier with probability t.
        # Its expected branch weight is cover + t * (hit - cover). The product
        # excluding i is a degree <= width-1 polynomial, so Gauss-Legendre
        # integrates it exactly. Interior points keep every factor positive.
        integral = np.zeros_like(covers)
        for t, weight in zip(points, weights):
            factors = covers + t * delta
            integral += weight * factors.prod(axis=1, keepdims=True) / factors
        return np.bincount(features, (values * delta * integral).ravel(), minlength=x.size)

    return evaluate


def contributions(model, x: np.ndarray) -> np.ndarray:
    """Exact path-dependent SHAP values for a fitted, read-only binary model."""
    return prepare(model)(np.asarray(x, dtype=float).reshape(-1))


def expected_value(model) -> float:
    """The margin's mean over the training distribution, by node cover."""
    total = float(np.asarray(model._baseline_prediction).reshape(-1)[0])
    for (predictor,) in model._predictors:
        nodes = predictor.nodes
        leaves = nodes["is_leaf"].astype(bool)
        total += float((nodes["value"][leaves] * nodes["count"][leaves]).sum()
                       / nodes["count"][0])
    return total
