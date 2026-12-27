"""The fitted model as plain arrays, for scoring without scikit-learn.

Unpickling the model imports scikit-learn, scipy.stats and (where installed)
pandas, which cost a cold server several seconds and most of its memory, only
to read trees that prediction needs as six numbers a node. `build` copies the
trees out once, after training, and scoring reads the copy.

The numbers are the same to the last bit: tests/test_packed.py compares them
with scikit-learn's own. The pickles stay the source of truth. A pack that was
not built from the ones beside it is ignored, and scoring uses the pickles.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import threading
from functools import lru_cache

import numpy as np

from ..config import MODELS
from . import treeshap

_log = logging.getLogger("phishing_detector.model")

PACK_PATH = MODELS / "serving.npz"
_FORMAT = 1
_LARGEST = np.finfo(np.float64).max


# --- forests -----------------------------------------------------------------

def forest_tables(models) -> dict[str, np.ndarray] | None:
    """Sigmoid-calibrated binary boosted trees as arrays, or None for any other kind."""
    from sklearn.calibration import CalibratedClassifierCV, _SigmoidCalibration
    from sklearn.ensemble import HistGradientBoostingClassifier
    from sklearn.pipeline import Pipeline

    trees, baseline, slope, intercept = [], [], [], []
    shape = None
    for model in models:
        if type(model) is not CalibratedClassifierCV or list(model.classes_) != [0, 1]:
            return None
        folds = model.calibrated_classifiers_
        for fold in folds:
            pipe = fold.estimator
            if type(pipe) is not Pipeline or len(pipe.steps) != 1:
                return None
            clf = pipe.steps[0][1]
            if (type(clf) is not HistGradientBoostingClassifier
                    or clf.n_trees_per_iteration_ != 1 or clf._preprocessor is not None
                    or len(fold.calibrators) != 1
                    or type(fold.calibrators[0]) is not _SigmoidCalibration):
                return None
            dims = (len(folds), clf.n_iter_, clf.n_features_in_)
            if shape not in (None, dims):
                return None
            shape = dims
            trees.extend(tree.nodes for tree, in clf._predictors)
            baseline.append(clf._baseline_prediction.item())
            slope.append(fold.calibrators[0].a_)
            intercept.append(fold.calibrators[0].b_)
    if shape is None or any(t["is_categorical"].any() for t in trees):
        return None
    child, feature, value = _level_order(trees)
    return {"child": child, "feature": feature.astype(np.min_scalar_type(2 * shape[2])),
            "value": value, "shape": np.array(shape), "baseline": np.array(baseline),
            "slope": np.array(slope), "intercept": np.array(intercept)}


def _level_order(trees):
    """Every tree's roots, then every tree's second level, and so on.

    A walk then reads forward through memory. Siblings are adjacent, so one
    index finds both; 0 marks a leaf, since a root is nobody's child.
    `feature` is doubled, plus one where a missing value goes left. `value`
    is the split's threshold, or the leaf's prediction.
    """
    children, features, values = [], [], []
    level = [(tree, 0) for tree in trees]
    placed = 0
    while level:
        placed += len(level)
        below = []
        for tree, j in level:
            node = tree[j]
            if node["is_leaf"]:
                children.append(0)
                features.append(0)
                values.append(node["value"])
                continue
            children.append(placed + len(below))
            features.append(2 * int(node["feature_idx"]) + int(node["missing_go_to_left"]))
            # A split on "missing or not" has an infinite threshold.
            values.append(min(node["num_threshold"], _LARGEST))
            below += [(tree, int(node["left"])), (tree, int(node["right"]))]
        level = below
    return np.array(children, np.int32), np.array(features), np.array(values, np.float64)


def forest(tables):
    """A function from one row to each model's probability."""
    child, feature, value = tables["child"], tables["feature"], tables["value"]
    folds, iterations, n_features = map(int, tables["shape"])
    baseline = tables["baseline"][:, None]
    slope, intercept = tables["slope"], tables["intercept"]
    n_trees = len(baseline) * iterations

    def probabilities(x: np.ndarray) -> np.ndarray:
        row = np.asarray(x, dtype=np.float64).reshape(-1)
        if row.size != n_features:
            raise ValueError(f"expected {n_features} features, got {row.size}")
        # Two columns a feature: a missing value reads as larger than every
        # threshold where it goes right, and smaller where it goes left.
        # Observed values are clipped so that infinity keeps its order.
        observed = np.clip(row, -_LARGEST, _LARGEST)
        missing = np.isnan(row)
        sides = np.column_stack((np.where(missing, np.inf, observed),
                                 np.where(missing, -np.inf, observed))).ravel()
        leaves = np.empty(n_trees)
        tree = node = np.arange(n_trees)
        while node.size:
            below, at = child[node], value[node]
            split = below != 0
            done = ~split
            leaves[tree[done]] = at[done]
            tree, node, below = tree[split], node[split], below[split]
            node = below + (sides[feature[node]] > at[split])
        # scikit-learn adds the trees one at a time, and so does cumsum. A
        # pairwise sum would differ in the last bits.
        margins = np.cumsum(np.column_stack((baseline, leaves.reshape(-1, iterations))),
                            axis=1)[:, -1]
        # math.exp, not np.exp: it is the C library's, which scipy's expit uses.
        each = [1.0 / (1.0 + math.exp(z)) for z in (slope * margins + intercept).tolist()]
        return np.array(each).reshape(-1, folds).mean(axis=1)

    return probabilities


# --- the pack ------------------------------------------------------------------

class ServingModel:
    """Everything one verdict asks of the fitted model."""

    def __init__(self, tables: dict[str, dict[str, np.ndarray]]):
        # The calibrated model is the forest's first member, so one walk
        # answers for the probability and the interval around it.
        self._forest = forest(tables["forest"])
        self.contributions = treeshap.evaluator(tables["shap"])

    def predict(self, x: np.ndarray) -> tuple[float, np.ndarray]:
        """(calibrated probability, each ensemble member's probability)."""
        every = self._forest(x)
        return float(every[0]), every[1:]


def _sources():
    from .interval import ENSEMBLE_PATH
    from .persist import BASE_MODEL_PATH, MODEL_PATH
    return MODEL_PATH, BASE_MODEL_PATH, ENSEMBLE_PATH


def _fingerprint(paths) -> str:
    """Which pickles a pack came from.

    The ensemble is identified by size alone, because hashing 42 MB is most
    of what a cold start has left to do. Training writes all three together,
    so a new ensemble always arrives beside a new, hashed, model.
    """
    model, base, ensemble = paths
    return json.dumps([_FORMAT, ensemble.stat().st_size,
                       *(hashlib.sha256(p.read_bytes()).hexdigest() for p in (model, base))])


def build() -> bool:
    """Write the pack for the pickles now on disk. False if they cannot be packed."""
    from . import interval, persist

    PACK_PATH.unlink(missing_ok=True)
    model, base, ensemble = persist.load_pipeline(), persist.load_base_pipeline(), interval.load()
    clf = getattr(base, "named_steps", {}).get("clf")
    if model is None or not ensemble or not hasattr(clf, "_predictors"):
        return False
    trees = forest_tables([model, *ensemble])
    if trees is None:
        return False
    arrays = {f"forest.{k}": v for k, v in trees.items()}
    arrays |= {f"shap.{k}": v for k, v in treeshap.tables(clf).items()}
    partial = PACK_PATH.with_suffix(".partial.npz")
    np.savez(partial, source=np.array(_fingerprint(_sources())), **arrays)
    os.replace(partial, PACK_PATH)
    return True


_LOAD_LOCK = threading.Lock()


def load() -> ServingModel | None:
    """The packed model, or None when scoring has to use the pickles.

    Cached on every file's modification time, so a retrained model is picked
    up without a restart.
    """
    try:
        paths = _sources()
        key = tuple((str(p), p.stat().st_mtime_ns) for p in (PACK_PATH, *paths))
    except OSError:
        return None
    with _LOAD_LOCK:
        return _load_cached(key)


@lru_cache(maxsize=1)
def _load_cached(_key) -> ServingModel | None:
    try:
        with np.load(PACK_PATH, allow_pickle=False) as pack:
            if str(pack["source"]) != _fingerprint(_sources()):
                _log.warning("%s was built from a different model; run "
                             "`python -m phishing_detector.model.packed`", PACK_PATH.name)
                return None
            tables: dict[str, dict[str, np.ndarray]] = {"forest": {}, "shap": {}}
            for name in pack.files:
                part, _, field = name.partition(".")
                if field:
                    tables[part][field] = pack[name]
        return ServingModel(tables)
    except Exception:  # noqa: BLE001 - a damaged pack must not stop scoring
        _log.warning("%s could not be read; scoring from the pickles", PACK_PATH.name,
                     exc_info=True)
        return None


if __name__ == "__main__":
    print(f"wrote {PACK_PATH}" if build() else "this model cannot be packed")
