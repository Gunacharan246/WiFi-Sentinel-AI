"""Pure-Python Random Forest & Anomaly Detector fallback when native ML .pyd DLLs are blocked."""

from __future__ import annotations

import math
import random
from collections import Counter
from dataclasses import dataclass


@dataclass
class _TreeNode:
    feature_idx: int | None = None
    threshold: float | None = None
    left: "_TreeNode | None" = None
    right: "_TreeNode | None" = None
    class_probs: dict[str, float] | None = None
    value: float | None = None


def _gini(counts: Counter[str], total: int) -> float:
    if total == 0:
        return 0.0
    return 1.0 - sum((c / total) ** 2 for c in counts.values())


class _DecisionTreeClassifier:
    def __init__(self, max_depth: int = 8, min_samples_split: int = 4, max_features: int = 4, seed: int = 42) -> None:
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self._rng = random.Random(seed)
        self.root: _TreeNode | None = None
        self.classes_: list[str] = []

    def fit(self, X: list[list[float]], y: list[str]) -> "_DecisionTreeClassifier":
        self.classes_ = sorted(set(y))
        self.root = self._build(X, y, depth=0)
        return self

    def _build(self, X: list[list[float]], y: list[str], depth: int) -> _TreeNode:
        counts = Counter(y)
        total = len(y)
        probs = {c: counts.get(c, 0) / total for c in self.classes_}
        if depth >= self.max_depth or total < self.min_samples_split or len(counts) == 1:
            return _TreeNode(class_probs=probs)

        n_features = len(X[0])
        feat_indices = self._rng.sample(range(n_features), min(self.max_features, n_features))
        best_gain = 0.0
        best_feat = None
        best_thresh = None
        parent_gini = _gini(counts, total)

        for f_idx in feat_indices:
            vals = sorted({row[f_idx] for row in X})
            if len(vals) <= 1:
                continue
            thresholds = [(vals[i] + vals[i + 1]) / 2.0 for i in range(len(vals) - 1)]
            if len(thresholds) > 12:
                step = max(1, len(thresholds) // 12)
                thresholds = thresholds[::step]

            for thresh in thresholds:
                left_y = [y[i] for i in range(total) if X[i][f_idx] <= thresh]
                right_y = [y[i] for i in range(total) if X[i][f_idx] > thresh]
                if not left_y or not right_y:
                    continue
                weighted = (len(left_y) / total) * _gini(Counter(left_y), len(left_y)) + (
                    len(right_y) / total
                ) * _gini(Counter(right_y), len(right_y))
                gain = parent_gini - weighted
                if gain > best_gain:
                    best_gain = gain
                    best_feat = f_idx
                    best_thresh = thresh

        if best_feat is None or best_thresh is None:
            return _TreeNode(class_probs=probs)

        left_X, left_y, right_X, right_y = [], [], [], []
        for row, label in zip(X, y):
            if row[best_feat] <= best_thresh:
                left_X.append(row)
                left_y.append(label)
            else:
                right_X.append(row)
                right_y.append(label)

        return _TreeNode(
            feature_idx=best_feat,
            threshold=best_thresh,
            left=self._build(left_X, left_y, depth + 1),
            right=self._build(right_X, right_y, depth + 1),
        )

    def predict_proba_row(self, row: list[float]) -> dict[str, float]:
        node = self.root
        while node is not None and node.class_probs is None:
            assert node.feature_idx is not None and node.threshold is not None
            node = node.left if row[node.feature_idx] <= node.threshold else node.right
        return (node.class_probs if node and node.class_probs else {c: 1.0 / len(self.classes_) for c in self.classes_})


class PureRandomForestClassifier:
    """Picklable pure-Python Random Forest classifier matching scikit-learn predict API."""

    def __init__(self, n_estimators: int = 25, max_depth: int = 8, seed: int = 42) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.seed = seed
        self.trees: list[_DecisionTreeClassifier] = []
        self.classes_: list[str] = []

    def fit(self, X: list[list[float]], y: list[str]) -> "PureRandomForestClassifier":
        rng = random.Random(self.seed)
        self.classes_ = sorted(set(y))
        n = len(X)
        max_feat = max(2, int(math.sqrt(len(X[0]))))
        self.trees = []
        for t in range(self.n_estimators):
            idxs = [rng.randrange(n) for _ in range(n)]
            bx = [X[i] for i in idxs]
            by = [y[i] for i in idxs]
            tree = _DecisionTreeClassifier(max_depth=self.max_depth, max_features=max_feat, seed=self.seed + t)
            tree.classes_ = self.classes_
            tree.root = tree._build(bx, by, depth=0)
            self.trees.append(tree)
        return self

    def predict_proba(self, X: list[list[float]]) -> list[list[float]]:
        out: list[list[float]] = []
        for row in X:
            agg = {c: 0.0 for c in self.classes_}
            for tree in self.trees:
                p = tree.predict_proba_row(row)
                for c in self.classes_:
                    agg[c] += p.get(c, 0.0)
            total_t = max(1, len(self.trees))
            out.append([agg[c] / total_t for c in self.classes_])
        return out

    def predict(self, X: list[list[float]]) -> list[str]:
        probs = self.predict_proba(X)
        return [self.classes_[max(range(len(self.classes_)), key=lambda i: row[i])] for row in probs]


class _DecisionTreeRegressor:
    def __init__(self, max_depth: int = 8, min_samples_split: int = 4, max_features: int = 4, seed: int = 42) -> None:
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self._rng = random.Random(seed)
        self.root: _TreeNode | None = None

    @staticmethod
    def _sse(vals: list[float]) -> float:
        if not vals:
            return 0.0
        mean = sum(vals) / len(vals)
        return sum((v - mean) ** 2 for v in vals)

    def build(self, X: list[list[float]], y: list[float], depth: int) -> _TreeNode:
        total = len(y)
        mean_val = sum(y) / total
        if depth >= self.max_depth or total < self.min_samples_split or len(set(y)) == 1:
            return _TreeNode(value=mean_val)

        n_features = len(X[0])
        feat_indices = self._rng.sample(range(n_features), min(self.max_features, n_features))
        parent_sse = self._sse(y)
        best_gain = 0.0
        best_feat = None
        best_thresh = None

        for f_idx in feat_indices:
            vals = sorted({row[f_idx] for row in X})
            if len(vals) <= 1:
                continue
            thresholds = [(vals[i] + vals[i + 1]) / 2.0 for i in range(len(vals) - 1)]
            if len(thresholds) > 12:
                step = max(1, len(thresholds) // 12)
                thresholds = thresholds[::step]
            for thresh in thresholds:
                left_y = [y[i] for i in range(total) if X[i][f_idx] <= thresh]
                right_y = [y[i] for i in range(total) if X[i][f_idx] > thresh]
                if not left_y or not right_y:
                    continue
                gain = parent_sse - (self._sse(left_y) + self._sse(right_y))
                if gain > best_gain:
                    best_gain = gain
                    best_feat = f_idx
                    best_thresh = thresh

        if best_feat is None or best_thresh is None:
            return _TreeNode(value=mean_val)

        left_X, left_y, right_X, right_y = [], [], [], []
        for row, target in zip(X, y):
            if row[best_feat] <= best_thresh:
                left_X.append(row)
                left_y.append(target)
            else:
                right_X.append(row)
                right_y.append(target)

        return _TreeNode(
            feature_idx=best_feat,
            threshold=best_thresh,
            left=self.build(left_X, left_y, depth + 1),
            right=self.build(right_X, right_y, depth + 1),
        )

    def predict_row(self, row: list[float]) -> float:
        node = self.root
        while node is not None and node.value is None:
            assert node.feature_idx is not None and node.threshold is not None
            node = node.left if row[node.feature_idx] <= node.threshold else node.right
        return node.value if node and node.value is not None else 50.0


class PureRandomForestRegressor:
    """Picklable pure-Python Random Forest regressor."""

    def __init__(self, n_estimators: int = 20, max_depth: int = 8, seed: int = 42) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.seed = seed
        self.trees: list[_DecisionTreeRegressor] = []

    def fit(self, X: list[list[float]], y: list[float]) -> "PureRandomForestRegressor":
        rng = random.Random(self.seed)
        n = len(X)
        max_feat = max(2, int(math.sqrt(len(X[0]))))
        self.trees = []
        for t in range(self.n_estimators):
            idxs = [rng.randrange(n) for _ in range(n)]
            tree = _DecisionTreeRegressor(max_depth=self.max_depth, max_features=max_feat, seed=self.seed + t)
            tree.root = tree.build([X[i] for i in idxs], [y[i] for i in idxs], depth=0)
            self.trees.append(tree)
        return self

    def predict(self, X: list[list[float]]) -> list[float]:
        return [sum(t.predict_row(row) for t in self.trees) / max(1, len(self.trees)) for row in X]


class PureAnomalyDetector:
    """Statistical baseline anomaly detector returning -1 (anomaly) or 1 (normal)."""

    def __init__(self, z_threshold: float = 3.2) -> None:
        self.z_threshold = z_threshold
        self.means: list[float] = []
        self.stds: list[float] = []

    def fit(self, X: list[list[float]]) -> "PureAnomalyDetector":
        n_cols = len(X[0])
        n_rows = len(X)
        self.means = [sum(row[c] for row in X) / n_rows for c in range(n_cols)]
        self.stds = []
        for c in range(n_cols):
            var = sum((row[c] - self.means[c]) ** 2 for row in X) / max(1, n_rows)
            self.stds.append(max(1e-6, math.sqrt(var)))
        return self

    def predict(self, X: list[list[float]]) -> list[int]:
        preds: list[int] = []
        for row in X:
            max_z = max(abs(row[c] - self.means[c]) / self.stds[c] for c in range(len(self.means)))
            preds.append(-1 if max_z > self.z_threshold else 1)
        return preds
