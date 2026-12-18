# Machine Learning Anomaly Detection

## Pipeline Design

LogSentinel AI uses an unsupervised **Isolation Forest** (`scikit-learn`) wrapped in a reproducible `Pipeline`:

1. **Feature Selection**: 19 numeric behavioral features (`FEATURE_COLUMNS`) computed per `(window_start, entity)` 5-minute window. Raw IP addresses, hostnames, and ground-truth labels are strictly excluded.
2. **Preprocessing**: `SimpleImputer(strategy="median")` followed by `StandardScaler()`.
3. **Model**: `IsolationForest(n_estimators=150, contamination=0.12, random_state=42)`.
4. **Persistence**: Saved and loaded via `joblib`.

## Interpreting Anomaly Scores

- `anomaly_score = -pipeline.decision_function(X)` so **higher values indicate more unusual behavior**.
- These scores are **uncalibrated outlier scores**, **not** probabilities. Do not interpret an anomaly score as "X% probability of attack".

## Evaluation & Comparison

`logsentinel evaluate` computes Precision, Recall, F1-score, Confusion Matrix (`TP`, `FP`, `FN`, `TN`), False-Positive Rate (`FPR`), False-Negative Rate (`FNR`), and Precision-Recall AUC (`PR-AUC`) for:

1. **Rule-Based Detection** (deterministic, explainable, misses novel patterns outside configured thresholds)
2. **Isolation Forest** (unsupervised, catches statistical outliers without explicit rules, but sensitive to `contamination` and may flag benign traffic spikes)
3. **Hybrid (Rule + ML)** (surfaces both rule-verified incidents and ML-only outliers with transparent evidence)

> **Disclaimer**: Performance measured on synthetic datasets demonstrates pipeline behavior and does not establish real-world production detection accuracy.
