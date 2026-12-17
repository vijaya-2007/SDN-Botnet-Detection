from pathlib import Path
from datetime import datetime
from collections import deque
import json
import joblib
import numpy as np
import pandas as pd
from sklearn.neural_network import MLPClassifier
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from dataset import make_dataset

FEATURES = ["duration", "protocol", "src_bytes", "dst_bytes", "packets",
            "syn_count", "dst_port", "unique_dst", "flow_rate"]
NUMERIC   = ["duration", "src_bytes", "dst_bytes", "packets", "syn_count",
             "dst_port", "unique_dst", "flow_rate"]
LABELS    = ["Normal", "Botnet", "DDoS", "Scan"]

# ── Thresholds used by XAI feature importance ──────────────────────────────
FEATURE_THRESHOLDS = {
    "syn_count":  {"low": 8,   "medium": 40,  "high": 80},
    "flow_rate":  {"low": 25,  "medium": 100, "high": 300},
    "unique_dst": {"low": 5,   "medium": 20,  "high": 50},
    "src_bytes":  {"low": 12000, "medium": 50000, "high": 100000},
    "dst_bytes":  {"low": 15000, "medium": 60000, "high": 100000},
    "packets":    {"low": 80,  "medium": 300, "high": 1000},
    "duration":   {"low": 30,  "medium": 60,  "high": 90},
    "dst_port":   {},   # categorical — handled separately
    "flow_rate":  {"low": 25,  "medium": 100, "high": 500},
}

SUSPICIOUS_PORTS = {4444, 6667, 8080, 1337, 31337, 9999, 12345}


class BotnetDetector:
    def __init__(self, base_dir):
        self.base         = Path(base_dir)
        self.model_path   = self.base / "models" / "dnn_pipeline.joblib"
        self.anomaly_path = self.base / "models" / "anomaly.joblib"
        self.log_path     = self.base / "data" / "prediction_log.json"
        self.model        = None
        self.anomaly      = None
        self.metrics      = {}

        # ── Concept Drift: sliding window of recent predictions ────────────
        self._drift_window   = deque(maxlen=100)   # last 100 labels
        self._drift_log_path = self.base / "data" / "drift_log.json"

        # ── Zero-Day: anomaly score history for dynamic threshold ──────────
        self._anomaly_scores = deque(maxlen=200)

    # ── Model lifecycle ────────────────────────────────────────────────────
    def ensure_models(self):
        if self.model_path.exists() and self.anomaly_path.exists():
            self.model  = joblib.load(self.model_path)
            self.anomaly = joblib.load(self.anomaly_path)
            m = self.base / "models" / "metrics.json"
            if m.exists():
                self.metrics = json.loads(m.read_text())
        else:
            self.train()

    def train(self):
        df = make_dataset(5000, seed=42)
        X, y = df[FEATURES], df["label"]
        self.model = Pipeline([
            ("encode_protocol", ProtocolEncoder()),
            ("scale",           StandardScaler()),
            ("dnn",             MLPClassifier(
                hidden_layer_sizes=(64, 32, 16),
                activation="relu", solver="adam",
                max_iter=350, random_state=42,
                early_stopping=True
            ))
        ])
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y)
        self.model.fit(X_train, y_train)
        pred = self.model.predict(X_test)
        self.metrics = {
            "accuracy":     round(float(accuracy_score(y_test, pred)) * 100, 2),
            "test_samples": int(len(y_test)),
            "classes":      LABELS,
            "note":         "Metrics from synthetic data only."
        }
        normal = df[df.label == "Normal"][NUMERIC]
        self.anomaly = Pipeline([
            ("scale",   StandardScaler()),
            ("iforest", IsolationForest(contamination=0.04, random_state=42))
        ])
        self.anomaly.fit(normal)
        (self.base / "models").mkdir(exist_ok=True)
        joblib.dump(self.model,  self.model_path)
        joblib.dump(self.anomaly, self.anomaly_path)
        (self.base / "models" / "metrics.json").write_text(
            json.dumps(self.metrics, indent=2))

    # ── Core prediction ────────────────────────────────────────────────────
    def _normalise(self, row):
        df = pd.DataFrame([row])
        for col in FEATURES:
            if col not in df:
                raise ValueError(f"Missing required column: {col}")
        return df[FEATURES]

    def predict_one(self, row):
        self.ensure_models()
        X           = self._normalise(row)
        label       = str(self.model.predict(X)[0])
        probs       = self.model.predict_proba(X)[0]
        confidence  = float(max(probs)) * 100
        class_probs = dict(zip(self.model.classes_, [round(float(p)*100, 1) for p in probs]))

        # ── Anomaly / Zero-Day score ───────────────────────────────────────
        raw_score   = float(self.anomaly.decision_function(X[NUMERIC])[0])
        anomaly_flag = int(self.anomaly.predict(X[NUMERIC])[0]) == -1
        self._anomaly_scores.append(raw_score)
        zero_day    = self._is_zero_day(raw_score, label, confidence)

        # ── Risk level ────────────────────────────────────────────────────
        if zero_day:
            risk = "High"
        elif label in ("Botnet", "DDoS") or (anomaly_flag and confidence < 75):
            risk = "High"
        elif label == "Scan" or anomaly_flag:
            risk = "Medium"
        else:
            risk = "Low"

        action = (
            "🚨 Simulated isolate/block — High threat detected" if risk == "High" else
            "⚠️ Alert administrator for review"               if risk == "Medium" else
            "✅ Allow and monitor"
        )

        # ── XAI Feature Importance ────────────────────────────────────────
        xai = self._xai_explain(row, label, probs)

        # ── Basic hints (backward compat) ─────────────────────────────────
        explanations = [f["feature"].replace("_", " ").title() + ": " + f["reason"]
                        for f in xai if f["impact"] in ("High", "Medium")]
        if not explanations:
            explanations = ["No strong threshold exceeded — traffic appears normal"]

        # ── Concept Drift tracking ────────────────────────────────────────
        self._drift_window.append(label)
        self._update_drift_log(label)

        result = {
            "label":       label,
            "confidence":  round(confidence, 2),
            "class_probs": class_probs,
            "anomaly":     anomaly_flag,
            "anomaly_score": round(raw_score, 4),
            "zero_day":    zero_day,
            "risk":        risk,
            "action":      action,
            "explanations": explanations,
            "xai":         xai,
            "timestamp":   datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        self._log(result)
        return result

    # ── XAI — Feature Importance Engine ───────────────────────────────────
    def _xai_explain(self, row, label, probs) -> list:
        """
        Produce per-feature impact scores explaining the prediction.
        Uses threshold-based sensitivity analysis — no external SHAP dependency.
        Returns list of dicts sorted by importance descending.
        """
        features_info = []

        def score_numeric(val, thresholds, invert=False):
            if val >= thresholds.get("high", float("inf")):
                return 3
            elif val >= thresholds.get("medium", float("inf")):
                return 2
            elif val >= thresholds.get("low", float("inf")):
                return 1
            return 0

        # syn_count
        sc = row.get("syn_count", 0)
        sc_score = score_numeric(sc, {"low": 8, "medium": 40, "high": 80})
        features_info.append({
            "feature": "syn_count", "value": sc,
            "score": sc_score,
            "impact": ["None", "Low", "Medium", "High"][sc_score],
            "reason": (
                "Extremely high — strong DDoS/botnet signal" if sc >= 80 else
                "High — possible SYN flood"                  if sc >= 40 else
                "Slightly elevated"                          if sc >= 8  else
                "Normal range"
            ),
            "bar": min(100, int(sc / 1200 * 100)),
        })

        # flow_rate
        fr = row.get("flow_rate", 0)
        fr_score = score_numeric(fr, {"low": 25, "medium": 100, "high": 300})
        features_info.append({
            "feature": "flow_rate", "value": round(fr, 2),
            "score": fr_score,
            "impact": ["None", "Low", "Medium", "High"][fr_score],
            "reason": (
                "Extremely high — traffic flooding"  if fr >= 300 else
                "High flow rate — suspicious"        if fr >= 100 else
                "Slightly above normal"              if fr >= 25  else
                "Normal range"
            ),
            "bar": min(100, int(fr / 1500 * 100)),
        })

        # unique_dst
        ud = row.get("unique_dst", 0)
        ud_score = score_numeric(ud, {"low": 5, "medium": 20, "high": 50})
        features_info.append({
            "feature": "unique_dst", "value": ud,
            "score": ud_score,
            "impact": ["None", "Low", "Medium", "High"][ud_score],
            "reason": (
                "Scanning many hosts — botnet/scan pattern" if ud >= 50 else
                "Many destinations — suspicious"            if ud >= 20 else
                "Slightly spread"                           if ud >= 5  else
                "Normal — few destinations"
            ),
            "bar": min(100, int(ud / 200 * 100)),
        })

        # src_bytes
        sb = row.get("src_bytes", 0)
        sb_score = score_numeric(sb, {"low": 12000, "medium": 50000, "high": 100000})
        features_info.append({
            "feature": "src_bytes", "value": int(sb),
            "score": sb_score,
            "impact": ["None", "Low", "Medium", "High"][sb_score],
            "reason": (
                "Very large upload — data exfiltration risk" if sb >= 100000 else
                "Large upload volume"                        if sb >= 50000  else
                "Moderate upload"                            if sb >= 12000  else
                "Normal upload size"
            ),
            "bar": min(100, int(sb / 200000 * 100)),
        })

        # dst_bytes
        db = row.get("dst_bytes", 0)
        db_score = score_numeric(db, {"low": 15000, "medium": 60000, "high": 100000})
        features_info.append({
            "feature": "dst_bytes", "value": int(db),
            "score": db_score,
            "impact": ["None", "Low", "Medium", "High"][db_score],
            "reason": (
                "Very large download — possible C2 download" if db >= 100000 else
                "Large download volume"                      if db >= 60000  else
                "Moderate download"                          if db >= 15000  else
                "Normal download size"
            ),
            "bar": min(100, int(db / 200000 * 100)),
        })

        # packets
        pk = row.get("packets", 0)
        pk_score = score_numeric(pk, {"low": 80, "medium": 300, "high": 1000})
        features_info.append({
            "feature": "packets", "value": int(pk),
            "score": pk_score,
            "impact": ["None", "Low", "Medium", "High"][pk_score],
            "reason": (
                "Extreme packet count — flood attack"  if pk >= 1000 else
                "High packet count"                    if pk >= 300  else
                "Elevated packet count"                if pk >= 80   else
                "Normal packet count"
            ),
            "bar": min(100, int(pk / 5000 * 100)),
        })

        # dst_port
        port = row.get("dst_port", 0)
        port_suspicious = int(port) in SUSPICIOUS_PORTS
        port_score = 3 if port_suspicious else (1 if int(port) > 10000 else 0)
        features_info.append({
            "feature": "dst_port", "value": int(port),
            "score": port_score,
            "impact": "High" if port_suspicious else ("Low" if port_score else "None"),
            "reason": (
                f"Port {port} — known malware/botnet port!" if port_suspicious else
                f"Port {port} — high ephemeral port"        if int(port) > 10000 else
                f"Port {port} — common service port"
            ),
            "bar": 100 if port_suspicious else (30 if int(port) > 10000 else 10),
        })

        # duration
        dur = row.get("duration", 0)
        dur_score = score_numeric(dur, {"low": 30, "medium": 60, "high": 90})
        features_info.append({
            "feature": "duration", "value": round(dur, 2),
            "score": dur_score,
            "impact": ["None", "Low", "Medium", "High"][dur_score],
            "reason": (
                "Very long session — persistent C2 connection?" if dur >= 90 else
                "Long session duration"                         if dur >= 60 else
                "Slightly long"                                 if dur >= 30 else
                "Short/normal session"
            ),
            "bar": min(100, int(dur / 120 * 100)),
        })

        # Sort by score descending
        features_info.sort(key=lambda x: x["score"], reverse=True)
        return features_info

    # ── Zero-Day Detection ─────────────────────────────────────────────────
    def _is_zero_day(self, raw_score: float, label: str, confidence: float) -> bool:
        """
        A flow is flagged as potential zero-day when:
        - Isolation Forest score is significantly below the running mean (novel pattern)
        - AND the classifier is uncertain (low confidence)
        - AND it was not cleanly classified as Normal
        """
        if len(self._anomaly_scores) < 10:
            return False
        scores = list(self._anomaly_scores)
        mean_score = np.mean(scores)
        std_score  = np.std(scores)
        # More than 2 standard deviations below mean = extremely unusual
        threshold = mean_score - 2 * std_score
        is_extreme_anomaly = raw_score < threshold
        is_uncertain       = confidence < 65.0
        is_not_normal      = label != "Normal"
        return bool(is_extreme_anomaly and is_uncertain and is_not_normal)

    def zero_day_stats(self) -> dict:
        """Return zero-day anomaly score statistics for the dashboard."""
        scores = list(self._anomaly_scores)
        if not scores:
            return {"count": 0, "mean": 0, "std": 0, "threshold": 0, "scores": []}
        mean = round(float(np.mean(scores)), 4)
        std  = round(float(np.std(scores)),  4)
        return {
            "count":     len(scores),
            "mean":      mean,
            "std":       std,
            "threshold": round(mean - 2 * std, 4),
            "scores":    [round(s, 4) for s in scores[-30:]],  # last 30 for chart
        }

    # ── Concept Drift ──────────────────────────────────────────────────────
    def _update_drift_log(self, label: str):
        """Append new label to drift log and compute rolling distribution."""
        self._drift_log_path.parent.mkdir(exist_ok=True)
        log = []
        if self._drift_log_path.exists():
            try:
                log = json.loads(self._drift_log_path.read_text())
            except Exception:
                log = []

        log.append({"label": label, "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})
        log = log[-500:]   # keep last 500 entries
        self._drift_log_path.write_text(json.dumps(log, indent=2))

    def concept_drift_stats(self) -> dict:
        """
        Compare label distribution of recent 50 predictions vs baseline.
        Baseline (training distribution): Normal 55%, DDoS 20%, Botnet 15%, Scan 10%.
        Returns drift score and per-label deviation.
        """
        BASELINE = {"Normal": 0.55, "Botnet": 0.15, "DDoS": 0.20, "Scan": 0.10}
        WINDOW   = 50

        if not self._drift_log_path.exists():
            return {"drift_score": 0, "status": "Insufficient data",
                    "details": [], "window": 0, "alert": False}

        try:
            log = json.loads(self._drift_log_path.read_text())
        except Exception:
            return {"drift_score": 0, "status": "Error reading log",
                    "details": [], "window": 0, "alert": False}

        recent = log[-WINDOW:]
        if len(recent) < 20:
            return {"drift_score": 0, "status": "Insufficient data (need 20+ predictions)",
                    "details": [], "window": len(recent), "alert": False}

        counts = {l: 0 for l in LABELS}
        for entry in recent:
            lbl = entry.get("label", "Normal")
            if lbl in counts:
                counts[lbl] += 1

        total = len(recent)
        details = []
        drift_score = 0.0
        for lbl in LABELS:
            observed  = counts[lbl] / total
            expected  = BASELINE.get(lbl, 0)
            deviation = abs(observed - expected)
            drift_score += deviation
            details.append({
                "label":     lbl,
                "observed":  round(observed * 100, 1),
                "expected":  round(expected * 100, 1),
                "deviation": round(deviation * 100, 1),
                "direction": "↑ Higher" if observed > expected else ("↓ Lower" if observed < expected else "→ Normal"),
                "alert":     deviation > 0.15,
            })

        drift_score = round(drift_score * 100, 1)   # 0–100 scale
        alert = drift_score > 25

        status = (
            "🔴 Significant drift detected — model may need retraining!" if drift_score > 40 else
            "🟠 Moderate drift — monitor closely"                         if drift_score > 25 else
            "🟡 Minor drift — within acceptable range"                    if drift_score > 10 else
            "🟢 Stable — distribution matches training baseline"
        )

        return {
            "drift_score": drift_score,
            "status":      status,
            "details":     details,
            "window":      total,
            "alert":       alert,
            "history":     [e["label"] for e in log[-100:]],
        }

    # ── Batch prediction ───────────────────────────────────────────────────
    def predict_dataframe(self, df):
        missing = [c for c in FEATURES if c not in df.columns]
        if missing:
            raise ValueError("CSV is missing columns: " + ", ".join(missing))
        results = []
        for _, row in df.iterrows():
            results.append(self.predict_one(row[FEATURES].to_dict()))
        counts = {}
        for r in results:
            counts[r["label"]] = counts.get(r["label"], 0) + 1
        return {"total": len(results), "counts": counts, "results": results[:50]}

    # ── Logging (legacy JSON — DB logging handled in app.py) ──────────────
    def _log(self, result):
        self.log_path.parent.mkdir(exist_ok=True)
        old = []
        if self.log_path.exists():
            try:
                old = json.loads(self.log_path.read_text())
            except Exception:
                old = []
        old.insert(0, result)
        self.log_path.write_text(json.dumps(old[:100], indent=2))

    def recent_results(self):
        if not self.log_path.exists():
            return []
        try:
            return json.loads(self.log_path.read_text())[:8]
        except Exception:
            return []

    def stats(self):
        self.ensure_models()
        return {
            "accuracy":     self.metrics.get("accuracy", "N/A"),
            "test_samples": self.metrics.get("test_samples", 0),
            "classes":      LABELS,
        }


# ── Protocol Encoder ───────────────────────────────────────────────────────
class ProtocolEncoder:
    """sklearn-compatible transformer: protocol string → numeric."""
    def fit(self, X, y=None):
        return self
    def transform(self, X):
        X = X.copy()
        X["protocol"] = X["protocol"].map({"TCP": 0, "UDP": 1, "ICMP": 2}).fillna(3)
        return X
    def get_params(self, deep=True): return {}
    def set_params(self, **params):  return self
