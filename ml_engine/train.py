"""ML training pipeline comparing Random Forest and XGBoost on labeled IPsec flow features.

Trains and persists models for:
1. Encrypted Inner Traffic Classification (6 classes: VoIP, WhatsApp, E-mail, Web-browsing, ICMP, Video streaming)
2. IPsec Protocol Profile Identification (IKEv2_ESP, IKEv1_ESP, ESP_Only, AH_ESP, Normal_NonIPsec)
3. Encapsulation Mode Identification (Tunnel, Transport, None)
4. Cipher Family Identification (AES-GCM, AES-CBC, 3DES-CBC, None)

Exports accuracy, macro-F1, per-class metrics, 5-fold CV, and confusion matrices
to `ml_engine/artifacts/metrics.json`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml_engine.features import FEATURE_COLUMNS


def _evaluate_task(
    task_name: str,
    X: np.ndarray,
    y_raw: np.ndarray,
    seed: int = 42,
) -> tuple[dict[str, Any], dict[str, Any]]:
    le = LabelEncoder()
    y = le.fit_transform(y_raw)
    labels = [str(c) for c in le.classes_]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=seed, stratify=y
    )

    candidates = {
        "RandomForest": RandomForestClassifier(
            n_estimators=220,
            max_depth=18,
            min_samples_leaf=2,
            random_state=seed,
            n_jobs=-1,
        ),
        "XGBoost": XGBClassifier(
            n_estimators=220,
            max_depth=6,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="mlogloss",
            random_state=seed,
            n_jobs=2,
        ),
    }

    best_name = ""
    best_model = None
    best_f1 = -1.0
    model_comparisons: dict[str, dict[str, Any]] = {}

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)

    for name, clf in candidates.items():
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)
        acc = float(accuracy_score(y_test, preds))
        macro_f1 = float(f1_score(y_test, preds, average="macro"))
        weighted_f1 = float(f1_score(y_test, preds, average="weighted"))
        cm = confusion_matrix(y_test, preds).tolist()
        report = classification_report(
            y_test, preds, target_names=labels, output_dict=True, zero_division=0
        )
        cv_scores = cross_val_score(clf, X, y, cv=cv, scoring="f1_macro", n_jobs=1)

        model_comparisons[name] = {
            "accuracy": round(acc, 4),
            "macro_f1": round(macro_f1, 4),
            "weighted_f1": round(weighted_f1, 4),
            "cv_macro_f1_mean": round(float(np.mean(cv_scores)), 4),
            "cv_macro_f1_std": round(float(np.std(cv_scores)), 4),
            "confusion_matrix": cm,
            "per_class": {
                lbl: {
                    "precision": round(float(report[lbl]["precision"]), 4),
                    "recall": round(float(report[lbl]["recall"]), 4),
                    "f1": round(float(report[lbl]["f1-score"]), 4),
                    "support": int(report[lbl]["support"]),
                }
                for lbl in labels
            },
        }

        if macro_f1 > best_f1:
            best_f1 = macro_f1
            best_name = name
            best_model = clf

    # Retrain best model on full dataset? Better: keep train-split model or retrain on all after evaluation;
    # keeping held-out metrics honest and fitting final deployed estimator on full dataset for max accuracy.
    final_clf = candidates[best_name]
    final_clf.fit(X, y)

    artifact = {
        "task_name": task_name,
        "best_model_name": best_name,
        "model": final_clf,
        "label_encoder": le,
        "feature_columns": FEATURE_COLUMNS,
        "classes": labels,
    }
    metrics = {
        "selected_model": best_name,
        "classes": labels,
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "total_samples": int(len(X)),
        "models": model_comparisons,
    }
    return artifact, metrics


def train_all_models(
    csv_path: Path | None = None,
    artifacts_dir: Path | None = None,
) -> dict[str, Any]:
    ml_dir = Path(__file__).resolve().parent
    csv_file = csv_path or (ROOT_DIR / "data" / "ipsec_traffic_dataset.csv")
    out_dir = artifacts_dir or (ml_dir / "artifacts")
    out_dir.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(csv_file)
    X_all = df[FEATURE_COLUMNS].to_numpy(dtype=np.float64)

    # 1. Traffic class classifier trained on IPsec-encapsulated flows (plus baseline)
    traffic_art, traffic_metrics = _evaluate_task(
        "traffic_classification", X_all, df["traffic_class"].astype(str).to_numpy()
    )
    joblib.dump(traffic_art, out_dir / "traffic_classifier.joblib")

    # 2. Protocol profile classifier
    proto_art, proto_metrics = _evaluate_task(
        "protocol_identification", X_all, df["protocol_profile"].astype(str).to_numpy()
    )
    joblib.dump(proto_art, out_dir / "protocol_classifier.joblib")

    # 3. Encapsulation mode classifier (Tunnel vs Transport vs None)
    mode_art, mode_metrics = _evaluate_task(
        "mode_identification", X_all, df["ipsec_mode"].astype(str).to_numpy()
    )
    joblib.dump(mode_art, out_dir / "mode_classifier.joblib")

    # 4. Cipher family classifier (AES-GCM vs AES-CBC vs 3DES-CBC vs None)
    cipher_art, cipher_metrics = _evaluate_task(
        "cipher_identification", X_all, df["cipher_family"].astype(str).to_numpy()
    )
    joblib.dump(cipher_art, out_dir / "cipher_classifier.joblib")

    # Top feature importances from traffic classifier
    best_traffic_model = traffic_art["model"]
    importances = getattr(best_traffic_model, "feature_importances_", None)
    top_features: list[dict[str, Any]] = []
    if importances is not None:
        pairs = sorted(
            zip(FEATURE_COLUMNS, importances),
            key=lambda x: float(x[1]),
            reverse=True,
        )[:12]
        top_features = [{"feature": f, "importance": round(float(imp), 4)} for f, imp in pairs]

    summary_metrics = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(csv_file),
        "dataset_rows": int(len(df)),
        "feature_count": len(FEATURE_COLUMNS),
        "top_features": top_features,
        "tasks": {
            "traffic_classification": traffic_metrics,
            "protocol_identification": proto_metrics,
            "mode_identification": mode_metrics,
            "cipher_identification": cipher_metrics,
        },
    }

    metrics_path = out_dir / "metrics.json"
    metrics_path.write_text(json.dumps(summary_metrics, indent=2), encoding="utf-8")
    return summary_metrics


def main() -> None:
    metrics = train_all_models()
    t_metrics = metrics["tasks"]["traffic_classification"]
    sel = t_metrics["selected_model"]
    acc = t_metrics["models"][sel]["accuracy"]
    f1 = t_metrics["models"][sel]["macro_f1"]
    print(f"[+] Trained ML models on {metrics['dataset_rows']} rows.")
    print(f"[+] Traffic Classifier ({sel}): accuracy={acc:.4f}, macro_f1={f1:.4f}")
    for task_key, task_data in metrics["tasks"].items():
        m_sel = task_data["selected_model"]
        m_info = task_data["models"][m_sel]
        print(f"    - {task_key}: {m_sel} acc={m_info['accuracy']:.4f}, macro_f1={m_info['macro_f1']:.4f}")


if __name__ == "__main__":
    main()
