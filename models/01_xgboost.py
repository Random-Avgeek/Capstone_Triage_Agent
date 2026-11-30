import time
from xgboost import XGBClassifier
from eval_utils import SEED, load_split_data, log_and_save

X_train, X_test, y_train, y_test, cols = load_split_data()
scale_pos = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

clf = XGBClassifier(
    n_estimators=250, max_depth=6, learning_rate=0.06,
    subsample=0.85, colsample_bytree=0.85, scale_pos_weight=scale_pos,
    eval_metric="logloss", random_state=SEED, n_jobs=-1
)
clf.fit(X_train.values, y_train)

t0 = time.perf_counter()
probs = clf.predict_proba(X_test.values)[:, 1]
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

log_and_save("01_XGBoost", y_test, probs, ms, {"model": clf, "features": cols}, "xgb_model.pkl")