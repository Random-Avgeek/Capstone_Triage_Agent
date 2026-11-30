import time
from lightgbm import LGBMClassifier
from eval_utils import SEED, load_split_data, log_and_save

X_train, X_test, y_train, y_test, cols = load_split_data()

clf = LGBMClassifier(
    n_estimators=250, num_leaves=31, learning_rate=0.06,
    class_weight="balanced", random_state=SEED, verbose=-1, n_jobs=-1
)
clf.fit(X_train.values, y_train)

t0 = time.perf_counter()
probs = clf.predict_proba(X_test.values)[:, 1]
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

log_and_save("02_LightGBM", y_test, probs, ms, {"model": clf, "features": cols}, "lgbm_model.pkl")