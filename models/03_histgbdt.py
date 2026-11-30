import time
from sklearn.ensemble import HistGradientBoostingClassifier
from eval_utils import SEED, load_split_data, log_and_save

X_train, X_test, y_train, y_test, cols = load_split_data()

clf = HistGradientBoostingClassifier(
    max_iter=300,
    max_depth=8,
    learning_rate=0.06,
    l2_regularization=1.0,
    class_weight="balanced",
    random_state=SEED
)
clf.fit(X_train.values, y_train)

t0 = time.perf_counter()
probs = clf.predict_proba(X_test.values)[:, 1]
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

log_and_save("03_HistGBDT", y_test, probs, ms, {"model": clf, "features": cols}, "histgbdt_model.pkl")