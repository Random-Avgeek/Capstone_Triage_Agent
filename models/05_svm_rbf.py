import time
import numpy as np
from sklearn.svm import SVC
from sklearn.preprocessing import RobustScaler
from eval_utils import SEED, load_split_data, log_and_save

X_train, X_test, y_train, y_test, cols = load_split_data()

scaler = RobustScaler()
X_tr_s = np.clip(scaler.fit_transform(X_train.values), -10, 10)
X_te_s = np.clip(scaler.transform(X_test.values), -10, 10)

clf = SVC(C=2.0, kernel="rbf", gamma="scale", probability=True, class_weight="balanced", random_state=SEED)
clf.fit(X_tr_s, y_train)

t0 = time.perf_counter()
probs = clf.predict_proba(X_te_s)[:, 1]
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

log_and_save("05_SVM_RBF", y_test, probs, ms, {"model": clf, "scaler": scaler, "features": cols}, "svm_model.pkl")