import time
import numpy as np
from sklearn.model_selection import StratifiedKFold
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from eval_utils import SEED, load_split_data, log_and_save

X_train, X_test, y_train, y_test, cols = load_split_data()
scale_pos = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

# Partition features into 4 domain views
views = {
    "headers": [c for c in cols if c in {
        "filesize", "num_sections", "time_date_stamp", "characteristics",
        "size_of_optional_header", "entry_point", "image_base", "subsystem",
        "dll_characteristics", "size_of_image", "size_of_headers",
        "total_raw_size", "total_virt_size", "virt_to_raw_ratio", "overlay_size", "overlay_ratio"
    }],
    "entropy": [c for c in cols if "entropy" in c or c == "wx_section_count"],
    "apis": [c for c in cols if c.startswith("imports_") or c in {"dll_count", "total_imports", "imports_per_dll", "export_count"}],
    "opcodes": [c for c in cols if c.startswith("op_") or c == "disasm_insn_count"]
}

def make_view_models():
    return {
        "headers": XGBClassifier(n_estimators=200, max_depth=5, learning_rate=0.06, scale_pos_weight=scale_pos, eval_metric="logloss", random_state=SEED, n_jobs=-1),
        "entropy": RandomForestClassifier(n_estimators=200, max_depth=10, class_weight="balanced", random_state=SEED, n_jobs=-1),
        "apis": LGBMClassifier(n_estimators=200, num_leaves=23, learning_rate=0.06, class_weight="balanced", random_state=SEED, verbose=-1, n_jobs=-1),
        "opcodes": ExtraTreesClassifier(n_estimators=250, max_depth=16, class_weight="balanced", random_state=SEED, n_jobs=-1),
    }

# Out-of-fold specialist probabilities
skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
view_names = list(views.keys())
oof_meta = np.zeros((len(X_train), len(view_names)))

for tr_idx, val_idx in skf.split(X_train, y_train):
    fold_models = make_view_models()
    for i, vname in enumerate(view_names):
        vcols = views[vname]
        fold_models[vname].fit(X_train.iloc[tr_idx][vcols].values, y_train[tr_idx])
        oof_meta[val_idx, i] = fold_models[vname].predict_proba(X_train.iloc[val_idx][vcols].values)[:, 1]

meta_fuser = LogisticRegression(C=1.0, class_weight="balanced", random_state=SEED)
meta_fuser.fit(oof_meta, y_train)

# Fit full domain specialists
full_specialists = make_view_models()
for vname in view_names:
    full_specialists[vname].fit(X_train[views[vname]].values, y_train)

t0 = time.perf_counter()
test_meta = np.column_stack([
    full_specialists[v].predict_proba(X_test[views[v]].values)[:, 1] for v in view_names
])
final_probs = meta_fuser.predict_proba(test_meta)[:, 1]
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

weights = dict(zip(view_names, np.round(meta_fuser.coef_[0], 3)))
print(f"[*] Learned Domain Fusion Weights: {weights}")

artifact = {"specialists": full_specialists, "views": views, "meta_fuser": meta_fuser, "features": cols}
log_and_save("08_MultiLayer_DomainFusion", y_test, final_probs, ms, artifact, "multilayer_domain_fusion.pkl")