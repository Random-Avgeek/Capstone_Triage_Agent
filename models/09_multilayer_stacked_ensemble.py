import time
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier
from lightgbm import LGBMClassifier
from eval_utils import SEED, load_split_data, log_and_save

torch.manual_seed(SEED)

class TabularResNet(nn.Module):
    def __init__(self, in_dim: int):
        super().__init__()
        self.in_proj = nn.Sequential(nn.Linear(in_dim, 128), nn.BatchNorm1d(128), nn.SiLU(), nn.Dropout(0.25))
        self.block = nn.Sequential(
            nn.Linear(128, 128), nn.BatchNorm1d(128), nn.SiLU(), nn.Dropout(0.25),
            nn.Linear(128, 128), nn.BatchNorm1d(128)
        )
        self.head = nn.Sequential(nn.SiLU(), nn.Linear(128, 32), nn.SiLU(), nn.Linear(32, 1))

    def forward(self, x):
        h = self.in_proj(x)
        return self.head(h + self.block(h)).squeeze(-1)

def fit_mlp(X_tr, y_tr, pos_w, epochs=25):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    net = TabularResNet(X_tr.shape[1]).to(device)
    loss_fn = nn.BCEWithLogitsLoss(pos_weight=torch.tensor([pos_w], device=device))
    opt = torch.optim.AdamW(net.parameters(), lr=1e-3, weight_decay=1e-4)
    loader = DataLoader(TensorDataset(torch.tensor(X_tr, dtype=torch.float32), torch.tensor(y_tr, dtype=torch.float32)), batch_size=64, shuffle=True)
    net.train()
    for _ in range(epochs):
        for bx, by in loader:
            bx, by = bx.to(device), by.to(device)
            opt.zero_grad()
            loss_fn(net(bx), by).backward()
            opt.step()
    return net

@torch.no_grad()
def pred_mlp(net, X_te):
    device = next(net.parameters()).device
    net.eval()
    return torch.sigmoid(net(torch.tensor(X_te, dtype=torch.float32, device=device))).cpu().numpy()

def heuristic_signal(df):
    s = np.zeros(len(df), dtype=float)
    s += np.where(df["wx_section_count"] > 0, 0.35, 0.0)
    s += np.where(df["max_section_entropy"] >= 7.2, 0.30, 0.0)
    s += np.where((df["total_imports"] <= 5) & (df["max_section_entropy"] >= 6.8), 0.25, 0.0)
    return np.clip(s, 0.0, 1.0)

X_train, X_test, y_train, y_test, cols = load_split_data()
scale_pos = (y_train == 0).sum() / max((y_train == 1).sum(), 1)

def get_base_learners():
    return {
        "rf": RandomForestClassifier(n_estimators=200, max_depth=14, class_weight="balanced", random_state=SEED, n_jobs=-1),
        "et": ExtraTreesClassifier(n_estimators=250, max_depth=18, class_weight="balanced", random_state=SEED, n_jobs=-1),
        "xgb": XGBClassifier(n_estimators=250, max_depth=6, learning_rate=0.06, subsample=0.85, colsample_bytree=0.85, scale_pos_weight=scale_pos, eval_metric="logloss", random_state=SEED, n_jobs=-1),
        "lgbm": LGBMClassifier(n_estimators=250, num_leaves=31, learning_rate=0.06, class_weight="balanced", random_state=SEED, verbose=-1, n_jobs=-1),
        "hgb": HistGradientBoostingClassifier(max_iter=250, max_depth=8, learning_rate=0.06, class_weight="balanced", random_state=SEED),
    }

skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
names = list(get_base_learners().keys()) + ["mlp"]
oof = np.zeros((len(X_train), len(names)))
X_tr_np, X_te_np = X_train.values, X_test.values

for tr_i, va_i in skf.split(X_tr_np, y_train):
    learners = get_base_learners()
    for idx, k in enumerate(get_base_learners().keys()):
        learners[k].fit(X_tr_np[tr_i], y_train[tr_i])
        oof[va_i, idx] = learners[k].predict_proba(X_tr_np[va_i])[:, 1]
    sc = RobustScaler()
    mlp_f = fit_mlp(np.clip(sc.fit_transform(X_tr_np[tr_i]), -10, 10), y_train[tr_i], scale_pos, epochs=22)
    oof[va_i, -1] = pred_mlp(mlp_f, np.clip(sc.transform(X_tr_np[va_i]), -10, 10))

meta_X_tr = np.hstack([oof, heuristic_signal(X_train).reshape(-1, 1)])
meta_clf = LogisticRegression(C=0.8, class_weight="balanced", random_state=SEED)
meta_clf.fit(meta_X_tr, y_train)

# Fit full Layer-1 models
full_learners = get_base_learners()
for k in full_learners:
    full_learners[k].fit(X_tr_np, y_train)

scaler_full = RobustScaler()
mlp_full = fit_mlp(np.clip(scaler_full.fit_transform(X_tr_np), -10, 10), y_train, scale_pos, epochs=28)

t0 = time.perf_counter()
test_base = [full_learners[k].predict_proba(X_te_np)[:, 1] for k in full_learners]
test_base.append(pred_mlp(mlp_full, np.clip(scaler_full.transform(X_te_np), -10, 10)))
meta_X_te = np.hstack([np.column_stack(test_base), heuristic_signal(X_test).reshape(-1, 1)])
final_probs = meta_clf.predict_proba(meta_X_te)[:, 1]
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

artifact = {
    "learners": full_learners, "scaler": scaler_full,
    "mlp_state": mlp_full.state_dict(), "meta_clf": meta_clf, "features": cols
}
log_and_save("09_MultiLayer_StackedEnsemble", y_test, final_probs, ms, artifact, "multilayer_stacked.pkl")