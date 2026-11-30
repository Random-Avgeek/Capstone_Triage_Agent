import time
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader
from sklearn.preprocessing import RobustScaler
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

X_train, X_test, y_train, y_test, cols = load_split_data()
scaler = RobustScaler()
X_tr_s = np.clip(scaler.fit_transform(X_train.values), -10, 10)
X_te_s = np.clip(scaler.transform(X_test.values), -10, 10)

device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model = TabularResNet(X_tr_s.shape[1]).to(device)
pos_w = torch.tensor([(y_train == 0).sum() / max((y_train == 1).sum(), 1)], device=device)
criterion = nn.BCEWithLogitsLoss(pos_weight=pos_w)
optimizer = torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)

loader = DataLoader(TensorDataset(torch.tensor(X_tr_s, dtype=torch.float32), torch.tensor(y_train, dtype=torch.float32)), batch_size=64, shuffle=True)
model.train()
for _ in range(30):
    for bx, by in loader:
        bx, by = bx.to(device), by.to(device)
        optimizer.zero_grad()
        criterion(model(bx), by).backward()
        optimizer.step()

model.eval()
t0 = time.perf_counter()
with torch.no_grad():
    probs = torch.sigmoid(model(torch.tensor(X_te_s, dtype=torch.float32, device=device))).cpu().numpy()
ms = ((time.perf_counter() - t0) / len(X_test)) * 1000

log_and_save("06_PyTorch_ResNetMLP", y_test, probs, ms, {"state_dict": model.state_dict(), "scaler": scaler, "features": cols}, "resnet_mlp.pkl")