"""
Autoencoder for unsupervised anomaly detection.

Idea: train a neural network to COPY its input to its output through a narrow "bottleneck".
It is trained on NORMAL (benign) traffic only, so it learns to compress and rebuild normal
flows well. A flow that does not look like normal traffic is rebuilt badly. That error
(the "reconstruction error") is the anomaly score: high error = unusual traffic.

Because it never sees attack labels, it can flag attacks of a type it has never seen
(zero-day attacks), which the supervised XGBoost classifier cannot do.

This module is shared by the training notebook and the live detection engine, so both
use exactly the same network and the same preprocessing.
"""
from __future__ import annotations

import numpy as np
import torch
from torch import nn


class FlowAutoencoder(nn.Module):
    """40 -> 32 -> 16 -> 8 (bottleneck) -> 16 -> 32 -> 40"""

    def __init__(self, n_features: int = 40, hidden: tuple[int, ...] = (32, 16), bottleneck: int = 8):
        super().__init__()
        dims = [n_features, *hidden, bottleneck]
        self.encoder = self._stack(dims)
        self.decoder = self._stack(dims[::-1])
        self.config = {"n_features": n_features, "hidden": list(hidden), "bottleneck": bottleneck}

    @staticmethod
    def _stack(dims: list[int]) -> nn.Sequential:
        layers: list[nn.Module] = []
        for i, (a, b) in enumerate(zip(dims[:-1], dims[1:])):
            layers.append(nn.Linear(a, b))
            if i < len(dims) - 2:          # no activation on the last layer: outputs can be any real number
                layers.append(nn.ReLU())
        return nn.Sequential(*layers)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class Standardiser:
    """log(1 + x + 1) to tame huge ranges, then scale each feature to mean 0, std 1.

    The +1 shift handles Init_Win_bytes = -1. Fitted on BENIGN TRAINING data only.
    """

    def __init__(self, mean: np.ndarray | None = None, std: np.ndarray | None = None):
        self.mean, self.std = mean, std

    @staticmethod
    def _log(X) -> np.ndarray:
        return np.log1p(np.asarray(X, dtype=np.float64) + 1.0)

    def fit(self, X) -> "Standardiser":
        L = self._log(X)
        self.mean = L.mean(axis=0)
        self.std = np.maximum(L.std(axis=0), 1e-6)   # avoid division by zero for near-constant features
        return self

    def transform(self, X) -> np.ndarray:
        return ((self._log(X) - self.mean) / self.std).astype(np.float32)

    def to_dict(self) -> dict:
        return {"mean": self.mean.tolist(), "std": self.std.tolist()}

    @classmethod
    def from_dict(cls, d: dict) -> "Standardiser":
        return cls(np.array(d["mean"]), np.array(d["std"]))


@torch.no_grad()
def feature_errors(model: nn.Module, X_std: np.ndarray, device: str = "cpu",
                   batch_size: int = 65536) -> np.ndarray:
    """Squared reconstruction error of every feature of every flow, shape (n_flows, n_features).
    Used to explain an anomaly: the features the network could NOT rebuild are the unusual ones."""
    model.eval()
    out = np.empty(X_std.shape, dtype=np.float64)
    for start in range(0, len(X_std), batch_size):
        x = torch.from_numpy(np.ascontiguousarray(X_std[start:start + batch_size])).to(device)
        out[start:start + len(x)] = ((model(x) - x) ** 2).cpu().numpy()
    return out


def reconstruction_error(model: nn.Module, X_std: np.ndarray, device: str = "cpu",
                         batch_size: int = 65536) -> np.ndarray:
    """Mean squared error between each flow and its reconstruction (one anomaly score per flow)."""
    return feature_errors(model, X_std, device, batch_size).mean(axis=1)


def train_autoencoder(X_train: np.ndarray, X_val: np.ndarray, device: str = "cpu", *,
                      batch_size: int = 2048, max_epochs: int = 150, patience: int = 5,
                      lr: float = 1e-3, seed: int = 42, log=print):
    """Train on standardised BENIGN flows; early-stop on the benign validation loss.

    Same procedure as notebooks/04_autoencoder.ipynb: Adam, MSE loss, learning rate halved
    after 2 epochs without progress, stop after `patience` epochs without >0.1% improvement,
    keep the best weights. Returns (model, history, train_seconds).
    """
    import copy
    import time

    torch.manual_seed(seed)
    model = FlowAutoencoder(n_features=X_train.shape[1]).to(device)
    optimiser = torch.optim.Adam(model.parameters(), lr=lr)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimiser, mode="min", factor=0.5, patience=2)
    loss_fn = nn.MSELoss()
    X_t = torch.from_numpy(X_train).to(device)

    history, best_loss, best_state, bad_epochs = [], float("inf"), None, 0
    t0 = time.perf_counter()
    for epoch in range(1, max_epochs + 1):
        model.train()
        perm = torch.randperm(len(X_t), device=device)
        running = 0.0
        for i in range(0, len(X_t), batch_size):
            xb = X_t[perm[i:i + batch_size]]
            optimiser.zero_grad()
            loss = loss_fn(model(xb), xb)
            loss.backward()
            optimiser.step()
            running += loss.item() * len(xb)
        val_loss = float(reconstruction_error(model, X_val, device).mean())
        lr_now = optimiser.param_groups[0]["lr"]
        history.append({"epoch": epoch, "train_loss": running / len(X_t), "val_loss": val_loss, "lr": lr_now})
        log(f"epoch {epoch:3d}  lr {lr_now:.6f}  train loss {running / len(X_t):.5f}  benign-val loss {val_loss:.5f}")
        scheduler.step(val_loss)
        if val_loss < best_loss * (1 - 1e-3):
            best_loss, best_state, bad_epochs = val_loss, copy.deepcopy(model.state_dict()), 0
        else:
            bad_epochs += 1
            if bad_epochs >= patience:
                log(f"Early stopping: no improvement for {patience} epochs")
                break
    model.load_state_dict(best_state)
    return model, history, time.perf_counter() - t0
