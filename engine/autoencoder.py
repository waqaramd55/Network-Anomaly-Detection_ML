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
def reconstruction_error(model: nn.Module, X_std: np.ndarray, device: str = "cpu",
                         batch_size: int = 65536) -> np.ndarray:
    """Mean squared error between each flow and its reconstruction (one score per flow)."""
    model.eval()
    out = np.empty(len(X_std), dtype=np.float64)
    for start in range(0, len(X_std), batch_size):
        x = torch.from_numpy(X_std[start:start + batch_size]).to(device)
        out[start:start + len(x)] = ((model(x) - x) ** 2).mean(dim=1).cpu().numpy()
    return out
