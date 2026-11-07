"""Fly-inspired sparse expansion, top-k activation and associative memory.

This is an engineered Mushroom Body-inspired encoder, not a connectome
simulation or a language model. Only independently confirmed examples enter
normal memory. Request traffic cannot teach itself to become trusted.
"""
from __future__ import annotations

import hashlib
import heapq
import random
from collections import defaultdict

from .models import Operation


class FlyBrain:
    def __init__(self, input_dim: int = 256, cells: int = 2048,
                 top_k: int = 96, seed: int = 7321):
        self.input_dim = input_dim
        self.cells = cells
        self.top_k = top_k
        rng = random.Random(seed)
        self.projection = [tuple(rng.sample(range(input_dim), 8)) for _ in range(cells)]
        self.normal: dict[str, list[frozenset[int]]] = defaultdict(list)
        self.familiarity = [0] * cells
        self.examples = 0

    @staticmethod
    def features(op: Operation, size: int, denials: int = 0,
                 sequence: str = "start") -> dict[str, str]:
        return {
            "role": op.role, "action": op.action,
            "classification": op.classification,
            "destination": "trusted" if op.destination_trusted else op.destination,
            "encoding": op.encoding, "sequence": sequence,
            "size": "small" if size <= 128 else "medium" if size <= 1024 else "large",
            "denials": "none" if not denials else "some" if denials < 3 else "many",
            "tenant": "same" if op.tenant == op.resource_tenant else "other",
        }

    def encode(self, features: dict[str, str]) -> frozenset[int]:
        vector = [0.0] * self.input_dim
        for name, value in sorted(features.items()):
            digest = hashlib.blake2b(f"{name}={value}".encode(), digest_size=16).digest()
            for offset in range(0, 16, 4):
                vector[int.from_bytes(digest[offset:offset + 4], "little") % self.input_dim] += 1.0
        activations = [sum(vector[i] for i in inputs) for inputs in self.projection]
        return frozenset(heapq.nlargest(self.top_k, range(self.cells),
                                       key=lambda i: (activations[i], -i)))

    def learn_confirmed(self, features: dict[str, str], *, confirmed: bool = False):
        if not confirmed:
            raise ValueError("Independent confirmation is required before learning normality")
        signature = self.encode(features)
        key = f"{features['role']}:{features['action']}"
        if signature not in self.normal[key]:
            if len(self.normal[key]) >= 512:
                raise ValueError("Confirmed memory capacity reached; curate training data")
            self.normal[key].append(signature)
            for index in signature:
                self.familiarity[index] += 1
            self.examples += 1

    def assess(self, features: dict[str, str]) -> tuple[float, list[int]]:
        signature = self.encode(features)
        examples = self.normal.get(f"{features['role']}:{features['action']}", [])
        similarity = max((len(signature & other) / self.top_k for other in examples), default=0.0)
        return round(1.0 - similarity, 5), sorted(signature)

    def seed_verified_lab(self):
        """Declared normal fixtures, separate from incoming traffic and evaluation."""
        for role in ("guest", "analyst", "operator"):
            for action in ("read", "export"):
                for label in ("public", "internal", "restricted"):
                    if role == "guest" and label != "public":
                        continue
                    if role == "analyst" and label == "restricted":
                        continue
                    destinations = ("client",) if action == "read" else ("trusted",)
                    if label == "public" and action == "export":
                        destinations += ("external",)
                    for destination in destinations:
                        for size in ("small", "medium"):
                            for sequence in ("start", "read", "export"):
                                self.learn_confirmed({
                                    "role": role, "action": action,
                                    "classification": label, "destination": destination,
                                    "encoding": "raw", "sequence": sequence,
                                    "size": size, "denials": "none", "tenant": "same",
                                }, confirmed=True)

    def summary(self) -> dict:
        return {"input_dimensions": self.input_dim, "kenyon_cells": self.cells,
                "active_per_event": self.top_k, "confirmed_patterns": self.examples,
                "online_auto_learning": False, "familiarity": self.familiarity}
