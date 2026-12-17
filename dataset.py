import numpy as np
import pandas as pd

def make_dataset(n=5000, seed=42):
    rng = np.random.default_rng(seed)
    labels = rng.choice(["Normal", "Botnet", "DDoS", "Scan"], size=n,
                        p=[0.55, 0.15, 0.20, 0.10])
    rows = []
    for label in labels:
        if label == "Normal":
            duration, src, dst, packets, syn, port, unique, rate = (
                rng.uniform(0.1, 30), rng.uniform(100, 12000),
                rng.uniform(100, 15000), rng.integers(1, 80),
                rng.integers(0, 8), rng.choice([80, 443, 53, 22]),
                rng.integers(1, 6), rng.uniform(0.1, 25))
        elif label == "Botnet":
            duration, src, dst, packets, syn, port, unique, rate = (
                rng.uniform(1, 90), rng.uniform(1000, 80000),
                rng.uniform(100, 5000), rng.integers(20, 500),
                rng.integers(5, 70), rng.choice([4444, 6667, 8080, 443]),
                rng.integers(2, 18), rng.uniform(15, 150))
        elif label == "DDoS":
            duration, src, dst, packets, syn, port, unique, rate = (
                rng.uniform(0.01, 3), rng.uniform(100, 10000),
                rng.uniform(1000, 100000), rng.integers(200, 5000),
                rng.integers(80, 1200), rng.choice([80, 443, 53]),
                rng.integers(10, 200), rng.uniform(100, 1500))
        else:
            duration, src, dst, packets, syn, port, unique, rate = (
                rng.uniform(0.01, 5), rng.uniform(100, 3000),
                rng.uniform(100, 5000), rng.integers(1, 40),
                rng.integers(0, 15), rng.integers(1, 65535),
                rng.integers(15, 150), rng.uniform(5, 100))
        protocol = rng.choice(["TCP", "UDP", "ICMP"], p=[0.7, 0.25, 0.05])
        rows.append([duration, protocol, src, dst, packets, syn, port, unique, rate, label])
    return pd.DataFrame(rows, columns=[
        "duration", "protocol", "src_bytes", "dst_bytes", "packets",
        "syn_count", "dst_port", "unique_dst", "flow_rate", "label"])
