"""Deterministic synthetic Wi-Fi telemetry dataset generator (zero real credentials)."""

from __future__ import annotations

import csv
import random
from pathlib import Path

FEATURE_COLUMNS = [
    "protocol_code",
    "cipher_ccmp",
    "cipher_tkip",
    "cipher_none",
    "band_ghz",
    "channel",
    "signal_dbm",
    "is_hidden",
    "wps_advertised",
    "pmf_enabled",
    "beacon_interval_ms",
]


def _score_to_label(score: int) -> str:
    if score >= 80:
        return "Low"
    if score >= 55:
        return "Medium"
    if score >= 30:
        return "High"
    return "Critical"


def generate_synthetic_rows(n_samples: int = 2400, seed: int = 42) -> list[dict[str, object]]:
    """Generate documented synthetic Wi-Fi configuration telemetry rows."""
    rng = random.Random(seed)
    rows: list[dict[str, object]] = []
    protocols = [4, 3, 2, 1, 0]
    weights = [26, 34, 14, 12, 14]

    for idx in range(n_samples):
        proto = rng.choices(protocols, weights=weights, k=1)[0]
        if proto >= 3:
            band = rng.choices([2.4, 5.0, 6.0], weights=[45, 45, 10], k=1)[0]
        else:
            band = rng.choices([2.4, 5.0], weights=[85, 15], k=1)[0]

        if band == 2.4:
            channel = rng.choice([1, 6, 11])
        elif band == 5.0:
            channel = rng.choice([36, 40, 44, 48, 149, 153, 157])
        else:
            channel = rng.choice([1, 5, 37, 69])

        signal_dbm = rng.randint(-88, -35)
        is_hidden = int(rng.random() < 0.12)

        if proto == 4:
            ccmp, tkip, none = 1, 0, 0
            pmf = 1 if rng.random() < 0.94 else 0
            wps = 1 if rng.random() < 0.05 else 0
            base = 94
        elif proto == 3:
            tkip = 1 if rng.random() < 0.25 else 0
            ccmp, none = 1, 0
            pmf = 1 if rng.random() < 0.45 else 0
            wps = 1 if rng.random() < 0.30 else 0
            base = 83 - (20 if tkip else 0)
        elif proto == 2:
            ccmp, tkip, none = 0, 1, 0
            pmf, wps = 0, int(rng.random() < 0.45)
            base = 42
        elif proto == 1:
            ccmp, tkip, none, pmf, wps = 0, 0, 0, 0, 0
            base = 17
        else:
            ccmp, tkip, none, pmf, wps = 0, 0, 1, 0, 0
            base = 11

        is_anomaly = int(rng.random() < 0.08)
        if is_anomaly:
            beacon_interval = rng.choice([25, 35, 290, 380])
            if proto >= 3:
                pmf = 0
                wps = 1
        else:
            beacon_interval = rng.choice([100, 100, 100, 102, 98])

        noise = rng.randint(-3, 3)
        score = base + (3 if pmf else 0) - (6 if wps else 0) - (3 if is_hidden else 0) - (8 if is_anomaly else 0)
        if band == 2.4:
            score -= 2
        if signal_dbm < -82:
            score -= 3
        score = max(0, min(100, score + noise))

        rows.append(
            {
                "network_id": f"SYNTH-{idx:04d}",
                "protocol_code": proto,
                "cipher_ccmp": ccmp,
                "cipher_tkip": tkip,
                "cipher_none": none,
                "band_ghz": band,
                "channel": channel,
                "signal_dbm": signal_dbm,
                "is_hidden": is_hidden,
                "wps_advertised": wps,
                "pmf_enabled": pmf,
                "beacon_interval_ms": beacon_interval,
                "security_score": score,
                "risk_label": _score_to_label(score),
                "is_anomaly": is_anomaly,
            }
        )
    return rows


def write_synthetic_csv(out_path: Path | None = None, n_samples: int = 2400, seed: int = 42) -> Path:
    target = out_path or (Path(__file__).resolve().parent / "synthetic_wifi_telemetry.csv")
    rows = generate_synthetic_rows(n_samples=n_samples, seed=seed)
    fieldnames = list(rows[0].keys())
    with target.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return target


if __name__ == "__main__":
    csv_file = write_synthetic_csv()
    print(f"Generated synthetic dataset -> {csv_file}")
