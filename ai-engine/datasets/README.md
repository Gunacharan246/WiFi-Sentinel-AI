# Synthetic Wi-Fi Telemetry Dataset — Documentation

## Purpose
This dataset is **100% synthetically generated** for training and evaluating the WiFi Sentinel AI configuration risk classifier, score estimator, and anomaly detector.

## Ethical & Privacy Guarantees
- Contains **zero** real user Wi-Fi SSIDs, BSSIDs, passwords, passphrases, or captured network traffic.
- All records represent simulated observable beacon/configuration profiles.

## Feature Dictionary

| Column | Type | Description |
|---|---|---|
| `protocol_code` | int | `4`=WPA3, `3`=WPA2, `2`=WPA, `1`=WEP, `0`=Open |
| `cipher_ccmp` | int | `1` if AES-CCMP/GCMP is enabled, else `0` |
| `cipher_tkip` | int | `1` if deprecated TKIP is enabled, else `0` |
| `cipher_none` | int | `1` if unencrypted, else `0` |
| `band_ghz` | float | Operating band (`2.4`, `5.0`, `6.0`) |
| `channel` | int | 802.11 channel number |
| `signal_dbm` | int | Simulated RSSI (`-95` to `-30` dBm) |
| `is_hidden` | int | `1` if SSID broadcast is hidden |
| `wps_advertised` | int | `1` if WPS IE is advertised |
| `pmf_enabled` | int | `1` if Protected Management Frames (802.11w) enabled |
| `beacon_interval_ms` | int | Simulated AP beacon interval (`20`–`400` ms; nominal `100`) |
| `security_score` | int | Synthetic target score (`0`–`100`) |
| `risk_label` | str | Target class: `Low`, `Medium`, `High`, `Critical` |
| `is_anomaly` | int | `1` for synthetic anomalous configuration/beacon profiles |
