# Windows Desktop App — WiFi Sentinel AI

Secondary desktop client built with **Python 3.11** and **PySide6**, sharing the Cyber-Obsidian design system.

## Run Locally

```powershell
# From project root with .venv active
.\.venv\Scripts\python.exe windows-app/src/main.py
```

## Run UI Tests

```powershell
$env:QT_QPA_PLATFORM="offscreen"
.\.venv\Scripts\python.exe -m pytest windows-app/tests/test_ui_foundation.py -v
```
