# Build SmartShield as a Windows `.exe`

## 1. Install runtime + build tools

From the project root (`smartshield`):

```powershell
python -m pip install -r backend\requirements.txt
python -m pip install -r backend\requirements-build.txt
```

## 2. Build the executable

```powershell
cd backend
pyinstaller SmartShield.spec
```

Output: `backend\dist\SmartShield.exe`

## 3. Run

Double‑click `SmartShield.exe` or:

```powershell
.\dist\SmartShield.exe
```

The API listens at **http://127.0.0.1:8765** (same as `python main.py`).

Logs and the SQLite database are created **next to the `.exe`** in `logs\` and `data\`.

## One-liner (no spec file)

```powershell
cd backend
pyinstaller --onefile --console --name SmartShield --hidden-import psutil._psutil_windows main.py
```

---

### Antivirus note

Packaged `.exe` files are sometimes flagged by Windows Defender. If that happens, you may need to sign the binary or add an exception for your build folder.
