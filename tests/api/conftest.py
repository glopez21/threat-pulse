import sys
from pathlib import Path

siem_app_path = str(Path(__file__).resolve().parent.parent.parent / "backend" / "siem-app")
if siem_app_path not in sys.path:
    sys.path.insert(0, siem_app_path)
