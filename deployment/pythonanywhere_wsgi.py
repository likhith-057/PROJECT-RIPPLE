"""Template for the PythonAnywhere WSGI configuration file.

Copy this file's contents into the WSGI file shown on the PythonAnywhere Web tab,
then replace YOUR_USERNAME and both secret placeholders before reloading the app.
"""
import os
import sys
from pathlib import Path

username = "YOUR_USERNAME"
project_dir = Path(f"/home/{username}/project-ripple")
data_dir = Path(f"/home/{username}/.local/share/project-ripple")

if username == "YOUR_USERNAME":
    raise RuntimeError("Replace YOUR_USERNAME in the Ripple WSGI configuration.")

os.environ.setdefault("RIPPLE_DATA_DIR", str(data_dir))
os.environ.setdefault("RIPPLE_DATABASE", str(data_dir / "ripple.sqlite3"))
os.environ.setdefault("RIPPLE_UPLOAD_DIR", str(data_dir / "uploads"))
os.environ.setdefault("RIPPLE_HTTPS", "1")
site_domain = f"{username.lower()}.pythonanywhere.com"
os.environ.setdefault("RIPPLE_WEBAUTHN_RP_ID", site_domain)
os.environ.setdefault("RIPPLE_WEBAUTHN_ORIGIN", f"https://{site_domain}")
os.environ.setdefault("RIPPLE_ADMIN_PASSWORD", "REPLACE_WITH_A_LONG_UNIQUE_ADMIN_PASSWORD")
os.environ.setdefault("RIPPLE_SECRET_KEY", "REPLACE_WITH_A_RANDOM_SECRET_AT_LEAST_32_CHARACTERS")

if os.environ["RIPPLE_ADMIN_PASSWORD"].startswith("REPLACE_") or os.environ["RIPPLE_SECRET_KEY"].startswith("REPLACE_"):
    raise RuntimeError("Set unique Ripple admin and session secrets in the WSGI configuration.")

if str(project_dir) not in sys.path:
    sys.path.insert(0, str(project_dir))

from app import app as application  # noqa: E402
