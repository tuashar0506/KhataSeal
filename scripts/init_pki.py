"""Explicit, non-destructive coursework PKI initialization."""
import os
from pathlib import Path

from khata.pki import initialize_pki

state = Path(os.environ.get("KHATA_STATE_DIR", "state/ca")).resolve()
root_key = Path(os.environ.get("KHATA_ROOT_KEY_PATH", "secrets/offline-root.key")).resolve()
password = os.environ.get("KHATA_CA_PASSWORD", "").encode()
if len(password) < 12:
    raise SystemExit("Set KHATA_CA_PASSWORD to a unique random password (>=12 bytes).")
if state.exists() and any(state.iterdir()):
    raise SystemExit("Refusing to initialize non-empty CA state; preserve existing keys.")
state.mkdir(parents=True, exist_ok=True)
root_key.parent.mkdir(parents=True, exist_ok=True)
os.chmod(state, 0o700)
os.chmod(root_key.parent, 0o700)
initialize_pki(state, root_key, password)
print(f"CA initialized at {state}. Keep encrypted root key {root_key} offline.")
