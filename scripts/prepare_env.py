"""Create demo-only environment without overwriting existing configuration."""
import secrets
from pathlib import Path

path = Path(".env")
if path.exists():
    raise SystemExit("Refusing to overwrite .env.")
path.write_text(
    "POSTGRES_DB=khataseal\nPOSTGRES_USER=khataseal\n"
    f"POSTGRES_PASSWORD={secrets.token_hex(24)}\n"
    f"KHATA_CA_PASSWORD={secrets.token_hex(32)}\n"
    "KHATA_STATE_DIR=state/ca\n"
    "KHATA_ROOT_KEY_PATH=secrets/offline-root.key\n"
    "KHATA_SECURE_COOKIES=false\n"
    "KHATA_ORIGIN=http://127.0.0.1:5173\n"
    "DATABASE_URL=sqlite:///state/khata.db\n",
    encoding="utf-8",
)
path.chmod(0o600)
print("Created private .env for synthetic local development.")
