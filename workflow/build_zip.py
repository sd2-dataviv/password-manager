"""Build the WorkflowHub upload: dist/password-manager-workflow.zip

    python workflow/build_zip.py

Packs every git-tracked file the image needs, swaps in workflow/node.yaml and
workflow/docker-compose.yml at the zip root (with the database password filled in),
and adds a .env holding PM_SECRET_KEY and PM_ADMIN_EMAILS.
The secrets are generated once into workflow/.env (gitignored) and reused on
every rebuild: Postgres keeps its first password on the volume, so new ones
would lock the app out of its own database.

Admins (who can open every vault and manage machines) are listed in workflow/.env:

    PM_ADMIN_EMAILS=alice@example.com,bob@example.com
"""

import secrets
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "workflow"
ENV_FILE = HERE / ".env"
OUT = ROOT / "dist" / "password-manager-workflow.zip"

# Dev/self-hosting files the platform doesn't use (it supplies HTTPS and its own compose).
EXCLUDE_PREFIXES = (".github/", "deploy/", "workflow/", "backend/tests/")
EXCLUDE_FILES = {
    "docker-compose.yml",
    "docker-compose.prod.yml",
    ".env.production.example",
    ".gitattributes",
    ".gitignore",
    "backend/.env.example",
    "backend/requirements-dev.txt",
}


def ensure_env() -> str:
    if not ENV_FILE.exists():
        db_password = secrets.token_hex(24)
        ENV_FILE.write_text(
            "# Secrets for the WorkflowHub deployment. Generated once; keep them stable.\n"
            f"POSTGRES_PASSWORD={db_password}\n"
            f"PM_SECRET_KEY={secrets.token_hex(32)}\n"
            f"PM_DATABASE_URL=postgresql+psycopg://vault:{db_password}@db:5432/vault\n"
            "# WorkflowHub emails of the admins, comma-separated.\n"
            "PM_ADMIN_EMAILS=\n",
            encoding="utf-8",
            newline="\n",
        )
        print(f"Generated new secrets in {ENV_FILE.relative_to(ROOT)}")
    return ENV_FILE.read_text(encoding="utf-8")


def tracked_files() -> list[str]:
    # Tracked files plus new, not-yet-added ones; anything .gitignore'd (secrets, builds) stays out.
    cmd = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    out = subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True).stdout
    names = [n for n in out.decode().split("\0") if n]
    return [
        n for n in names
        if n not in EXCLUDE_FILES and not n.startswith(EXCLUDE_PREFIXES) and (ROOT / n).is_file()
    ]


def read_env(text: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
    return {k.strip(): v.strip() for k, v in pairs}


def main() -> int:
    env = read_env(ensure_env())
    # Databases don't get env_file on the platform, so the password goes inline in the compose file.
    compose = (HERE / "docker-compose.yml").read_text(encoding="utf-8")
    compose = compose.replace("__DB_PASSWORD__", env["POSTGRES_PASSWORD"])
    # The app needs the secret key and the admin list from .env; the DB URL is set in the compose file.
    admins = env.get("PM_ADMIN_EMAILS", "")
    if not admins:
        print(f"Warning: no PM_ADMIN_EMAILS in {ENV_FILE.relative_to(ROOT)}; nobody will be an admin.")
    env_text = (
        "# Secrets for the WorkflowHub deployment.\n"
        f"PM_SECRET_KEY={env['PM_SECRET_KEY']}\n"
        f"PM_ADMIN_EMAILS={admins}\n"
    )
    OUT.parent.mkdir(exist_ok=True)
    files = tracked_files()
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in files:
            data = (ROOT / name).read_bytes()
            if name.endswith((".sh", "Dockerfile")):
                data = data.replace(b"\r\n", b"\n")  # must run on Linux
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = (0o755 if name.endswith(".sh") else 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
        zf.write(HERE / "node.yaml", "node.yaml")
        zf.writestr("docker-compose.yml", compose)
        zf.writestr(".env", env_text)
    print(f"Wrote {OUT.relative_to(ROOT)} ({len(files) + 3} files, {OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
