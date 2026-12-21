"""python -m sil_explorer init | serve [--host H --port P] | token"""
import argparse
import os
import secrets

from . import store


def main():
    p = argparse.ArgumentParser(description="SIL Explorer research service")
    p.add_argument("command", choices=["init", "serve"])
    p.add_argument("--host", default=os.environ.get("SIL_EXPLORER_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")))
    a = p.parse_args()
    os.umask(0o077)
    root = store.init(store.default_root())
    token = root / "owner-token.txt"
    if not os.environ.get("SIL_EXPLORER_TOKEN") and not token.exists():
        fd = os.open(token, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(secrets.token_urlsafe(32) + "\n")
    if a.command == "init":
        print("Private storage ready. The access key is in owner-token.txt in the data directory; it is not printed.")
        return
    from .service import serve
    serve(a.host, a.port, root)


if __name__ == "__main__":
    main()
