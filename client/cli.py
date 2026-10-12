"""Command-line client.

    tbibe-vault login
    tbibe-vault send report.pdf --to alice@example.com
    tbibe-vault list
    tbibe-vault receive <file id> -o report.pdf
    tbibe-vault logout

Settings live in a home directory (`--home`, or $TBIBE_VAULT_HOME, or
`~/.tbibe-vault`): `config.json` (see `vault.Config.load`) and, after
`login`, the session token. The token is the only secret kept on disk; a
private key exists only in memory while `receive` runs.
"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from datetime import datetime
from pathlib import Path

from tbibe import hybrid

from . import keys, vault
from .login import LoginError, receive_token


def _home(args: argparse.Namespace) -> Path:
    return Path(args.home or os.environ.get("TBIBE_VAULT_HOME") or Path.home() / ".tbibe-vault")


def _load_config(home: Path) -> vault.Config:
    path = home / "config.json"
    if not path.exists():
        raise vault.VaultError(f"no config at {path}")
    return vault.Config.load(path)


def _save_token(home: Path, token: str) -> None:
    path = home / "token"
    path.unlink(missing_ok=True)
    # Created owner-only rather than chmod-ed afterwards.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(token)


def _load_token(home: Path) -> str:
    try:
        return (home / "token").read_text(encoding="ascii").strip()
    except FileNotFoundError:
        raise vault.NotSignedIn("not signed in") from None


def _login(args: argparse.Namespace, home: Path) -> None:
    # Looked up at call time so tests can stand in for the browser.
    token = receive_token(
        _load_config(home).auth_url, open_browser=webbrowser.open, timeout=args.timeout
    )
    _save_token(home, token)
    claims = vault.token_claims(token)
    until = datetime.fromtimestamp(claims.get("exp", 0)).strftime("%H:%M")
    print(f"signed in as {claims.get('sub', '?')} until {until}")


def _logout(args: argparse.Namespace, home: Path) -> None:
    (home / "token").unlink(missing_ok=True)
    print("signed out")


def _send(args: argparse.Namespace, home: Path) -> None:
    if "@" not in args.to:
        raise vault.VaultError(f"{args.to!r} is not an email address")
    info = vault.send(_load_config(home), _load_token(home), args.to, args.file.read_bytes())
    print(f"sent {args.file.name} to {args.to.strip().lower()}: {info['id']}")


def _list(args: argparse.Namespace, home: Path) -> None:
    files = vault.list_files(_load_config(home), _load_token(home))
    for info in files:
        uploaded = datetime.fromisoformat(info["uploaded_at"]).astimezone()
        print(f"{info['id']}  {info['size']:>10}  {uploaded:%Y-%m-%d %H:%M}")
    if not files:
        print("no files")


def _receive(args: argparse.Namespace, home: Path) -> None:
    output = args.output or Path(f"{args.file_id[:16]}.bin")
    if output.exists():
        raise vault.VaultError(f"{output} already exists")
    plaintext = vault.receive(_load_config(home), _load_token(home), args.file_id)
    with open(output, "xb") as f:
        f.write(plaintext)
    print(f"wrote {len(plaintext)} bytes to {output}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tbibe-vault", description="TB-IBE Vault client")
    parser.add_argument("--home", help="directory holding config.json and the session token")
    commands = parser.add_subparsers(dest="command", required=True)

    login = commands.add_parser("login", help="sign in with GitHub in the browser")
    login.add_argument("--timeout", type=float, default=180.0, help="seconds to wait")
    login.set_defaults(run=_login)

    commands.add_parser("logout", help="forget the session token").set_defaults(run=_logout)

    send = commands.add_parser("send", help="encrypt a file for an email and upload it")
    send.add_argument("file", type=Path)
    send.add_argument("--to", required=True, metavar="EMAIL")
    send.set_defaults(run=_send)

    commands.add_parser("list", help="list the files sent to you").set_defaults(run=_list)

    receive = commands.add_parser("receive", help="download a file sent to you and decrypt it")
    receive.add_argument("file_id")
    receive.add_argument("-o", "--output", type=Path, help="default: <start of id>.bin")
    receive.set_defaults(run=_receive)

    args = parser.parse_args(argv)
    try:
        args.run(args, _home(args))
    except vault.NotSignedIn as exc:
        print(f"error: {exc}; run `tbibe-vault login`", file=sys.stderr)
        return 1
    except (vault.VaultError, LoginError, keys.KeyRetrievalError, hybrid.DecryptionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
