"""Generate development key material for the compose stack.

    python deploy/compose/setup.py
    python deploy/compose/setup.py --github-client-id ID \
        --github-client-secret-file PATH

Writes the key material (see `deploy/keymaterial.py`) into
`deploy/compose/secrets/`, the values compose substitutes into
`deploy/compose/.env`, and a home for the `tbibe-vault` command line in
`deploy/compose/client/`, all git-ignored. Point the command line at it
instead of your own home directory:

    tbibe-vault --home deploy/compose/client login

Without the GitHub options the stack signs users in through a simulated
OAuth provider (`fake_github.py`) that accepts anyone as anyone, which is
what the smoke test and CI use. With them it uses the given GitHub OAuth
App, whose callback URL must be https://localhost:8443/auth/callback.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import keymaterial  # noqa: E402

SECRETS = HERE / "secrets"
CLIENT = HERE / "client"
BASE = "https://localhost:8443"
CALLBACK_URL = f"{BASE}/auth/callback"


def main() -> None:
    args = keymaterial.parse_args(__doc__.splitlines()[0], CALLBACK_URL)
    try:
        settings = keymaterial.generate(
            SECRETS, args.github_client_id, args.github_client_secret_file
        )
    except FileExistsError as exc:
        sys.exit(str(exc))
    if keymaterial.uses_fake_oauth(settings):
        settings["COMPOSE_PROFILES"] = "fake-github"
    (HERE / ".env").write_text("".join(f"{k}={v}\n" for k, v in settings.items()), "ascii")
    keymaterial.report(SECRETS, settings, CALLBACK_URL)
    keymaterial.write_client_config(SECRETS, CLIENT, BASE)
    print(f"command line: tbibe-vault --home {CLIENT}")


if __name__ == "__main__":
    main()
