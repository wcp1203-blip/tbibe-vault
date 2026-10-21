"""Generate development key material for the kind cluster.

    python deploy/k8s/setup.py
    python deploy/k8s/setup.py --github-client-id ID \
        --github-client-secret-file PATH

Writes the key material (see `deploy/keymaterial.py`) and `settings.json`
into `deploy/k8s/secrets/`, which is git-ignored. Nothing is sent to the
cluster here: `cluster.py up` turns these files into Secrets and ConfigMaps,
so a recreated cluster gets the same keys.

Without the GitHub options the cluster signs users in through a simulated
OAuth provider that accepts anyone as anyone, which is what the smoke test
and CI use. With them it uses the given GitHub OAuth App, whose callback URL
must be https://localhost:8443/auth/callback.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import keymaterial  # noqa: E402

SECRETS = HERE / "secrets"
SETTINGS = SECRETS / "settings.json"
CALLBACK_URL = "https://localhost:8443/auth/callback"


def main() -> None:
    args = keymaterial.parse_args(__doc__.splitlines()[0], CALLBACK_URL)
    try:
        settings = keymaterial.generate(
            SECRETS, args.github_client_id, args.github_client_secret_file
        )
    except FileExistsError as exc:
        sys.exit(str(exc))
    SETTINGS.write_text(json.dumps(settings, indent=2) + "\n", "ascii")
    keymaterial.report(SECRETS, settings, CALLBACK_URL)


if __name__ == "__main__":
    main()
