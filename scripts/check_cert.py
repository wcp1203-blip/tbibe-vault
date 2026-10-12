"""Manual end-to-end check of a running identity service.

Logs in through the CLI flow (/login?cli_port=N), calls POST /cert with the
session token, and checks every returned tag the way a key authority and a
client would:

    sigma_i  is the ICA's signature over u_i
    u_i      equals H(ID) + td_i * G1 for the logged-in email

The session token is never printed.

    python scripts/check_cert.py --ica-key-file secrets/ica.key \
        --session-key-file secrets/session.key
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from client.login import LoginError, receive_token  # noqa: E402
from services import session  # noqa: E402
from services.auth.app import load_signing_key  # noqa: E402
from tbibe import primitives as pr  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--auth-url", default="http://localhost:8002")
    parser.add_argument("--ica-key-file", required=True)
    parser.add_argument("--session-key-file", required=True)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()

    auth_url = args.auth_url.rstrip("/")
    vk_ica = load_signing_key(args.ica_key_file).public_key()
    vk_session = load_signing_key(args.session_key_file).public_key()

    try:
        token = receive_token(auth_url, timeout=args.timeout)
    except LoginError as exc:
        sys.exit(f"FAIL  {exc}")
    email = session.verify(vk_session, token)
    if email is None:
        sys.exit("FAIL  session token 的簽章無效或已過期")
    print(f"ok    session token 有效，身分 = {email}")

    reply = httpx.post(f"{auth_url}/cert", headers={"Authorization": f"Bearer {token}"})
    if reply.status_code != 200:
        sys.exit(f"FAIL  POST /cert 回 {reply.status_code}: {reply.text}")
    body = reply.json()
    if body["identity"] != email:
        sys.exit(f"FAIL  /cert 的 identity 是 {body['identity']}，和 token 不一致")
    print(f"ok    POST /cert 回 200，共 {len(body['tags'])} 個標籤")

    u_id = pr.hash_to_G1(email.encode())
    failed = False
    for index, tag in sorted(body["tags"].items(), key=lambda item: int(item[0])):
        u_bytes = bytes.fromhex(tag["u"])
        signed = pr.ed25519_verify(vk_ica, u_bytes, bytes.fromhex(tag["sigma"]))
        td = pr.deserialize_Zp(bytes.fromhex(tag["td"]))
        blinded = pr.eq_G1(
            pr.deserialize_G1(u_bytes), pr.add_G1(u_id, pr.scalar_mult_G1(pr.G1, td))
        )
        failed |= not (signed and blinded)
        print(
            f"{'ok  ' if signed and blinded else 'FAIL'}  機構 {index}："
            f"ICA 簽章{'正確' if signed else '錯誤'}，"
            f"u_i = H(ID) + td_i·G1 {'成立' if blinded else '不成立'}"
        )

    no_token = httpx.post(f"{auth_url}/cert")
    rejected = no_token.status_code == 401
    failed |= not rejected
    print(f"{'ok  ' if rejected else 'FAIL'}  不帶 token 的 /cert 回 {no_token.status_code}")

    if failed:
        sys.exit("FAIL  有檢查沒過")
    print("全部通過")


if __name__ == "__main__":
    main()
