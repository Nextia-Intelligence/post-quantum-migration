"""The `harbor` command. Run `harbor --help`."""

from __future__ import annotations

import argparse
import json
import signal
import socket
import sys
import time
from pathlib import Path

from . import backups, crypto_policy, pki, releases, rotation, services, state_dir, tls, tokens, webhooks
from .data import PARTNERS, USERS


def cmd_setup(args):
    p = pki.setup(force=args.force)
    print(f"Test PKI and keys in {p.root}")
    for path in sorted(p.root.rglob("*")):
        if path.is_file() and path.parent.name in ("pki", "keys"):
            print(f"  {path.relative_to(p.root)}")


def cmd_serve(args):
    pki.setup()
    api, payments = services.start(args.port, args.payments_port)
    print(f"payments service (mTLS)  https://{pki.PAYMENTS_HOST}:{payments.server_address[1]}  (127.0.0.1)")
    print(f"public API               https://{pki.API_HOST}:{api.server_address[1]}  (all interfaces)")
    print("Ctrl+C to stop. SIGHUP reloads the certificates and the rollout flag (kill -HUP <pid>).", flush=True)
    signal.signal(signal.SIGHUP, lambda *_: (services.reload_api(api), services.reload_payments(payments)))
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("stopped")


def cmd_token(args):
    if args.action == "issue":
        print(tokens.issue(args.user, USERS[args.user]["role"]))
    else:
        try:
            print(json.dumps(tokens.verify(args.token), indent=2))
        except tokens.TokenError as exc:
            print(f"token rejected: {exc}", file=sys.stderr)
            sys.exit(1)


def cmd_invoice(args):
    """Act as a customer's client: get a token, call the public API over TLS."""
    token = tokens.issue(args.user, USERS[args.user]["role"])
    ctx = tls.api_client()
    raw = socket.create_connection((args.host, args.port), timeout=5)
    with ctx.wrap_socket(raw, server_hostname=pki.API_HOST) as tls_sock:
        request = (f"GET /invoices/{args.invoice} HTTP/1.1\r\nHost: {pki.API_HOST}\r\n"
                   f"Authorization: Bearer {token}\r\nConnection: close\r\n\r\n")
        tls_sock.sendall(request.encode())
        response = b""
        while chunk := tls_sock.recv(65536):
            response += chunk
        print(f"TLS: {tls.describe(tls_sock)}, server certificate for {pki.API_HOST}", file=sys.stderr)
    head, _, body = response.partition(b"\r\n\r\n")
    print(head.split(b"\r\n")[0].decode(), file=sys.stderr)
    print(body.decode(), end="")


def cmd_release(args):
    if args.action == "build":
        path = releases.build()
        print(f"{path}  sha256={releases.sha256(path)}")
    elif args.action == "sign":
        path = Path(args.file) if args.file else releases.build()
        sig = releases.sign(path)
        print(f"signed {path.name} -> {sig.name} ({sig.stat().st_size} bytes, {releases.RELEASE_ALG})")
        legacy = releases.signature_paths(path)[1]
        if releases.SIGN_LEGACY_RSA:
            print(f"signed {path.name} -> {legacy.name} ({legacy.stat().st_size} bytes, {crypto_policy.LEGACY_RELEASE_ALGS[crypto_policy.POLICY['releases']['legacy_sign']]}, legacy)")
    else:
        path = Path(args.file) if args.file else releases.build()
        ok = releases.verify(path, allow_legacy=args.allow_legacy)
        print(f"{path.name}: {'signature OK' if ok else 'BAD SIGNATURE'}")
        sys.exit(0 if ok else 1)


def cmd_backup(args):
    if args.action == "create":
        path = backups.create()
        envelope = json.loads(path.read_text())
        print(f"{path}")
        print(f"  {envelope['header']['cipher']}, data key wrapped with {envelope['header']['key_wrap']}")
    elif not args.file:
        sys.exit(f"harbor backup {args.action}: give the backup file")
    else:
        try:
            records = backups.restore(Path(args.file))
        except ValueError as exc:
            print(f"restore refused: {exc}", file=sys.stderr)
            sys.exit(1)
        fmt = json.loads(Path(args.file).read_text())["header"]["format"]
        print(f"restored {len(records['invoices'])} invoices and {len(records['payments'])} payments from {args.file} ({fmt})")


def cmd_policy(args):
    path = Path(crypto_policy.POLICY["_file"])
    print(f"Cryptographic choices from {path.relative_to(crypto_policy.REPO_ROOT) if path.is_relative_to(crypto_policy.REPO_ROOT) else path}")
    for setting, value in crypto_policy.summary():
        print(f"  {setting:<24} {value}")


def cmd_keys(args):
    try:
        if args.action == "rotate" and args.what == "tokens":
            old, new = rotation.rotate_token_key()
            print(f"token key rotated: new tokens use kid {new}")
            print(f"  previous kid {old} still verifies until you retire it")
        elif args.action == "retire" and args.what == "tokens":
            print(f"retired token key {rotation.retire_token_key(force=args.force)}")
        elif args.action == "rotate" and args.what == "api-cert":
            old, new = rotation.rotate_api_cert()
            print(f"API certificate rotated: serial {old}… -> {new}…")
            print("  a running server picks it up on SIGHUP (kill -HUP <pid>)")
        elif args.action == "publish" and args.what == "internal-ca":
            bundle = rotation.publish_internal_ca()
            print(f"internal trust bundle now has {len(bundle)} CAs:")
            for ca in bundle:
                print(f"  {ca}")
            print("  the payments service trusts both after SIGHUP; the API's client side at its next call")
        elif args.action == "rotate" and args.what in rotation.INTERNAL_CERTS:
            old, new = rotation.rotate_internal_cert(args.what)
            print(f"{args.what} rotated: {old} -> {new}")
            print("  the old pair stays as *.previous until you retire the old CA")
        elif args.action == "retire" and args.what == "internal-ca":
            for ca in rotation.retire_internal_ca():
                print(f"retired from the internal trust bundle: {ca}")
        else:
            sys.exit(f"harbor keys {args.action} {args.what}: not supported")
    except rotation.RotationError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        sys.exit(1)


def cmd_webhook(args):
    secret = webhooks.secret_for(args.partner)
    if args.action == "sign":
        body = webhooks.event(args.invoice)
        print(f"POST {PARTNERS[args.partner]['url']}")
        print(f"{webhooks.HEADER}: {webhooks.sign(body, secret)}")
        print(body.decode())
    else:
        try:
            webhooks.verify(args.body.encode(), args.header, secret)
            print("webhook signature OK")
        except webhooks.WebhookError as exc:
            print(f"webhook rejected: {exc}")
            sys.exit(1)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="harbor", description="Harbor Ledger, the invoicing service of the course.")
    sub = parser.add_subparsers(required=True)

    s = sub.add_parser("setup", help="create the test PKI and keys in state/")
    s.add_argument("--force", action="store_true", help="replace existing keys")
    s.set_defaults(func=cmd_setup)

    s = sub.add_parser("serve", help="run the public API and the payments service")
    s.add_argument("--port", type=int, default=services.API_PORT)
    s.add_argument("--payments-port", type=int, default=services.PAYMENTS_PORT)
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("policy", help="print the cryptographic choices (config/crypto-policy.toml)")
    s.set_defaults(func=cmd_policy)

    s = sub.add_parser("keys", help="rotate keys and certificates without downtime: publish, rotate (switch), retire")
    s.add_argument("action", choices=["publish", "rotate", "retire"])
    s.add_argument("what", choices=["tokens", "api-cert", "internal-ca", "payments-cert", "api-client-cert"])
    s.add_argument("--force", action="store_true", help="retire: do not wait for the overlap window")
    s.set_defaults(func=cmd_keys)

    s = sub.add_parser("token", help=f"issue or verify a session token (JWT, {tokens.JWT_ALG}; accepted: {', '.join(tokens.ACCEPTED_ALGS)})")
    s.add_argument("action", choices=["issue", "verify"])
    s.add_argument("token", nargs="?")
    s.add_argument("--user", default="ana.costa@harborledger.example", choices=sorted(USERS))
    s.set_defaults(func=cmd_token)

    s = sub.add_parser("invoice", help="fetch an invoice from the running API")
    s.add_argument("invoice", nargs="?", default="INV-2041")
    s.add_argument("--user", default="ana.costa@harborledger.example", choices=sorted(USERS))
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=services.API_PORT)
    s.set_defaults(func=cmd_invoice)

    s = sub.add_parser("release", help=f"build, sign or verify a release file ({releases.RELEASE_ALG}, plus a legacy signature if the policy says so)")
    s.add_argument("action", choices=["build", "sign", "verify"])
    s.add_argument("file", nargs="?")
    s.add_argument("--allow-legacy", action="store_true", help="verify: accept the RSA signature if there is no ML-DSA one")
    s.set_defaults(func=cmd_release)

    s = sub.add_parser("backup", help="create or restore an encrypted backup (AES-256-GCM + ML-KEM-768)")
    s.add_argument("action", choices=["create", "restore"])
    s.add_argument("file", nargs="?")
    s.set_defaults(func=cmd_backup)

    s = sub.add_parser("webhook", help="sign or verify a partner webhook (HMAC-SHA256)")
    s.add_argument("action", choices=["sign", "verify"])
    s.add_argument("--partner", default="tidewater")
    s.add_argument("--invoice", default="INV-2041")
    s.add_argument("--body")
    s.add_argument("--header")
    s.set_defaults(func=cmd_webhook)

    args = parser.parse_args(argv)
    if args.func not in (cmd_setup, cmd_serve, cmd_policy) and not pki.paths().api_server_cert.exists():
        print(f"No keys in {state_dir()}. Run `harbor setup` first.", file=sys.stderr)
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
