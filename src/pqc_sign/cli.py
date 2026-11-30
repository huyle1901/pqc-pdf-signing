"""Command-line entry point: ``pqc-pdf <command> ...``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pypdf.errors import PyPdfError

from pqc_sign.algorithms import ALGORITHMS
from pqc_sign.oqs_loader import load_oqs

_COLORS = {
    "VALID": "\033[1;32m",
    "INVALID_SIGNATURE": "\033[1;31m",
    "UNTRUSTED_SIGNER": "\033[1;33m",
    "MODIFIED_AFTER_SIGNING": "\033[1;35m",
    "NOT_SIGNED": "\033[1;36m",
}
_RESET = "\033[0m"


class CliError(Exception):
    """A user-facing error: printed to stderr, exit code 1."""


def _color(status: str) -> str:
    if sys.stdout.isatty():
        return f"{_COLORS.get(status, '')}{status}{_RESET}"
    return status


def _human(n: int) -> str:
    """Exact bytes below 1 MB (matches FIPS tables); decimal megabytes above."""
    return f"{n:,} B" if n < 1_000_000 else f"{n / 1e6:,.1f} MB"


# --------------------------------------------------------------------------- commands


def _cmd_algorithms(_: argparse.Namespace) -> int:
    oqs = load_oqs()
    enabled = set(oqs.get_enabled_sig_mechanisms())
    header = f"{'Algorithm':<30} {'Family':<10} {'Level':>5} {'PK':>7} {'SK':>7} {'SIG':>7}  Status"
    print(header)
    print("-" * len(header))
    missing = 0
    for a in ALGORITHMS:
        level = "-" if a.nist_level is None else str(a.nist_level)
        pk = sk = sig = "-"
        status = "OK"
        if a.is_liboqs:
            if a.backend_id in enabled:
                with oqs.Signature(a.backend_id) as s:
                    d = s.details
                    pk, sk, sig = (
                        d["length_public_key"],
                        d["length_secret_key"],
                        d["length_signature"],
                    )
            else:
                status = "MISSING"
                missing += 1
        print(f"{a.name:<30} {a.family:<10} {level:>5} {pk:>7} {sk:>7} {sig:>7}  {status}")
    return 1 if missing else 0


def _cmd_sample_csv(args: argparse.Namespace) -> int:
    from pqc_sign.sample_data import write_sample_results

    for path in write_sample_results(Path(args.out), seed=args.seed):
        print(f"wrote {path}")
    print("NOTE: these CSVs are FAKE (run_id=SAMPLE-FAKE) — for chart/report layout only.")
    return 0


def _cmd_fixtures(args: argparse.Namespace) -> int:
    from pqc_sign import fixtures

    out = Path(args.out)
    if args.contract_only:
        paths = {"contract": fixtures.make_contract_pdf(out / fixtures.CONTRACT_FILE)}
    else:
        paths = fixtures.ensure_fixtures(out)
    for label, path in paths.items():
        print(f"{label:<15} {path}  ({_human(path.stat().st_size)})")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import UnifiedSigner, fingerprint, save_keypair, short_fingerprint

    with UnifiedSigner(args.alg) as s:
        kp = s.generate_keypair()
    pub, key = save_keypair(Path(args.out), kp)
    print(f"algorithm     {kp.algorithm}")
    print(f"public key    {pub}  ({_human(len(kp.public_key))})")
    print(f"secret key    {key}  ({_human(len(kp.secret_key))}, mode 600 — keep private)")
    print(f"fingerprint   {short_fingerprint(fingerprint(kp.algorithm, kp.public_key))}")
    return 0


def _cmd_sign(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import UnifiedSigner, load_keypair
    from pqc_sign.pdf_signer import sign_pdf
    from pqc_sign.pki import read_certificate_file

    kp = load_keypair(Path(args.key))
    cert = read_certificate_file(Path(args.cert)) if args.cert else None
    with UnifiedSigner(kp.algorithm) as s:
        s.load_keypair(kp)
        res = sign_pdf(
            Path(args.input), Path(args.out), s, encoding=args.encoding, certificate=cert
        )
    added = res.signed_bytes - res.original_bytes
    print(f"signed        {res.output}")
    print(f"algorithm     {kp.algorithm}  (encoding: {args.encoding})")
    if cert is not None:
        print(f"certificate   embedded ({args.cert})")
    raw, enc = _human(res.signature_bytes), _human(res.encoded_signature_bytes)
    print(f"signature     {raw} raw, {enc} encoded")
    print(
        f"file size     {_human(res.original_bytes)} -> {_human(res.signed_bytes)}"
        f"  (+{_human(added)}, +{100 * added / res.original_bytes:.1f}%)"
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import short_fingerprint
    from pqc_sign.pdf_signer import load_trusted_keys, verify_pdf

    if not args.trusted_key and not args.trust_store and not args.ca:
        raise CliError(
            "verify needs at least one trusted key (--trusted-key, --trust-store or --ca)"
        )
    trusted = load_trusted_keys(
        [Path(p) for p in args.trusted_key or []],
        Path(args.trust_store) if args.trust_store else None,
    )
    cas = load_trusted_keys([Path(p) for p in args.ca or []])
    path = Path(args.input)
    if not path.exists():
        raise CliError(f"file not found: {path}")
    r = verify_pdf(path, trusted, cas)
    print(f"status        {_color(r.status.value)}")
    print(f"detail        {r.detail}")
    for key, label in _CHECK_LABELS.items():
        value = r.checks.get(key)
        mark = "?" if value is None else ("x" if value else " ")
        print(f"  [{mark}] {label}")
    if r.info:
        print(f"algorithm     {r.info.alg}  (digest {r.info.digest_alg})")
        print(f"signer key    {short_fingerprint(r.info.key_fingerprint)}")
        if r.signer_name:
            print(f"signer        {r.signer_name} (certified)")
        print(f"signed at     {r.info.signed_at}")
    return r.status.exit_code


_CHECK_LABELS = {
    "content_intact": "content intact (signature matches the signed bytes)",
    "no_extra_data": "no data added after signing",
    "signer_trusted": "signer trusted (pinned key or certificate from a trusted CA)",
}


def _cmd_ca_init(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import UnifiedSigner, fingerprint, save_keypair, short_fingerprint

    with UnifiedSigner(args.alg) as s:
        kp = s.generate_keypair()
    pub, key = save_keypair(Path(args.out), kp)
    fp = short_fingerprint(fingerprint(kp.algorithm, kp.public_key))
    print(f"CA key        {kp.algorithm} {fp}")
    print(f"public key    {pub}  (give this to verifiers: --ca {pub.name})")
    print(f"secret key    {key}  (mode 600 — keep private)")
    return 0


def _cmd_ca_issue(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import UnifiedSigner, load_keypair, load_public_key
    from pqc_sign.pki import issue_certificate, load_certificate, save_certificate

    ca_kp = load_keypair(Path(args.ca))
    alg, pk = load_public_key(Path(args.pub))
    with UnifiedSigner(ca_kp.algorithm) as ca:
        ca.load_keypair(ca_kp)
        data = issue_certificate(ca, args.subject, alg, pk, days=args.days)
    save_certificate(Path(args.out), data)
    cert = load_certificate(data)
    print(f"certificate   {args.out}")
    print(f"subject       {cert.subject}  ({cert.algorithm})")
    print(f"valid         {cert.not_before} .. {cert.not_after}")
    print(f"issuer        {cert.issuer_algorithm} {cert.issuer_fingerprint[:16]}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import short_fingerprint
    from pqc_sign.pdf_signer import inspect_pdf

    path = Path(args.input)
    if not path.exists():
        raise CliError(f"file not found: {path}")
    info = inspect_pdf(path)
    if info is None:
        print("no PQC signature found")
        return 0
    print(f"algorithm       {info.alg}")
    print(f"digest          {info.digest_alg}")
    print(f"signed length   {info.signed_length} bytes")
    print(f"signed at       {info.signed_at}")
    print(f"key fingerprint {short_fingerprint(info.key_fingerprint)}")
    print(f"public key      {len(info.public_key)} bytes")
    print(f"signature       {len(info.signature)} bytes ({info.encoding})")
    return 0


def _cmd_tamper(args: argparse.Namespace) -> int:
    from pqc_sign.pdf_signer import tamper_pdf

    offset = tamper_pdf(Path(args.input), Path(args.out), args.find, args.replace)
    print(f"tampered      {args.out}")
    print(f"changed       {args.find!r} -> {args.replace!r} at byte offset {offset}")
    return 0


def _cmd_attack_resign(args: argparse.Namespace) -> int:
    from pqc_sign.crypto_wrapper import fingerprint, save_keypair, short_fingerprint
    from pqc_sign.pdf_signer import attack_resign

    kp = attack_resign(
        Path(args.input), Path(args.out), args.find, args.replace, algorithm=args.alg
    )
    print(f"forged        {args.out}")
    print(f"changed       {args.find!r} -> {args.replace!r}, re-signed with a NEW attacker key")
    fp = short_fingerprint(fingerprint(kp.algorithm, kp.public_key))
    print(f"attacker key  {kp.algorithm} {fp}")
    if args.attacker_key_out:
        pub, _ = save_keypair(Path(args.attacker_key_out), kp)
        print(f"saved         {pub}")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    import threading
    import webbrowser

    import uvicorn

    from pqc_sign.web.app import create_app
    from pqc_sign.web.recording_keys import RecordingKeys

    workdir = None
    if args.recording:
        workdir = Path.home() / ".pqc-notary-recording"
        keys = workdir / "keys"
        try:
            RecordingKeys(
                keys
            )  # creates the private directory: fail here, not on the first request
        except OSError as e:
            raise CliError(f"cannot use the recording key directory {keys}: {e.strerror}") from e
        print(f"recording keys kept in {keys}")
    url = f"http://{args.host}:{args.port}/"
    print(f"PQC Notary demo UI on {url}  (Ctrl+C to stop)")
    if not args.no_open:
        threading.Timer(1.0, webbrowser.open, args=(url,)).start()
    uvicorn.run(
        create_app(workdir, recording=args.recording),
        host=args.host,
        port=args.port,
        log_level="warning",
    )
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    from pqc_sign.benchmark_runner import PROFILES, run

    only = {x.strip() for x in args.only.split(",")} if args.only else None
    run_dir = run(PROFILES[args.profile], Path(args.out), Path(args.data), only=only)
    print(f"results written to {run_dir}")
    return 0


def _cmd_plots(args: argparse.Namespace) -> int:
    from pqc_sign.plot_generator import generate

    for path in generate(Path(args.run_dir)):
        print(path)
    return 0


# --------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-pdf", description="Post-quantum PDF signing & benchmark toolkit"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    names = [a.name for a in ALGORITHMS]

    p = sub.add_parser("algorithms", help="list supported algorithms and sizes")
    p.set_defaults(func=_cmd_algorithms)

    p = sub.add_parser("sample-csv", help="write FAKE sample CSVs with the real schemas")
    p.add_argument("--out", default="results/sample", help="output directory")
    p.add_argument("--seed", type=int, default=0)
    p.set_defaults(func=_cmd_sample_csv)

    p = sub.add_parser("fixtures", help="generate demo/experiment PDFs")
    p.add_argument("--out", default="data", help="output directory")
    p.add_argument("--contract-only", action="store_true", help="only the demo contract")
    p.set_defaults(func=_cmd_fixtures)

    p = sub.add_parser("keygen", help="generate a key pair (<prefix>.pub.json, <prefix>.key.json)")
    p.add_argument("--alg", required=True, choices=names, metavar="ALG")
    p.add_argument("--out", required=True, help="output prefix, e.g. keys/alice")
    p.set_defaults(func=_cmd_keygen)

    p = sub.add_parser("sign", help="sign a PDF (incremental update)")
    p.add_argument("input")
    p.add_argument("--key", required=True, help="secret key file (*.key.json)")
    p.add_argument("--out", required=True)
    p.add_argument("--encoding", choices=("base64", "binary"), default="base64")
    p.add_argument("--cert", help="certificate to embed (*.cert.json from ca-issue)")
    p.set_defaults(func=_cmd_sign)

    p = sub.add_parser("verify", help="verify a signed PDF against trusted keys")
    p.add_argument("input")
    p.add_argument("--trusted-key", action="append", help="trusted *.pub.json (repeatable)")
    p.add_argument("--trust-store", help="directory of trusted *.pub.json files")
    p.add_argument("--ca", action="append", help="trusted CA public key *.pub.json (repeatable)")
    p.set_defaults(func=_cmd_verify)

    p = sub.add_parser("ca-init", help="create a certificate authority key pair")
    p.add_argument("--alg", default="ML-DSA-87", choices=names, metavar="ALG")
    p.add_argument("--out", required=True, help="output prefix, e.g. keys/ca")
    p.set_defaults(func=_cmd_ca_init)

    p = sub.add_parser("ca-issue", help="issue a certificate for a public key")
    p.add_argument("--ca", required=True, help="CA secret key (*.key.json)")
    p.add_argument("--subject", required=True, help="name of the key owner, e.g. Alice")
    p.add_argument("--pub", required=True, help="public key to certify (*.pub.json)")
    p.add_argument("--out", required=True, help="certificate file, e.g. alice.cert.json")
    p.add_argument("--days", type=int, default=365)
    p.set_defaults(func=_cmd_ca_issue)

    p = sub.add_parser("inspect", help="show the embedded signature information")
    p.add_argument("input")
    p.set_defaults(func=_cmd_inspect)

    for cmd, func, help_ in (
        ("tamper", _cmd_tamper, "modify signed content in place (demo)"),
        ("attack-resign", _cmd_attack_resign, "modify content and re-sign with a new key (demo)"),
    ):
        p = sub.add_parser(cmd, help=help_)
        p.add_argument("input")
        p.add_argument("--out", required=True)
        p.add_argument("--find", default="1,000,000")
        p.add_argument("--replace", default="9,000,000")
        if cmd == "attack-resign":
            p.add_argument("--alg", choices=names, metavar="ALG", help="attacker algorithm")
            p.add_argument("--attacker-key-out", help="save the attacker key pair to this prefix")
        p.set_defaults(func=func)

    p = sub.add_parser("bench", help="run the benchmark experiments and write CSVs")
    p.add_argument("--profile", choices=("quick", "full"), default="quick")
    p.add_argument("--out", default="results", help="results root directory")
    p.add_argument("--data", default="data", help="fixture PDF directory")
    p.add_argument("--only", help="comma-separated subset of exp1,exp2,exp3")
    p.set_defaults(func=_cmd_bench)

    p = sub.add_parser("plots", help="draw figures for a results directory")
    p.add_argument("run_dir", help="e.g. results/20261113-101500-mac17-9 or results/sample")
    p.set_defaults(func=_cmd_plots)

    p = sub.add_parser("ui", help="start the web demo UI (offline, localhost only)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-open", action="store_true", help="do not open a browser")
    p.add_argument(
        "--recording",
        action="store_true",
        help="keep the CA and Alice's keys across restarts (repeatable fingerprints)",
    )
    p.set_defaults(func=_cmd_ui)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CliError as e:
        print(f"error: {e}", file=sys.stderr)
    except (OSError, ValueError, KeyError, RuntimeError, PyPdfError) as e:
        message = e.args[0] if isinstance(e, KeyError) and e.args else e
        print(f"error: {message}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
