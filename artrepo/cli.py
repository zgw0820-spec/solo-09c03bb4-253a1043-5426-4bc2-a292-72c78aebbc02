"""Command line interface: serve the API, run recovery, generate anomaly samples."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__


def _default_data_dir() -> str:
    return os.environ.get("ARTREPO_DATA", "/data/repo")


def _cmd_serve(args: argparse.Namespace) -> int:
    from .api import serve

    host = args.host or os.environ.get("ARTREPO_HOST", "0.0.0.0")
    port = int(args.port or os.environ.get("ARTREPO_PORT", "8080"))
    data_dir = args.data_dir or _default_data_dir()
    Path(data_dir).mkdir(parents=True, exist_ok=True)
    serve(host, port, data_dir)
    return 0


def _cmd_recover(args: argparse.Namespace) -> int:
    from .recovery import recover_repo

    result = recover_repo(args.data_dir)
    report = result.report.to_dict()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        r = result.report
        print(f"recovery complete for {r.root}")
        print(f"  revision:        {r.revision}")
        print(f"  accepted txs:    {r.tx_count}")
        print(f"  frame anomalies: {len(r.frame_anomalies)}")
        print(f"  ignored frames:  {len(r.ignored_frames)}")
        print(f"  rejected txs:    {len(r.rejected_transactions)}")
        print(f"  removed files:   {len(r.removed_files)}")
        print(f"  removed blobs:   {len(r.gc.get('removed_blobs', []))}")
        for t in r.rejected_transactions:
            print(f"    - rejected rev={t.get('rev')} tx={t.get('txid')}: {t.get('reason')}")
        print(f"  report:          {Path(args.data_dir) / 'recovery' / 'report.json'}")
    # Recovery itself always completes; --strict makes anomaly rejection visible
    # to automation via exit code.
    if args.strict and (result.report.frame_anomalies or result.report.rejected_transactions):
        return 2
    return 0


def _cmd_fixtures(args: argparse.Namespace) -> int:
    from .fixtures import build_anomaly_sample

    manifest = build_anomaly_sample(args.out)
    print(json.dumps(manifest, indent=2, sort_keys=True))
    print(f"\nAnomaly sample written to {args.out}")
    print(f"Recover it with: python -m artrepo.cli recover --data-dir {args.out}")
    return 0


def _cmd_version(_args: argparse.Namespace) -> int:
    print(f"artrepo {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="artrepo",
        description="Artifact repository with WAL, immutable index segments and "
                    "content-addressed packages (no external database).",
    )
    p.add_argument("--version", action="store_true", help="print version and exit")
    sub = p.add_subparsers(dest="command")

    ps = sub.add_parser("serve", help="start the HTTP API server")
    ps.add_argument("--host", default=None, help="bind host (default $ARTREPO_HOST or 0.0.0.0)")
    ps.add_argument("--port", type=int, default=None, help="bind port (default $ARTREPO_PORT or 8080)")
    ps.add_argument("--data-dir", default=None, help="repository root (default $ARTREPO_DATA or /data/repo)")
    ps.set_defaults(func=_cmd_serve)

    pr = sub.add_parser("recover", help="run anomaly recovery/repair on a repository root")
    pr.add_argument("--data-dir", required=True, help="repository root to recover")
    pr.add_argument("--json", action="store_true", help="print the full JSON report")
    pr.add_argument("--strict", action="store_true",
                    help="exit 2 if frame anomalies or rejected transactions were found")
    pr.set_defaults(func=_cmd_recover)

    pf = sub.add_parser("fixtures", help="generate a repeatable anomaly sample")
    pf.add_argument("--out", required=True, help="output directory for the sample")
    pf.set_defaults(func=_cmd_fixtures)

    pv = sub.add_parser("version", help="print version")
    pv.set_defaults(func=_cmd_version)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(f"artrepo {__version__}")
        return 0
    if not getattr(args, "func", None):
        parser.print_help()
        return 1
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
