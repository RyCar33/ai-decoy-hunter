"""CLI entrypoint for AI Decoy Hunter."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from .scanner import DecoyHunter, load_signatures, merge_signatures
from .exporters import export_to_yara, export_to_sigma


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="decoy-hunter",
        description="Hunt and identify known AI decoy code sequences, canary tokens, and agent traps.",
    )
    parser.add_argument("targets", nargs="*", help="Files or directories to scan")
    parser.add_argument(
        "--surface",
        default="all",
        choices=["all", "python", "linux", "json", "web", "sql", "agent"],
        help="Target ecosystem filter (default: all)",
    )
    parser.add_argument(
        "--signatures",
        default=None,
        help="Optional path to base decoy_signatures.json",
    )
    parser.add_argument(
        "--custom-signatures",
        default=None,
        help="Optional path to custom domain decoy_signatures.json to merge with base rules",
    )
    parser.add_argument(
        "--export-yara",
        default=None,
        help="Export active signatures to a YARA (.yar) file and exit",
    )
    parser.add_argument(
        "--export-sigma",
        default=None,
        help="Export active signatures to a Sigma (.yml) file and exit",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 if any decoy signatures are detected",
    )
    args = parser.parse_args(argv)

    try:
        sigs = load_signatures(args.signatures)
        if args.custom_signatures:
            custom = load_signatures(args.custom_signatures)
            sigs = merge_signatures(sigs, custom)
    except FileNotFoundError as exc:
        print(f"decoy-hunter: error: signatures file not found: {exc.filename or exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"decoy-hunter: error: malformed signatures JSON: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"decoy-hunter: error: invalid signatures: {exc}", file=sys.stderr)
        return 2

    if args.export_yara:
        try:
            out_path = Path(args.export_yara)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(export_to_yara(sigs), encoding="utf-8")
        except OSError as exc:
            print(f"decoy-hunter: error: cannot write YARA export: {exc}", file=sys.stderr)
            return 2
        print(f"Exported YARA ruleset to {args.export_yara}")
        return 0

    if args.export_sigma:
        try:
            out_path = Path(args.export_sigma)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(export_to_sigma(sigs), encoding="utf-8")
        except OSError as exc:
            print(f"decoy-hunter: error: cannot write Sigma export: {exc}", file=sys.stderr)
            return 2
        print(f"Exported Sigma ruleset to {args.export_sigma}")
        return 0

    if not args.targets:
        parser.error("the following arguments are required: targets (unless --export-yara or --export-sigma is used)")

    try:
        hunter = DecoyHunter(signatures=sigs, target_surface=args.surface)
        report = hunter.scan_paths([Path(t) for t in args.targets])
    except FileNotFoundError as exc:
        print(f"decoy-hunter: error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"decoy-hunter: error: invalid signatures: {exc}", file=sys.stderr)
        return 2
    print(report.to_json(indent=2))

    if args.fail_on_findings and report.findings_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
