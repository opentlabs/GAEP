"""Minimal CLI for the GAEP reference server."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import sys
from urllib.parse import quote

import httpx

import gaep


def _package_version() -> str:
    try:
        return importlib.metadata.version("gaep")
    except importlib.metadata.PackageNotFoundError:
        return gaep.__version__


def _encode_path_segment(value: str) -> str:
    return quote(value, safe="")


def _print_response(response: httpx.Response) -> int:
    try:
        payload = response.json()
    except ValueError:
        print(response.text)
        return 1 if response.is_error else 0
    print(json.dumps(payload, indent=2))
    return 1 if response.is_error else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GAEP CLI")
    parser.add_argument(
        "--version",
        action="version",
        version=f"gaep {_package_version()}",
    )
    parser.add_argument(
        "--base-url",
        default=os.environ.get("GAEP_BASE_URL") or "http://127.0.0.1:8000",
        help="Base URL for the GAEP API (env: GAEP_BASE_URL)",
    )
    parser.add_argument(
        "--api-token",
        default=os.environ.get("GAEP_API_TOKEN"),
        help="Optional bearer token for authenticated GAEP APIs",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    propose = subparsers.add_parser("propose", help="Submit a transaction JSON file")
    propose.add_argument("json_file")

    list_cmd = subparsers.add_parser("list", help="List recent transactions")
    list_cmd.add_argument("--limit", type=int, default=50, help="Maximum transactions to return")
    list_cmd.add_argument("--status", default=None, help="Optional transaction status filter")

    status = subparsers.add_parser("status", help="Get transaction status")
    status.add_argument("transaction_id")

    approve = subparsers.add_parser("approve", help="Approve a pending transaction")
    approve.add_argument("transaction_id")
    approve.add_argument("--approved-by", default="cli-user")

    reject = subparsers.add_parser("reject", help="Reject a pending transaction")
    reject.add_argument("transaction_id")
    reject.add_argument("--rejected-by", default="cli-user")
    reject.add_argument("--reason", required=True)

    compensate = subparsers.add_parser("compensate", help="Compensate an executed transaction")
    compensate.add_argument("transaction_id")

    subparsers.add_parser(
        "verify-lockdown",
        help=(
            "Verify postgres lockdown guards; exits 0 only when the "
            "database reports locked_down"
        ),
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    base_url = args.base_url.rstrip("/")
    headers = (
        {"Authorization": "Bearer " + args.api_token}
        if args.api_token
        else None
    )
    try:
        with httpx.Client(timeout=30.0, headers=headers) as client:
            if args.command == "propose":
                with open(args.json_file, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                response = client.post(base_url + "/transactions", json=payload)
                return _print_response(response)
            if args.command == "list":
                params: dict[str, object] = {"limit": args.limit}
                if args.status:
                    params["status"] = args.status
                response = client.get(base_url + "/transactions", params=params)
                return _print_response(response)
            if args.command == "status":
                tx_id = _encode_path_segment(args.transaction_id)
                response = client.get(base_url + "/transactions/" + tx_id)
                return _print_response(response)
            if args.command == "approve":
                tx_id = _encode_path_segment(args.transaction_id)
                response = client.post(
                    base_url + "/transactions/" + tx_id + "/approve",
                    json={"approved_by": args.approved_by},
                )
                return _print_response(response)
            if args.command == "reject":
                tx_id = _encode_path_segment(args.transaction_id)
                response = client.post(
                    base_url + "/transactions/" + tx_id + "/reject",
                    json={"rejected_by": args.rejected_by, "reason": args.reason},
                )
                return _print_response(response)
            if args.command == "compensate":
                tx_id = _encode_path_segment(args.transaction_id)
                response = client.post(
                    base_url + "/transactions/" + tx_id + "/compensate"
                )
                return _print_response(response)
            if args.command == "verify-lockdown":
                response = client.get(base_url + "/audit/postgres-lockdown")
                exit_code = _print_response(response)
                if exit_code != 0:
                    return exit_code
                return 0 if response.json().get("status") == "locked_down" else 1
    except httpx.RequestError as error:
        target_url = str(error.request.url) if error.request is not None else base_url
        print(
            f"error: could not reach GAEP at {target_url}: {error}",
            file=sys.stderr,
        )
        return 1
    parser.error("unknown command")
    return 1


if __name__ == "__main__":
    sys.exit(main())
