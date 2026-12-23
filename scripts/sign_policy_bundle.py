"""Create a signed GAEP policy bundle manifest."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gaep.app.services.policy_bundle import write_policy_bundle_manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle_path", type=Path)
    parser.add_argument("--manifest-path", type=Path)
    parser.add_argument(
        "--policy-version",
        default=os.environ.get("GAEP_POLICY_VERSION", "gaep-policy-v0.1"),
    )
    parser.add_argument(
        "--secret-env",
        default="GAEP_POLICY_BUNDLE_SIGNING_SECRET",
        help="Environment variable containing the HMAC signing secret.",
    )
    args = parser.parse_args(argv)

    secret = os.environ.get(args.secret_env)
    if not secret:
        parser.error(f"{args.secret_env} must be set")
    manifest_path = write_policy_bundle_manifest(
        bundle_path=args.bundle_path,
        policy_version=args.policy_version,
        secret=secret,
        manifest_path=args.manifest_path,
    )
    print(manifest_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
