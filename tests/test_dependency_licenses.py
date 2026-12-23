"""GAEP is Apache-2.0, so installing it must not pull in GPL-only packages."""

from __future__ import annotations

import re
from importlib import metadata


def _runtime_distributions(name: str) -> dict[str, metadata.Distribution]:
    found: dict[str, metadata.Distribution] = {}
    pending = [name]
    while pending:
        current = re.sub(r"[-_.]+", "-", pending.pop()).lower()
        if current in found:
            continue
        try:
            found[current] = metadata.distribution(current)
        except metadata.PackageNotFoundError:
            # Needed only on another platform or Python version.
            continue
        for requirement in found[current].requires or []:
            requirement, _, marker = requirement.partition(";")
            # The binary build of psycopg is a runtime dependency; dev and test
            # tools are not.
            if "extra ==" in marker and "binary" not in marker:
                continue
            pending.append(re.split(r"[\s\[<>=!~(]", requirement.strip())[0])
    return found


def _license_text(distribution: metadata.Distribution) -> str:
    info = distribution.metadata
    classifiers = [
        item for item in info.get_all("Classifier") or [] if item.startswith("License")
    ]
    declared = (info.get("License") or "").splitlines()[:1]
    return " ".join([info.get("License-Expression") or "", *declared, *classifiers])


def test_runtime_dependencies_are_not_gpl() -> None:
    distributions = _runtime_distributions("gaep")
    assert {"gaep", "fastapi", "postgast", "psycopg"} <= set(distributions)

    # The LGPL (psycopg) does not extend to software that only uses the library.
    lgpl = re.compile(r"LGPL|Lesser General Public License")
    licenses = {
        name: lgpl.sub("", _license_text(distribution))
        for name, distribution in distributions.items()
    }
    gpl = [
        name
        for name, text in licenses.items()
        if "GPL" in text or "General Public License" in text
    ]
    assert gpl == []
