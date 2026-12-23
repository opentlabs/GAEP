"""Source-backed backup evidence verification."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from gaep.app.models.safety import BackupEvidence, BackupEvidenceSource


@dataclass(frozen=True)
class BackupEvidenceVerification:
    """Verified backup evidence plus blocking source gaps."""

    evidence: BackupEvidence | None
    gaps: list[str]


class BackupEvidenceVerifier:
    """Load backup/RPO evidence from an operator-controlled catalog."""

    def __init__(self, catalog_path: Path | None) -> None:
        self.catalog_path = catalog_path

    def verify(
        self,
        *,
        resource_id: str,
        submitted: BackupEvidence | None,
    ) -> BackupEvidenceVerification:
        if self.catalog_path is None:
            return BackupEvidenceVerification(evidence=submitted, gaps=[])
        if not self.catalog_path.exists():
            return BackupEvidenceVerification(
                evidence=submitted,
                gaps=["backup_evidence_source_missing"],
            )
        # Only a source that maps to this resource can vouch for it; a backup
        # of another resource must never satisfy this resource's RPO checks.
        candidates = [
            item
            for item in self._load_sources()
            if item.maps_to_resource_id == resource_id
        ]
        source = next(
            (
                item
                for item in candidates
                if submitted is not None
                and submitted.backup_resource_id
                and item.backup_resource_id == submitted.backup_resource_id
            ),
            candidates[0] if candidates else None,
        )
        if source is None:
            return BackupEvidenceVerification(
                evidence=submitted,
                gaps=["backup_evidence_source_unknown"],
            )
        gaps: list[str] = []
        if submitted is not None:
            if (
                submitted.backup_resource_id
                and submitted.backup_resource_id != source.backup_resource_id
            ):
                gaps.append("backup_evidence_submitted_resource_mismatch")
            if (
                submitted.maps_to_resource_id
                and submitted.maps_to_resource_id != source.maps_to_resource_id
            ):
                gaps.append("backup_evidence_submitted_mapping_mismatch")
        return BackupEvidenceVerification(
            evidence=BackupEvidence.model_validate(
                source.model_dump(
                    mode="json",
                    exclude={"provenance", "freshness_timestamp"},
                )
            ),
            gaps=gaps,
        )

    def _load_sources(self) -> list[BackupEvidenceSource]:
        assert self.catalog_path is not None
        raw = json.loads(self.catalog_path.read_text(encoding="utf-8"))
        raw_sources = raw.get("backups", raw) if isinstance(raw, dict) else raw
        if not isinstance(raw_sources, list):
            return []
        return [BackupEvidenceSource.model_validate(item) for item in raw_sources]
