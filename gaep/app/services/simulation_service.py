"""Simulation orchestration."""

from __future__ import annotations

from collections.abc import Mapping

from gaep.app.adapters.base import Adapter
from gaep.app.errors import ValidationError
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import TransactionEnvelope


class SimulationService:
    """Runs transaction simulations through an adapter."""

    def __init__(self, adapters: Mapping[str, Adapter]) -> None:
        self.adapters = dict(adapters)

    def simulate(self, transaction: TransactionEnvelope) -> SimulationReport:
        return self._adapter_for(transaction).simulate_transaction(transaction)

    def _adapter_for(self, transaction: TransactionEnvelope) -> Adapter:
        try:
            return self.adapters[transaction.adapter_type]
        except KeyError as error:
            raise ValidationError(
                "unsupported adapter type",
                transaction_id=transaction.transaction_id,
                details={"adapter_type": transaction.adapter_type},
            ) from error
