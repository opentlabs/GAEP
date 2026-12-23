"""Base adapter contract."""

from __future__ import annotations

from abc import ABC, abstractmethod

from gaep.app.models.compensation import CompensationRecord
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import TransactionEnvelope


class Adapter(ABC):
    """Interface implemented by target-system adapters."""

    @abstractmethod
    def simulate_transaction(self, transaction: TransactionEnvelope) -> SimulationReport:
        raise NotImplementedError

    @abstractmethod
    def execute_transaction(self, transaction: TransactionEnvelope) -> ExecutionRecord:
        raise NotImplementedError

    @abstractmethod
    def compensate_transaction(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> CompensationRecord:
        raise NotImplementedError
