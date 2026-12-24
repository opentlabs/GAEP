"""Base adapter contract."""

from __future__ import annotations

from abc import ABC, abstractmethod

from gaep.app.models.compensation import CompensationRecord
from gaep.app.models.execution import ExecutionRecord
from gaep.app.models.simulation import SimulationReport
from gaep.app.models.transaction import TransactionEnvelope


class Adapter(ABC):
    """Interface implemented by target-system adapters."""

    def check_target_allowed(self, transaction: TransactionEnvelope) -> None:
        """Raise if the current settings do not allow the transaction's target.

        Callers run this before they change the transaction's status, so that a
        wrong setting can be corrected and the request repeated.
        """

    def check_compensation_allowed(
        self, transaction: TransactionEnvelope, execution: ExecutionRecord
    ) -> None:
        """Raise if the current settings do not allow the transaction's undo."""

        self.check_target_allowed(transaction)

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
