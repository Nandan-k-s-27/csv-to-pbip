"""Least-privilege AI agent tools bound exclusively to ApprovedDataService & ApprovedQueryService."""

from __future__ import annotations

from typing import Any

from csv_to_pbip.data_access.approved_data_service import ApprovedDataService
from csv_to_pbip.data_access.query_service import ApprovedQueryService
from csv_to_pbip.governance_fw.models import Principal


class GovernedAgentTools:
    """Controlled tool surface exposed to AI agents (no file paths, no raw DataFrames, no vault)."""

    def __init__(
        self,
        data_service: ApprovedDataService,
        query_service: ApprovedQueryService,
        principal: Principal,
        *,
        purpose: str = "analytics",
        session_id: str = "",
    ) -> None:
        self._data_service = data_service
        self._query_service = query_service
        self._principal = principal
        self._purpose = purpose
        self._session_id = session_id

    def get_dataset_schema(self, dataset_id: str) -> dict[str, Any]:
        return self._data_service.get_dataset_schema(
            self._principal,
            dataset_id,
            purpose=self._purpose,
            session_id=self._session_id,
        )

    def get_approved_columns(self, dataset_id: str) -> list[str]:
        return self._data_service.get_approved_columns(
            self._principal,
            dataset_id,
            purpose=self._purpose,
            session_id=self._session_id,
        )

    def get_sanitized_data(
        self,
        dataset_id: str,
        columns: list[str],
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        rows, _ = self._data_service.get_sanitized_data(
            self._principal,
            dataset_id,
            columns,
            purpose=self._purpose,
            limit=limit,
            offset=offset,
            session_id=self._session_id,
        )
        return rows

    def get_aggregated_metrics(
        self,
        dataset_id: str,
        metric_column: str,
        group_by_column: str | None = None,
    ) -> list[dict[str, Any]]:
        return self._data_service.get_aggregated_metrics(
            self._principal,
            dataset_id,
            metric_column,
            group_by_column=group_by_column,
            purpose=self._purpose,
            session_id=self._session_id,
        )

    def execute_approved_query(self, dataset_id: str, sql: str) -> list[dict[str, Any]]:
        return self._query_service.execute_approved_query(
            self._principal,
            dataset_id,
            sql,
            purpose=self._purpose,
            session_id=self._session_id,
        )
