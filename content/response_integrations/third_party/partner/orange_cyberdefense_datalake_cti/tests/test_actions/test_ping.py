"""Tests for the Ping action, run end to end (real create_api_client, manager and SDK; fake network)."""

from __future__ import annotations

from urllib.parse import urlparse

import pytest
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import Ping
from ..common import CONFIG_PATH
from ..conftest import FakeDatalakeApi


class TestPing:
    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_success(self, action_output: MockActionOutput, api: FakeDatalakeApi) -> None:
        Ping.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert "Successfully connected" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_uses_configured_token_and_environment(
        self, action_output: MockActionOutput, api: FakeDatalakeApi
    ) -> None:
        Ping.main()

        # config.json: "API Key": "test-api-key", "Datalake Environment": "PROD"
        (request,) = api.calls("/users/me/")
        assert request.method == "GET"
        assert request.headers["Authorization"] == "Token test-api-key"
        assert urlparse(request.url).hostname == "datalake.cert.orangecyberdefense.com"

    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_sends_integration_user_agent(self, action_output: MockActionOutput, api: FakeDatalakeApi) -> None:
        Ping.main()

        assert "datalake2googlesecops/" in api.requests[0].headers["User-Agent"]

    @pytest.mark.parametrize(
        ("status", "body", "expected"),
        [
            (401, {"msg": "Invalid token"}, "Long term token is invalid"),
            (401, {"msg": "Token has expired"}, "Long term token has expired"),
            (401, {"msg": "Token has been revoked"}, "Long term token has been revoked"),
            (500, {"message": "Internal Server Error"}, "500"),
        ],
    )
    @set_metadata(integration_config_file_path=CONFIG_PATH)
    def test_ping_failure(
        self,
        status: int,
        body: dict,
        expected: str,
        action_output: MockActionOutput,
        api: FakeDatalakeApi,
    ) -> None:
        api.forced = (status, body)

        Ping.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert action_output.results.result_value is False
        assert "Failed to connect" in action_output.results.output_message
        assert expected in action_output.results.output_message
