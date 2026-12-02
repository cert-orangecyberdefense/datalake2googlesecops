"""Tests for the Enrich Entities action, run end to end.

The action runs through the real create_api_client, DatalakeManager and Datalake SDK. Only the
network is faked (``api`` fixture), replaying real Datalake responses from tests/mocks.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

import pytest
from integration_testing.platform.script_output import MockActionOutput
from integration_testing.set_meta import set_metadata
from TIPCommon.base.action import ExecutionState

from ...actions import EnrichEntities
from ..common import CONFIG_PATH
from ..conftest import MOCKS, FakeDatalakeApi

# Atoms present in tests/mocks/mock_responses.json (real PROD responses)
DOMAIN_VALUE = "exchange-svr.pheli.org"  # phishing risk 72 (below the 75 threshold)
IP_VALUE = "206.187.200.156"  # malware risk 100
URL_VALUE = "https://us-cert.cisa.gov/ncas/alerts/TA18-275A"  # found, every risk 0
NOT_FOUND_VALUE = "notfound.somedomain.fr"  # threat_found is False
# One file threat known by several hashes. Datalake answers with the canonical hash
# (the first hash stored for the threat, not necessarily the one asked) as atom_value and the
# value asked for as search_phrase.
FILE_MD5 = "d4befebf3cef129ac087422b9e912788"
FILE_SHA256 = "f425e135aac26b55e2bac655e62e2ce0b16255226c583d9ab43b2e93e8a6d932"
FILE_HASHKEY = "f13c811b3c58d5f3d579e0a062b3bb5a"

DOMAIN = {"identifier": DOMAIN_VALUE, "entity_type": "DOMAIN", "additional_properties": {}}
IP = {"identifier": IP_VALUE, "entity_type": "ADDRESS", "additional_properties": {}}
URL = {"identifier": URL_VALUE, "entity_type": "DestinationURL", "additional_properties": {}}
NOT_FOUND = {"identifier": NOT_FOUND_VALUE, "entity_type": "DOMAIN", "additional_properties": {}}
HOSTNAME = {"identifier": DOMAIN_VALUE, "entity_type": "HOSTNAME", "additional_properties": {}}
FILE_BY_MD5 = {"identifier": FILE_MD5, "entity_type": "FILEHASH", "additional_properties": {}}
FILE_BY_SHA256 = {"identifier": FILE_SHA256, "entity_type": "FILEHASH", "additional_properties": {}}
FILE_BY_SHA256_UPPER = {"identifier": FILE_SHA256.upper(), "entity_type": "FILEHASH", "additional_properties": {}}
USER = {"identifier": "unsupported-entity-username", "entity_type": "USERUNIQNAME", "additional_properties": {}}


def _config(**overrides: Any) -> dict[str, Any]:
    """config.json with some values overridden (an integration_config dict replaces the file entirely)."""
    return json.loads(CONFIG_PATH.read_text()) | overrides


ENRICHED_HEADER = "Successfully enriched the following entities using Orange Cyberdefense Datalake"
NOT_FOUND_HEADER = "Action wasn't able to enrich the following entities using Orange Cyberdefense Datalake"


def _sections(message: str) -> dict[str, list[str]]:
    """Parse the output message into {header: [identifiers]}."""
    sections: dict[str, list[str]] = {}
    for line in message.splitlines():
        if line.endswith(":"):
            current = sections.setdefault(line[:-1], [])
        else:
            current.append(line)
    return sections


def _props(call_args, index: int = 0) -> dict[str, Any]:
    (entities,), _ = call_args
    return entities[index].additional_properties


class TestEnrichEntities:
    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP])
    def test_ip_enriched_and_flagged_suspicious(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [IP_VALUE]}
        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_enriched and entities[0].is_suspicious
        props = _props(mock_update_entities.call_args)
        assert props["Datalake_hashkey"] == "4cfcdb900fdb0efc4032dc15a38197cc"
        assert props["Datalake_scores"] == "hack:0,malware:100,scan:0"
        assert props["Datalake_scores_max"] == 100
        # Sources are deduplicated and joined in API order
        assert props["Datalake_sources"].split(",")[0] == "apnic_whois_lookup"
        assert "ocd_peerpressure" in props["Datalake_sources"].split(",")
        assert props["Datalake_threat_url"] == (
            "https://datalake.cert.orangecyberdefense.com/gui/threat/4cfcdb900fdb0efc4032dc15a38197cc/"
        )
        assert props["Datalake_first_seen"] and props["Datalake_last_updated"]

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[DOMAIN])
    def test_domain_below_threshold_not_suspicious(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_enriched
        assert not entities[0].is_suspicious
        assert _props(mock_update_entities.call_args)["Datalake_scores"] == "phishing:72"

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[DOMAIN])
    def test_risk_equal_to_threshold_is_suspicious(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        # Threshold in config.json is 75; raise the real domain's risk (72) to exactly that
        api.patch_item(DOMAIN_VALUE, lambda item: item["threat_details"]["scores"][0]["score"].update(risk=75))

        EnrichEntities.main()

        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_suspicious

    @set_metadata(
        integration_config_file_path=CONFIG_PATH,
        parameters={"Flag Suspicious Entities": "false"},
        entities=[IP],
    )
    def test_flag_suspicious_entities_disabled_enriches_without_flagging(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()  # the real IP has risk 100, above the threshold

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [IP_VALUE]}
        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_enriched
        assert not entities[0].is_suspicious
        # Enrichment itself is unaffected, the score is still written
        assert _props(mock_update_entities.call_args)["Datalake_scores_max"] == 100

    @set_metadata(integration_config=_config(**{"Suspicious Score Threshold": 70}), entities=[DOMAIN])
    def test_custom_threshold_is_used(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()  # the real domain has risk 72: not suspicious at the default 75, suspicious at 70

        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_suspicious

    @set_metadata(integration_config=_config(**{"Suspicious Score Threshold": -1}), entities=[IP])
    def test_threshold_below_0_fails(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "between 0 and 100, got -1" in action_output.results.output_message
        assert api.requests == []  # rejected before any lookup
        mock_update_entities.assert_not_called()

    @set_metadata(integration_config=_config(**{"Suspicious Score Threshold": 101}), entities=[IP])
    def test_threshold_above_100_fails(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "between 0 and 100, got 101" in action_output.results.output_message
        assert api.requests == []
        mock_update_entities.assert_not_called()

    # The platform delivers config values as strings; the SDK treats a falsy value (an int 0) as empty
    @set_metadata(integration_config=_config(**{"Suspicious Score Threshold": "0"}), entities=[URL])
    def test_threshold_0_is_valid_and_flags_every_scored_threat(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()  # the real URL has a risk of 0 on every score: 0 >= 0

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_suspicious

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[URL])
    def test_url_with_only_zero_scores_is_enriched_not_suspicious(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_enriched and not entities[0].is_suspicious
        # A risk of 0 must be kept, not treated as missing
        assert _props(mock_update_entities.call_args)["Datalake_scores_max"] == 0

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP])
    def test_threat_entities_property(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        # Taken from tags[].categories[].threat_entity, joined into one flat string
        assert _props(mock_update_entities.call_args)["Datalake_threat_entities"] == "Command and Control [C2],Artex ai"

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[DOMAIN])
    def test_empty_properties_are_not_written(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()  # the real domain has no tags

        assert "Datalake_threat_entities" not in _props(mock_update_entities.call_args)

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[URL])
    def test_sources_include_whitelist_sources(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert _props(mock_update_entities.call_args)["Datalake_sources"] == "undisclosed,ocd_whitelist"

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[HOSTNAME])
    def test_hostname_entity_is_enriched_like_a_domain(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        (entities,), _ = mock_update_entities.call_args
        assert entities[0].is_enriched
        assert _props(mock_update_entities.call_args)["Datalake_scores"] == "phishing:72"

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[FILE_BY_MD5])
    def test_file_enriched_by_md5(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [FILE_MD5]}
        props = _props(mock_update_entities.call_args)
        assert props["Datalake_hashkey"] == FILE_HASHKEY
        assert props["Datalake_scores"] == "malware:20"
        assert props["Datalake_sources"] == "undisclosed,example_source"

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[FILE_BY_SHA256])
    def test_file_enriched_by_sha256_although_reply_is_keyed_by_md5(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        # Real reply shape: atom_value is the md5, search_phrase is the sha256 we asked for
        assert action_output.results.result_value is True
        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [FILE_SHA256]}
        (entities,), _ = mock_update_entities.call_args
        assert entities[0].identifier == FILE_SHA256 and entities[0].is_enriched
        assert _props(mock_update_entities.call_args)["Datalake_hashkey"] == FILE_HASHKEY

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[FILE_BY_SHA256_UPPER])
    def test_file_enriched_by_upper_case_sha256(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.result_value is True
        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [FILE_SHA256.upper()]}
        (entities,), _ = mock_update_entities.call_args
        assert entities[0].identifier == FILE_SHA256.upper() and entities[0].is_enriched
        assert _props(mock_update_entities.call_args)["Datalake_hashkey"] == FILE_HASHKEY

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[FILE_BY_MD5, FILE_BY_SHA256])
    def test_md5_and_sha256_of_the_same_file_are_both_enriched(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [FILE_MD5, FILE_SHA256]}
        (entities,), _ = mock_update_entities.call_args
        assert {e.identifier for e in entities} == {FILE_MD5, FILE_SHA256}

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[NOT_FOUND])
    def test_threat_not_found(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert _sections(action_output.results.output_message) == {NOT_FOUND_HEADER: [NOT_FOUND_VALUE]}
        mock_update_entities.assert_not_called()

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP, DOMAIN, URL, NOT_FOUND])
    def test_mixed_types_and_results(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is True
        # Enriched entities first, then the ones with no threat found
        assert _sections(action_output.results.output_message) == {
            ENRICHED_HEADER: [IP_VALUE, DOMAIN_VALUE, URL_VALUE],
            NOT_FOUND_HEADER: [NOT_FOUND_VALUE],
        }
        (entities,), _ = mock_update_entities.call_args
        # Only enriched entities are sent back for update
        assert {e.identifier for e in entities} == {IP_VALUE, DOMAIN_VALUE, URL_VALUE}
        assert {e.identifier for e in entities if e.is_suspicious} == {IP_VALUE}
        # One bulk lookup for all supported entities
        assert len(api.calls("/threats/bulk-lookup/")) == 1
        assert sorted(api.looked_up_atoms()) == sorted([IP_VALUE, DOMAIN_VALUE, URL_VALUE, NOT_FOUND_VALUE])

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[DOMAIN])
    def test_empty_response_counts_as_not_found(
        self, action_output: MockActionOutput, api: FakeDatalakeApi, mock_update_entities
    ) -> None:
        api.bulk_lookup_response = {}

        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert _sections(action_output.results.output_message) == {NOT_FOUND_HEADER: [DOMAIN_VALUE]}
        mock_update_entities.assert_not_called()

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[USER])
    def test_unsupported_entity_skipped_without_any_request(
        self, action_output: MockActionOutput, api: FakeDatalakeApi
    ) -> None:
        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.COMPLETED
        assert action_output.results.result_value is False
        assert action_output.results.output_message == "No entities were enriched."
        assert api.requests == []

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP, USER])
    def test_only_supported_entities_looked_up(
        self, action_output: MockActionOutput, api: FakeDatalakeApi
    ) -> None:
        EnrichEntities.main()

        assert api.looked_up_atoms() == [IP_VALUE]
        assert action_output.results.result_value is True
        assert _sections(action_output.results.output_message) == {ENRICHED_HEADER: [IP_VALUE]}

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP])
    def test_request_uses_configured_token_and_environment(
        self, action_output: MockActionOutput, api: FakeDatalakeApi
    ) -> None:
        EnrichEntities.main()

        # config.json: "API Key": "test-api-key", "Datalake Environment": "PROD"
        (request,) = api.calls("/threats/bulk-lookup/")
        assert request.headers["Authorization"] == "Token test-api-key"
        assert urlparse(request.url).hostname == "datalake.cert.orangecyberdefense.com"

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP])
    def test_api_failure(self, action_output: MockActionOutput, api: FakeDatalakeApi) -> None:
        api.forced = (500, {"message": "boom"})

        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "500" in action_output.results.output_message
        assert "boom" in action_output.results.output_message

    @set_metadata(integration_config_file_path=CONFIG_PATH, entities=[IP])
    def test_rejected_token_fails_with_clear_message(
        self, action_output: MockActionOutput, api: FakeDatalakeApi
    ) -> None:
        api.forced = (401, {"msg": "Token has expired"})

        EnrichEntities.main()

        assert action_output.results.execution_state == ExecutionState.FAILED
        assert "Long term token has expired" in action_output.results.output_message


@pytest.mark.parametrize(
    ("atom_value", "expected_type"),
    [(IP_VALUE, "ip"), (DOMAIN_VALUE, "domain"), (URL_VALUE, "url"), (NOT_FOUND_VALUE, "domain"), (FILE_MD5, "file")],
)
def test_mock_file_shape(atom_value: str, expected_type: str) -> None:
    """Guard the mock file itself: every scenario atom is present under the expected type."""
    items = MOCKS["bulk_lookup"][expected_type]
    assert atom_value in {item["atom_value"] for item in items}
