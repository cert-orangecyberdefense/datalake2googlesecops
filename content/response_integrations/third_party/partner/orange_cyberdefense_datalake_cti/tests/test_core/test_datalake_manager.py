"""Tests for DatalakeManager running on the REAL Datalake SDK.

Only the network is faked (see ``FakeDatalakeApi`` in conftest.py, which replays the real
responses captured in tests/mocks). Everything else (token handling, atom typing, batching,
headers, response parsing, error handling) is the SDK's own code, so an SDK behaviour change
shows up here.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

import pytest

from ...core.DatalakeManager import DatalakeManager
from ..conftest import MOCKS, FakeDatalakeApi

TOKEN = "test-token"
IP = "206.187.200.156"
DOMAIN = "exchange-svr.pheli.org"
URL = "https://us-cert.cisa.gov/ncas/alerts/TA18-275A"
NOT_FOUND = "notfound.somedomain.fr"
UNTYPABLE = "unsupported-entity-username"
FILE_MD5 = "d4befebf3cef129ac087422b9e912788"
FILE_SHA1 = "62313ec73f381c052f2513ca6279cfb5107e98c0"
FILE_SHA256 = "f425e135aac26b55e2bac655e62e2ce0b16255226c583d9ab43b2e93e8a6d932"


@pytest.fixture
def manager(api: FakeDatalakeApi) -> DatalakeManager:
    return DatalakeManager(env="prod", longterm_token=TOKEN, verify=True)


class TestInit:
    def test_creating_manager_makes_no_network_call(self, api: FakeDatalakeApi) -> None:
        DatalakeManager(env="prod", longterm_token=TOKEN, verify=True)

        assert api.requests == []

    @pytest.mark.parametrize(
        ("env", "host"),
        [("prod", "datalake.cert.orangecyberdefense.com"), ("preprod", "ti2.extranet.mrti-center.com")],
    )
    def test_env_selects_api_host(self, api: FakeDatalakeApi, env: str, host: str) -> None:
        DatalakeManager(env=env, longterm_token=TOKEN, verify=True).ping()

        assert urlparse(api.requests[0].url).hostname == host


class TestPing:
    def test_ping_success_uses_long_term_token(self, manager: DatalakeManager, api: FakeDatalakeApi) -> None:
        assert manager.ping() is True

        (request,) = api.calls("/users/me/")
        assert request.method == "GET"
        assert request.headers["Authorization"] == f"Token {TOKEN}"

    @pytest.mark.parametrize(
        ("message", "expected"),
        [
            ("Token has expired", "Long term token has expired"),
            ("Token has been revoked", "Long term token has been revoked"),
            ("Invalid token", "Long term token is invalid"),
        ],
    )
    def test_ping_rejected_token_raises_clear_error(
        self, manager: DatalakeManager, api: FakeDatalakeApi, message: str, expected: str
    ) -> None:
        api.forced = (401, {"msg": message})

        with pytest.raises(ValueError, match=expected):
            manager.ping()

    def test_ping_server_error_raises(self, manager: DatalakeManager, api: FakeDatalakeApi) -> None:
        api.forced = (500, {"message": "Internal Server Error"})

        with pytest.raises(ValueError, match="500"):
            manager.ping()


class TestBulkLookup:
    def test_real_response_shape_and_content(self, manager: DatalakeManager) -> None:
        result = manager.bulk_lookup([IP, DOMAIN, URL, NOT_FOUND])

        # Grouped by detected atom type
        assert {t: [i["atom_value"] for i in items] for t, items in result.items()} == {
            "ip": [IP],
            "domain": [DOMAIN, NOT_FOUND],
            "url": [URL],
        }
        # Contract the action relies on: every item carries these keys, found ones carry details
        for items in result.values():
            for item in items:
                assert {"atom_value", "hashkey", "threat_found"} <= item.keys()
                if item["threat_found"]:
                    details = item["threat_details"]
                    assert {"scores", "sources", "first_seen", "last_updated", "href_threat"} <= details.keys()
                    assert all("threat_type" in s and "risk" in s["score"] for s in details["scores"])
        found = {i["atom_value"]: i for items in result.values() for i in items}
        assert found[IP]["threat_found"] and found[IP]["hashkey"] == "4cfcdb900fdb0efc4032dc15a38197cc"
        assert not found[NOT_FOUND]["threat_found"]

    @pytest.mark.parametrize("asked", [FILE_MD5, FILE_SHA1, FILE_SHA256])
    def test_file_found_by_any_hash_with_canonical_atom_value(self, manager: DatalakeManager, asked: str) -> None:
        result = manager.bulk_lookup([asked])

        (item,) = result["file"]
        assert item["threat_found"] is True
        assert item["hashkey"] == "f13c811b3c58d5f3d579e0a062b3bb5a"
        # The reply carries the threat's canonical hash (the md5 here), the value asked is in search_phrase
        assert item["atom_value"] == FILE_MD5
        assert item["search_phrase"] == asked

    def test_sha256_lookup_matches_real_captured_response(self, manager: DatalakeManager) -> None:
        assert manager.bulk_lookup([FILE_SHA256]) == MOCKS["bulk_lookup_by_sha256"]

    def test_request_sent_to_api(self, manager: DatalakeManager, api: FakeDatalakeApi) -> None:
        manager.bulk_lookup([IP, DOMAIN])

        # Types are detected first, then one bulk-lookup request is made with the typed atoms
        (extract,) = api.calls("/threats/atom-values-extract/")
        assert api.body_of(extract)["content"] == f"{IP} {DOMAIN}"
        (lookup,) = api.calls("/threats/bulk-lookup/")
        assert lookup.method == "POST"
        assert lookup.headers["Authorization"] == f"Token {TOKEN}"
        assert lookup.headers["Accept"] == "application/json"
        body = api.body_of(lookup)
        assert body["ip"] == [IP] and body["domain"] == [DOMAIN]
        # Full details are requested (not only hashkeys)
        assert body["hashkey_only"] is False

    def test_untypable_values_return_empty_without_bulk_request(
        self, manager: DatalakeManager, api: FakeDatalakeApi
    ) -> None:
        assert manager.bulk_lookup([UNTYPABLE]) == {}
        assert api.calls("/threats/bulk-lookup/") == []

    def test_untypable_values_are_dropped_from_a_mixed_request(
        self, manager: DatalakeManager, api: FakeDatalakeApi
    ) -> None:
        result = manager.bulk_lookup([IP, UNTYPABLE])

        assert list(result) == ["ip"]
        assert UNTYPABLE not in json.dumps(api.body_of(api.calls("/threats/bulk-lookup/")[0]))

    def test_large_input_is_split_in_batches_and_merged(
        self, manager: DatalakeManager, api: FakeDatalakeApi
    ) -> None:
        domains = [f"host{i}.example.com" for i in range(250)]

        result = manager.bulk_lookup(domains)

        # 100 atoms per bulk request
        assert len(api.calls("/threats/bulk-lookup/")) == 3
        assert [i["atom_value"] for i in result["domain"]] == domains

    def test_server_error_raises(self, manager: DatalakeManager, api: FakeDatalakeApi) -> None:
        api.forced = (500, {"message": "Internal Server Error"})

        with pytest.raises(ValueError, match="500"):
            manager.bulk_lookup([IP])

    def test_validation_error_422_raises(self, manager: DatalakeManager, api: FakeDatalakeApi) -> None:
        api.forced = (422, {"messages": "invalid body"})

        with pytest.raises(ValueError, match="422"):
            manager.bulk_lookup([IP])

    def test_expired_token_raises(self, manager: DatalakeManager, api: FakeDatalakeApi) -> None:
        api.forced = (401, {"msg": "Token has expired"})

        with pytest.raises(ValueError, match="Long term token has expired"):
            manager.bulk_lookup([IP])
