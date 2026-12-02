"""Shared fixtures.

Nothing in the integration is mocked except the network: ``requests.adapters.HTTPAdapter.send`` is
replaced by ``FakeDatalakeApi``, a small in-process Datalake API that replays the real responses
captured in tests/mocks. Actions run through the real ``create_api_client``, ``DatalakeManager`` and
Datalake SDK, so a change in any of them (or in the API's response shape) shows up in the tests.
"""

from __future__ import annotations

import copy
import json
import re
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock
from urllib.parse import urlparse

import pytest
import requests
from integration_testing import router
from integration_testing.request import MockRequest
from integration_testing.requests.response import MockResponse
from integration_testing.requests.session import MockSession
from requests.adapters import HTTPAdapter
from SiemplifyBase import SiemplifyBase

from .common import MOCK_RESPONSES_FILE

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from integration_testing.requests.session import RouteFunction

pytest_plugins = ("integration_testing.conftest",)

with MOCK_RESPONSES_FILE.open() as _f:
    MOCKS: dict[str, Any] = json.load(_f)

NOT_FOUND_VALUE = "notfound.somedomain.fr"  # real captured "threat_found: false" item, used as a template
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
HASH = re.compile(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$", re.IGNORECASE)


class MockEntity:
    """Minimal entity: the integration_testing framework does not build real ones."""

    def __init__(self, identifier: str, entity_type: str, additional_properties: dict[str, Any]) -> None:
        self.identifier = identifier
        self.entity_type = entity_type
        self.additional_properties = additional_properties
        self.is_enriched = False
        self.is_suspicious = False
        self.is_internal = False
        self.is_artifact = False
        self.is_vulnerable = False
        self.is_pivot = False

    def _update_internal_properties(self) -> None:
        pass

    def to_dict(self) -> dict[str, Any]:
        return dict(vars(self))


class FakeDatalakeApi:
    """Replays real Datalake responses for the endpoints the integration uses."""

    def __init__(self) -> None:
        self.requests: list[requests.PreparedRequest] = []
        # (status, body) returned for every request, e.g. (500, {...}) or (401, {"msg": "Invalid token"})
        self.forced: tuple[int, dict[str, Any]] | None = None
        # Replaces the whole bulk-lookup reply when set (e.g. {} for "nothing found")
        self.bulk_lookup_response: dict[str, Any] | None = None
        self._item_patches: dict[str, Callable[[dict[str, Any]], None]] = {}
        self._known = {item["atom_value"]: item for items in MOCKS["bulk_lookup"].values() for item in items}
        self._known_type = {
            item["atom_value"]: atom_type for atom_type, items in MOCKS["bulk_lookup"].items() for item in items
        }
        # Real Datalake finds a file threat by ANY of its hashes, in any case
        self._file_by_hash = {
            hash_value.lower(): item
            for item in MOCKS["bulk_lookup"]["file"]
            for hash_value in item["threat_details"]["content"]["file_content"]["hashes"].values()
        }

    # -- test helpers --------------------------------------------------------------------------
    def patch_item(self, atom_value: str, patch: Callable[[dict[str, Any]], None]) -> None:
        """Tweak the reply item of one atom (on a copy of the real capture), e.g. to change a risk score."""
        self._item_patches[atom_value] = patch

    def calls(self, path_part: str) -> list[requests.PreparedRequest]:
        return [r for r in self.requests if path_part in urlparse(r.url).path]

    def looked_up_atoms(self) -> list[str]:
        """Every atom sent to the bulk-lookup endpoint, across all batches, in order."""
        return [
            atom
            for request in self.calls("/threats/bulk-lookup/")
            for atoms in self.body_of(request).values()
            if isinstance(atoms, list)
            for atom in atoms
        ]

    @staticmethod
    def body_of(request: requests.PreparedRequest) -> dict[str, Any]:
        return json.loads(request.body)

    # -- transport -----------------------------------------------------------------------------
    def send(self, request: requests.PreparedRequest, **_kwargs: Any) -> requests.Response:
        self.requests.append(request)
        status, body = self.forced or self._route(request)
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        response.headers["Content-Type"] = "application/json"
        response.url = request.url
        response.request = request
        return response

    def _route(self, request: requests.PreparedRequest) -> tuple[int, dict[str, Any]]:
        path = urlparse(request.url).path
        if path.endswith("/users/me/"):
            return 200, {"id": 1}
        if path.endswith("/threats/atom-values-extract/"):
            return 200, self._extract(self.body_of(request)["content"].split())
        if path.endswith("/threats/bulk-lookup/"):
            if self.bulk_lookup_response is not None:
                return 200, self.bulk_lookup_response
            return 200, self._bulk_lookup(self.body_of(request))
        return 404, {"message": f"unexpected route {path}"}

    def _atom_type(self, atom: str) -> str | None:
        if atom in self._known_type:
            return self._known_type[atom]
        if HASH.match(atom):  # md5, sha1, sha256, sha512 are all typed as files
            return "file"
        if IPV4.match(atom):
            return "ip"
        if atom.startswith("http"):
            return "url"
        return "domain" if "." in atom else None

    def _extract(self, atoms: list[str]) -> dict[str, Any]:
        results: dict[str, list[str]] = {}
        not_found = []
        for atom in atoms:
            atom_type = self._atom_type(atom)
            if atom_type:
                results.setdefault(atom_type, []).append(atom)
            else:
                not_found.append(atom)
        return {"found": len(atoms) - len(not_found), "not_found": not_found, "results": results}

    def _bulk_lookup(self, body: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        template = copy.deepcopy(self._known[NOT_FOUND_VALUE])
        response: dict[str, list[dict[str, Any]]] = {}
        for atom_type, atoms in body.items():
            if not isinstance(atoms, list):  # hashkey_only, return_search_hashkey flags
                continue
            for atom in atoms:
                known = self._file_by_hash.get(atom.lower()) if atom_type == "file" else self._known.get(atom)
                item = copy.deepcopy(known) or {**template, "atom_value": atom}
                # atom_value is the threat's canonical atom, the first hash stored (kept from the real capture);
                # search_phrase is the value that was asked for
                item["search_phrase"] = atom
                if atom in self._item_patches:
                    self._item_patches[atom](item)
                response.setdefault(atom_type, []).append(item)
        return response


@pytest.fixture(autouse=True)
def api(monkeypatch: pytest.MonkeyPatch) -> FakeDatalakeApi:
    """Fake the network for every test, so nothing can ever reach the real Datalake API."""
    fake = FakeDatalakeApi()
    monkeypatch.setattr(HTTPAdapter, "send", lambda _adapter, request, **kwargs: fake.send(request, **kwargs))
    return fake


INTEGRATION_VERSION = 1.0


class SoarPlatformSession(MockSession[MockRequest, MockResponse, None]):
    """Answers the SOAR platform calls made by the SDK (not Datalake calls).

    create_api_client reads the integration version from the platform to build the User-Agent.
    """

    def get_routed_functions(self) -> Iterable[RouteFunction[requests.Response]]:
        return [self.integration_version_endpoint]

    @router.get(r"/api/external/v1/sdk/GetIntegrationVersion/.*")
    def integration_version_endpoint(self, request: MockRequest) -> MockResponse:
        return MockResponse(content=INTEGRATION_VERSION, status_code=200)


@pytest.fixture(autouse=True)
def sdk_session(monkeypatch: pytest.MonkeyPatch) -> SoarPlatformSession:
    """Replaces the framework's route-less SDK session with one that knows the integration version call."""
    session = SoarPlatformSession()
    monkeypatch.setattr(SiemplifyBase, "create_session", lambda *_: session)
    return session


@pytest.fixture(autouse=True)
def reset_sdk_throttle() -> None:
    """The SDK throttles requests with module-level state: start every test with a clean slate."""
    from datalake.common.throttler import THROTTLE_QUEUE

    THROTTLE_QUEUE.clear()


@pytest.fixture(autouse=True)
def convert_entities(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn the entity dicts given to set_metadata into MockEntity objects."""
    import integration_testing.set_meta as set_meta_module

    def _wrap(original):
        def patched(entities):
            if entities and isinstance(entities[0], dict):
                entities = [
                    MockEntity(e["identifier"], e["entity_type"], dict(e.get("additional_properties", {})))
                    for e in entities
                ]
            return original(entities)

        return patched

    for name in ("_get_entities_path_and_fn", "_get_entities_path_and_fn_2"):
        monkeypatch.setattr(set_meta_module, name, _wrap(getattr(set_meta_module, name)))


@pytest.fixture(autouse=True)
def mock_update_entities(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """update_entities is not provided by integration_testing."""
    mock = MagicMock(return_value=None)
    monkeypatch.setattr("soar_sdk.SiemplifyAction.SiemplifyAction.update_entities", mock)
    return mock
