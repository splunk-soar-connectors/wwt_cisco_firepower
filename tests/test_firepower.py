# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src import app as actions
from src.firepower import OWNED_BLOCKS_KEY, Asset, FirepowerClient, network_literal

DOMAIN = "f5ce5fe9-5d0e-45b3-84fe-df9d1c3c359b"
GROUP = "group"
IP = "192.0.2.42"


class MemoryState(dict):
    def __init__(self, backend=None):
        super().__init__()
        self.backend = backend

    def get_all(self):
        return dict(self)

    def put_all(self, value):
        self.clear()
        self.update(value)


@pytest.fixture
def asset():
    asset = Asset(
        firepower_host="fmc.example.test",
        username="api-user",
        password="test-value",  # pragma: allowlist secret
        domain_name="Global",
        network_group_object="Blocklist",
    )
    asset._auth_state = MemoryState()
    asset._cache_state = MemoryState(
        SimpleNamespace(
            get_product_installation_id=lambda: "current-install",
            load_state=lambda: {},
        )
    )
    return asset


@pytest.mark.parametrize(
    ("value", "kind", "normalized"),
    [
        ("192.000.002.042", "Host", IP),
        ("192.0.2.42/24", "Network", "192.0.2.0/24"),
        ("192.0.2.42/255.255.255.0", "Network", "192.0.2.0/24"),
        ("2001:0DB8:0000::1", "Host", "2001:db8::1"),
        ("2001:db8::1/128", "Host", "2001:db8::1/128"),
    ],
)
def test_normalizes_legacy_network_literals(value, kind, normalized):
    assert network_literal(value) == {"type": kind, "value": normalized}


def test_invalid_ip_has_legacy_message():
    with pytest.raises(ActionFailure, match=r"Invalid IP: 192\.0\.2\.42:8080"):
        network_literal("192.0.2.42:8080")


def test_make_request_authenticates_and_refreshes_a_stale_token(asset):
    asset.auth_state.put_all(
        {
            "scope": [asset.firepower_host, asset.username, "global"],
            "token": "expired",
            "domain_uuid": DOMAIN,
        }
    )
    requests = []

    def handle(request):
        requests.append(request)
        if request.method == "POST":
            assert request.headers["authorization"].startswith("Basic ")
            assert "x-auth-access-token" not in request.headers
            return httpx2.Response(
                204,
                headers={
                    "X-auth-access-token": "fresh",
                    "DOMAINS": json.dumps([{"name": "Global", "uuid": DOMAIN}]),
                },
            )
        assert request.url.host == asset.firepower_host
        assert request.url.params["limit"] == "25"
        if request.headers["x-auth-access-token"] == "expired":
            return httpx2.Response(401)
        assert request.headers["x-auth-access-token"] == "fresh"
        return httpx2.Response(200, json={"items": []})

    with httpx2.Client(
        base_url=f"https://{asset.firepower_host}",
        transport=httpx2.MockTransport(handle),
    ) as session:
        client = FirepowerClient(asset, session)
        client.authenticate()
        response = client.get_endpoint(
            "/api/fmc_config/v1/domain/{domainUUID}/devices/devicerecords?limit=25"
        )

    assert [request.method for request in requests] == ["GET", "POST", "GET"]
    assert response.json() == {"items": []}
    assert asset.auth_state["token"] == "fresh"


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://another.example.test/api/fmc_config/v1",
        "//another.example.test/api/fmc_config/v1",
        "/api/fmc_platform/v1/%61uth/generatetoken",
        "/api/fmc_config/v1/%2e%2e/fmc_platform/v1/auth/generatetoken",
        "/api/fmc_config/v1/domain/another-domain/devices/devicerecords",
    ],
)
def test_make_request_rejects_paths_outside_the_asset_api(asset, endpoint):
    def unexpected_request(request):
        pytest.fail(f"Unexpected request to {request.url}")

    with httpx2.Client(transport=httpx2.MockTransport(unexpected_request)) as session:
        client = FirepowerClient(asset, session)
        client.domain_uuid = DOMAIN
        with pytest.raises(
            ActionFailure,
            match=r"(relative FMC API endpoint|configured Firepower domain)",
        ):
            client.get_endpoint(endpoint)


def test_existing_owned_block_survives_upgrade_and_failed_deployment(
    asset, monkeypatch
):
    asset.cache_state.backend.load_state = lambda: {
        OWNED_BLOCKS_KEY: {"installation_id": "current-install", "values": [IP]},
    }
    client = Mock(spec=FirepowerClient)
    client.find_group.return_value = GROUP
    client.update_literal.return_value = True
    client.group_literals.return_value = []
    client.deploy.side_effect = [ActionFailure("Deployment failed"), None]

    @contextmanager
    def mock_connect(asset):
        yield client

    monkeypatch.setattr(actions, "connect", mock_connect)
    params = actions.UnblockIpParams(ip=IP)
    failure = actions.unblock_ip.__wrapped__(params, asset)
    assert not failure.get_status()
    assert "Deployment failed" in failure.get_message()
    assert failure.get_param() == {"ip": IP}
    assert asset.cache_state[OWNED_BLOCKS_KEY]["values"] == []
    assert IP in asset.cache_state[OWNED_BLOCKS_KEY]["pending_unblocks"]

    success = actions.unblock_ip.__wrapped__(params, asset)
    assert success.get_status()
    assert success.get_param() == {"ip": IP}
    assert success.get_data() == []
    assert asset.cache_state[OWNED_BLOCKS_KEY]["values"] == []
    assert asset.cache_state[OWNED_BLOCKS_KEY]["pending_unblocks"] == {}
    client.update_literal.assert_called_once()
    assert client.deploy.call_count == 2


def test_unblock_rejects_ownership_copied_from_another_installation(asset, monkeypatch):
    asset.cache_state.backend.load_state = lambda: {
        OWNED_BLOCKS_KEY: {"installation_id": "other-install", "values": [IP]},
    }
    client = Mock(spec=FirepowerClient)

    @contextmanager
    def mock_connect(asset):
        yield client

    monkeypatch.setattr(actions, "connect", mock_connect)
    failure = actions.unblock_ip.__wrapped__(actions.UnblockIpParams(ip=IP), asset)
    assert not failure.get_status()
    assert (
        "was not created by this asset on this SOAR installation"
        in failure.get_message()
    )
    client.update_literal.assert_not_called()


def test_unblock_retry_preserves_literal_recreated_by_another_operator(
    asset, monkeypatch
):
    asset.cache_state[OWNED_BLOCKS_KEY] = {
        "installation_id": "current-install",
        "values": [IP],
    }
    client = Mock(spec=FirepowerClient)
    client.find_group.return_value = GROUP
    client.update_literal.return_value = True
    client.deploy.side_effect = ActionFailure("Deployment failed")

    @contextmanager
    def mock_connect(asset):
        yield client

    results = []
    monkeypatch.setattr(actions, "connect", mock_connect)
    monkeypatch.setattr(actions.app.actions_manager, "add_result", results.append)
    params = actions.UnblockIpParams(ip=IP)
    assert not actions.unblock_ip(params, asset=asset)
    assert "Deployment failed" in results[-1].get_message()

    client.group_literals.return_value = [{"type": "Host", "value": IP}]
    assert not actions.unblock_ip(params, asset=asset)
    assert "entry was recreated" in results[-1].get_message()
    assert results[-1].get_param() == {"ip": IP}
    assert asset.cache_state[OWNED_BLOCKS_KEY]["pending_unblocks"] == {}
    client.update_literal.assert_called_once()
    client.deploy.assert_called_once_with(GROUP)


@pytest.mark.parametrize(
    ("literals", "succeeded", "data", "summary"),
    [
        ([], True, [], {"total_routes": 0}),
        ([{"value": IP}], True, [{"network": IP}], {"total_routes": 1}),
        ([{"value": IP}, {}], False, [{"network": IP}], {}),
    ],
)
def test_list_networks_serializes_valid_rows(
    asset, monkeypatch, literals, succeeded, data, summary
):
    client = Mock(spec=FirepowerClient)
    client.find_group.return_value = GROUP
    client.group_literals.return_value = literals

    @contextmanager
    def mock_connect(asset):
        yield client

    results = []
    soar = Mock()
    soar.get_message.return_value = ""
    soar.get_summary.side_effect = lambda: (
        soar.set_summary.call_args.args[0] if soar.set_summary.called else None
    )
    monkeypatch.setattr(actions, "connect", mock_connect)
    monkeypatch.setattr(actions.app.actions_manager, "add_result", results.append)

    assert actions.list_networks(actions.Params(), soar=soar, asset=asset) == succeeded
    assert results[0].get_data() == data
    assert results[0].get_summary() == summary
    if not succeeded:
        assert (
            results[0].get_message()
            == "An error occurred while processing the networks"
        )


def test_deploy_skips_devices_with_empty_filtered_changes(asset):
    def handle(request):
        match request.method, request.url.path.split("/")[-1]:
            case "GET", "deployabledevices":
                return httpx2.Response(
                    200,
                    json={
                        "items": [
                            {"device": {"id": "unrelated"}},
                            {"device": {"id": "matching"}},
                        ]
                    },
                )
            case "GET", "pendingchanges":
                assert request.url.params["filter"] == f"EntityUUID:{GROUP}"
                if "/unrelated/" in request.url.path:
                    return httpx2.Response(
                        200, json={"links": {}, "paging": {"count": 0}}
                    )
                return httpx2.Response(200, json={"items": [{"entityUUID": GROUP}]})
            case "POST", "deploymentrequests":
                assert json.loads(request.content)["deviceList"] == ["matching"]
                return httpx2.Response(
                    202, json={"metadata": {"task": {"id": "deployment-id"}}}
                )
            case "GET", "deployment-id":
                return httpx2.Response(200, json={"status": "DEPLOYED"})
            case _:
                pytest.fail(f"Unexpected request to {request.url}")

    with httpx2.Client(
        base_url=f"https://{asset.firepower_host}",
        transport=httpx2.MockTransport(handle),
    ) as session:
        client = FirepowerClient(asset, session)
        client.domain_uuid = DOMAIN
        client.deploy(GROUP)
