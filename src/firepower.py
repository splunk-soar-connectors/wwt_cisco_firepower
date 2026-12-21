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
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import unquote

import httpx2
from netaddr import ZEROFILL, AddrFormatError, IPAddress, IPNetwork
from soar_sdk.asset import AssetField, BaseAsset
from soar_sdk.exceptions import ActionFailure

LOGIN_ENDPOINT = "/api/fmc_platform/v1/auth/generatetoken"
DEPLOYMENT_POLL_INTERVAL = 6
DEPLOYMENT_POLL_TIMEOUT = 600
MAX_NETWORK_GROUP_PAGES = 2000
OWNED_BLOCKS_KEY = "owned_blocks"


class Asset(BaseAsset):
    firepower_host: str = AssetField(description="Device IP/Hostname")
    verify_server_cert: bool = AssetField(
        description="Verify server certificate", required=False, default=True
    )
    username: str = AssetField(description="User with access to the Firepower node")
    password: str = AssetField(description="Password", sensitive=True)
    domain_name: str = AssetField(description="Firepower Domain")
    network_group_object: str = AssetField(description="Network Group Object")


def network_literal(value: str) -> dict[str, str]:
    try:
        address, separator, mask = value.lower().partition("/")
        ip = IPAddress(address, flags=ZEROFILL)
        normalized = f"{ip}{separator}{mask}"
        network = IPNetwork(normalized)
        if network.network != network.ip or "." in mask:
            normalized = str(network.cidr)
        is_host = not separator or network.prefixlen == (32 if ip.version == 4 else 128)
    except (AddrFormatError, ValueError, TypeError) as exc:
        raise ActionFailure(f"Invalid IP: {value}") from exc
    return {"type": "Host" if is_host else "Network", "value": normalized}


@contextmanager
def connect(asset: Asset, *, force_login: bool = False) -> Iterator["FirepowerClient"]:
    with httpx2.Client(
        base_url=f"https://{asset.firepower_host}",
        verify=asset.verify_server_cert,
        timeout=30,
        headers={"Accept": "application/json"},
        follow_redirects=False,
    ) as session:
        client = FirepowerClient(asset, session)
        client.authenticate(force=force_login)
        yield client


class FirepowerClient:
    def __init__(self, asset: Asset, session: httpx2.Client) -> None:
        self.asset = asset
        self.session = session
        self.domain_uuid = ""

    @property
    def domain_path(self) -> str:
        return f"/api/fmc_config/v1/domain/{self.domain_uuid}"

    def authenticate(self, *, force: bool = False) -> None:
        scope = [
            self.asset.firepower_host,
            self.asset.username,
            self.asset.domain_name.casefold(),
        ]
        try:
            cached = {} if force else self.asset.auth_state.get_all()
        except ValueError:
            cached = {}
        if (
            cached.get("scope") == scope
            and cached.get("token")
            and cached.get("domain_uuid")
        ):
            self.domain_uuid = cached["domain_uuid"]
            self.session.headers["X-auth-access-token"] = cached["token"]
            return

        self.session.headers.pop("X-auth-access-token", None)
        response = self.request(
            "POST", LOGIN_ENDPOINT, auth=(self.asset.username, self.asset.password)
        )
        token = response.headers.get("X-auth-access-token")
        try:
            domains = json.loads(response.headers.get("DOMAINS", ""))
            matches = [
                domain.get("uuid")
                for domain in domains
                if domain.get("name", "").casefold() == scope[-1]
            ]
        except (AttributeError, TypeError, ValueError) as exc:
            raise ActionFailure("Received unexpected response from the server") from exc
        if not token:
            raise ActionFailure("Received unexpected response from the server")
        if len(matches) != 1 or not matches[0]:
            raise ActionFailure(
                "Please provide a valid value in the 'Firepower Domain' parameter"
            )
        self.domain_uuid = matches[0]
        self.session.headers["X-auth-access-token"] = token
        self.asset.auth_state.put_all(
            {"scope": scope, "token": token, "domain_uuid": self.domain_uuid}
        )

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
        auth: tuple[str, str] | None = None,
    ) -> httpx2.Response:
        for attempt in range(2):
            try:
                response = self.session.request(
                    method, path, params=params, json=body, auth=auth
                )
            except httpx2.RequestError as exc:
                raise ActionFailure(f"Error connecting to server. {exc}") from exc
            if response.status_code != httpx2.codes.UNAUTHORIZED or auth or attempt:
                break
            refreshed_domain = self.domain_uuid
            self.authenticate(force=True)
            if self.domain_uuid != refreshed_domain:
                raise ActionFailure(
                    "The Firepower domain changed while refreshing the access token. Retry the action."
                )
        if not response.is_success:
            raise ActionFailure(
                f"Error from server. Status Code: {response.status_code} Data from server: {response.text}"
            )
        return response

    def json_object(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self.request(method, path, params=params, body=body)
        try:
            result = response.json()
        except ValueError as exc:
            raise ActionFailure(f"Unable to parse JSON response. {exc}") from exc
        if not isinstance(result, dict) or not result:
            raise ActionFailure(
                f"Status code: {response.status_code}. Received empty or invalid response from the server"
            )
        return result

    def find_group(self) -> str:
        limit = 50
        path = f"{self.domain_path}/object/networkgroups"
        for page in range(MAX_NETWORK_GROUP_PAGES):
            response = self.json_object(
                "GET", path, params={"limit": limit, "offset": page * limit}
            )
            for item in response.get("items", []):
                if item["name"] == self.asset.network_group_object:
                    return item["id"]
            if not response.get("paging", {}).get("next"):
                raise ActionFailure(
                    "Please provide a valid value in the 'Network Group Object' parameter"
                )
        raise ActionFailure(
            f"Network group object not found after scanning {MAX_NETWORK_GROUP_PAGES} pages; aborting the lookup"
        )

    def group_literals(self, group_id: str) -> list[dict[str, str]]:
        return self.json_object(
            "GET", f"{self.domain_path}/object/networkgroups/{group_id}"
        ).get("literals", [])

    def update_literal(
        self, group_id: str, literal: dict[str, str], *, add: bool
    ) -> bool:
        if (literal in self.group_literals(group_id)) == add:
            return False
        self.json_object(
            "PUT",
            f"{self.domain_path}/object/networkgroups/{group_id}",
            body={"id": group_id, "type": "NetworkGroup", "literals": [literal]},
            params={"action": "add" if add else "remove"},
        )
        return True

    def deploy(self, group_id: str) -> None:
        path = f"{self.domain_path}/deployment/deployabledevices"
        response = self.json_object(
            "GET", path, params={"limit": 100, "expanded": "true"}
        )
        device_ids = [
            item["device"]["id"]
            for item in response.get("items") or []
            if self.has_pending_change(path, item["device"]["id"], group_id)
        ]
        if not device_ids:
            return
        response = self.json_object(
            "POST",
            f"{self.domain_path}/deployment/deploymentrequests",
            body={
                "type": "DeploymentRequest",
                "version": "0",
                "forceDeploy": False,
                "ignoreWarning": False,
                "deviceList": device_ids,
            },
        )
        task_id = ((response.get("metadata") or {}).get("task") or {}).get("id")
        if not task_id:
            raise ActionFailure(
                "Deployment request returned no task ID; deployment outcome is unknown"
            )
        self.poll_deployment(task_id)

    def has_pending_change(self, path: str, device_id: str, group_id: str) -> bool:
        try:
            response = self.json_object(
                "GET",
                f"{path}/{device_id}/pendingchanges",
                params={"expanded": "true", "filter": f"EntityUUID:{group_id}"},
            )
        except ActionFailure as exc:
            raise ActionFailure(
                f"Unable to verify pending changes for device {device_id}: {exc}"
            ) from exc
        items = response.get("items")
        paging = response.get("paging")
        if (
            "items" not in response
            and isinstance(paging, dict)
            and type(paging.get("count")) is int
            and paging["count"] == 0
        ):
            return False
        if not isinstance(items, list):
            raise ActionFailure(
                f"Received invalid pending changes for device {device_id}"
            )
        return any(
            str(item.get("entityUUID", "")).casefold() == group_id.casefold()
            for item in items
        )

    def poll_deployment(self, task_id: str) -> None:
        path = f"{self.domain_path}/job/taskstatuses/{task_id}"
        deadline = time.monotonic() + DEPLOYMENT_POLL_TIMEOUT
        while time.monotonic() < deadline:
            try:
                response = self.json_object("GET", path)
            except ActionFailure as exc:
                raise ActionFailure(
                    f"Failed to retrieve deployment task {task_id}: {exc}"
                ) from exc
            status = str(response.get("status", "")).upper()
            if status == "DEPLOYED":
                return
            if status in {"FAILED", "ABORTED"}:
                raise ActionFailure(
                    f"Deployment task {task_id} ended with status {status}: {response.get('message', '')}"
                )
            time.sleep(DEPLOYMENT_POLL_INTERVAL)
        raise ActionFailure(
            f"Timed out waiting for deployment task {task_id}; deployment outcome is unknown"
        )

    def get_endpoint(self, endpoint: str) -> httpx2.Response:
        endpoint = endpoint.replace("{domainUUID}", self.domain_uuid)
        path = unquote(endpoint.partition("?")[0])
        parts = path.rstrip("/").casefold().split("/")
        api_prefix = parts[2:4]
        if (
            not endpoint.startswith("/api/")
            or not re.fullmatch(r"/api/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+/?", path)
            or any(part in {".", "..", ""} for part in parts[1:])
            or any(char.isspace() or not char.isprintable() for char in endpoint)
            or "#" in endpoint
            or api_prefix
            not in (
                ["fmc_config", "v1"],
                ["fmc_platform", "v1"],
                ["fmc_troubleshoot", "v1"],
            )
            or parts[4:5] == ["auth"]
        ):
            raise ActionFailure("Enter a relative FMC API endpoint starting with /api/")
        if parts[4:5] == ["domain"] and parts[5:6] != [self.domain_uuid.casefold()]:
            raise ActionFailure(
                "The endpoint must use the asset's configured Firepower domain"
            )
        return self.request("GET", endpoint)


def read_ownership(asset: Asset) -> tuple[str, list[str], dict[str, list[str]]]:
    state = asset.cache_state
    # The SDK partitions new state. Ownership from v4.0 lives in the same
    # backing store at the top level and must survive an in-place upgrade.
    try:
        installation_id = state.backend.get_product_installation_id()
    except Exception as exc:
        raise ActionFailure(
            f"Unable to identify this SOAR installation: {exc}"
        ) from exc
    if not installation_id:
        raise ActionFailure("Unable to identify this SOAR installation")

    ownership = state.get(OWNED_BLOCKS_KEY)
    if ownership is None:
        legacy_state = state.backend.load_state()
        if legacy_state is None:
            raise ActionFailure("Unable to load ownership state for this asset")
        ownership = legacy_state.get(OWNED_BLOCKS_KEY)
        if (
            not isinstance(ownership, dict)
            or ownership.get("installation_id") != installation_id
        ):
            ownership = {"installation_id": installation_id, "values": []}
        state[OWNED_BLOCKS_KEY] = ownership

    if (
        not isinstance(ownership, dict)
        or ownership.get("installation_id") != installation_id
    ):
        return installation_id, [], {}
    values = ownership.get("values")
    pending_unblocks = ownership.get("pending_unblocks")
    return (
        installation_id,
        values.copy() if isinstance(values, list) else [],
        pending_unblocks.copy() if isinstance(pending_unblocks, dict) else {},
    )
