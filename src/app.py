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
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
from soar_sdk.app import App
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.meta.actions import ActionLock
from soar_sdk.params import Param, Params

from .firepower import OWNED_BLOCKS_KEY, Asset, connect, network_literal, read_ownership

app = App(
    name="Cisco Firepower",
    app_type="firewall",
    logo="logo_cisco.svg",
    logo_dark="logo_cisco_dark.svg",
    product_vendor="Cisco Systems",
    product_name="Cisco Firepower",
    publisher="Splunk",
    appid="F501CF42-46D4-4023-A156-208640865AA8",
    fips_compliant=True,
    asset_cls=Asset,
)

logger = getLogger()


@app.test_connectivity()
def test_connectivity(asset: Asset) -> None:
    """Validate the asset configuration for connectivity"""
    logger.progress("Testing connectivity")
    with connect(asset, force_login=True) as client:
        client.find_group()
    logger.progress("Connectivity test passed")


class ListNetworksOutput(ActionOutput):
    network: str = OutputField(
        cef_types=["ip", "ip network"],
        column_name="Blocked Network",
        example_values=["10.10.10.10", "10.10.0.0/16"],
    )


class ListNetworksSummary(ActionOutput):
    total_routes: int = OutputField(example_values=[2])


@app.action(
    description="Lists currently blocked networks",
    action_type="investigate",
    read_only=True,
    render_as="table",
    summary_type=ListNetworksSummary,
)
def list_networks(
    params: Params, soar: SOARClient[ListNetworksSummary], asset: Asset
) -> list[ListNetworksOutput]:
    with connect(asset) as client:
        outputs = [
            ListNetworksOutput(network=literal["value"])
            for literal in client.group_literals(client.find_group())
        ]
    soar.set_summary(ListNetworksSummary(total_routes=len(outputs)))
    soar.set_message(f"Total routes: {len(outputs)}")
    return outputs


class BlockIpParams(Params):
    ip: str = Param(
        description="IP/network to block (X.X.X.X/NM)",
        primary=True,
        cef_types=["ip", "ip network"],
        column_name="IP",
    )


class UnblockIpParams(Params):
    ip: str = Param(
        description="IP/network to unBlock (X.X.X.X/NM)",
        primary=True,
        cef_types=["ip", "ip network"],
        column_name="IP",
    )


def change_block(ip: str, asset: Asset, *, add: bool) -> ActionResult:
    try:
        literal = network_literal(ip)
        value = literal["value"]
        with connect(asset) as client:
            group_id = client.find_group()
            installation_id, owned = read_ownership(asset)
            if not add and value not in owned:
                raise ActionFailure(
                    f"Refusing to unblock {value}: the entry was not created by this asset on this SOAR installation"
                )
            changed = client.update_literal(group_id, literal, add=add)
            if add and changed and value not in owned:
                owned.append(value)
                asset.cache_state[OWNED_BLOCKS_KEY] = {
                    "installation_id": installation_id,
                    "values": owned,
                }
            client.deploy(group_id)
            if not add:
                owned.remove(value)
                asset.cache_state[OWNED_BLOCKS_KEY] = {
                    "installation_id": installation_id,
                    "values": owned,
                }
    except ActionFailure as exc:
        return ActionResult(status=False, message=str(exc), param={"ip": ip})

    if changed:
        verb = "added" if add else "deleted"
        message = f"Successfully {verb} {value}"
    else:
        presence = "already present" if add else "not present"
        message = f"{value} is {presence} in the blocklist; pending configuration was deployed"
    return ActionResult(status=True, message=message, param={"ip": ip})


@app.action(
    description="Blocks an IP network",
    action_type="contain",
    render_as="table",
    output_class=ActionOutput,
    lock=ActionLock(),
)
def block_ip(params: BlockIpParams, asset: Asset):
    return change_block(params.ip, asset, add=True)


@app.action(
    description="Unblocks an IP network",
    action_type="correct",
    render_as="table",
    output_class=ActionOutput,
    lock=ActionLock(),
)
def unblock_ip(params: UnblockIpParams, asset: Asset):
    return change_block(params.ip, asset, add=False)


class MakeRequestParams(Params):
    endpoint: str = Param(
        description="Relative FMC API path with optional query string. Use {domainUUID} for the configured domain.",
        primary=True,
    )


class MakeRequestOutput(ActionOutput):
    status_code: int = OutputField(example_values=[200])
    body: str


@app.action(
    description="Send a GET request to the configured FMC API",
    read_only=True,
    render_as="json",
)
def make_request(params: MakeRequestParams, asset: Asset) -> MakeRequestOutput:
    with connect(asset) as client:
        response = client.get_endpoint(params.endpoint)
    return MakeRequestOutput(status_code=response.status_code, body=response.text)


if __name__ == "__main__":
    app.cli()
