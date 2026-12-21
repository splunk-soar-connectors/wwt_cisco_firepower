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
    output_class=ListNetworksOutput,
    summary_type=ListNetworksSummary,
)
def list_networks(params: Params, soar: SOARClient[ListNetworksSummary], asset: Asset):
    outputs = []
    with connect(asset) as client:
        for literal in client.group_literals(client.find_group()):
            network = literal.get("value") if isinstance(literal, dict) else None
            if not isinstance(network, str):
                failure = ActionResult(
                    status=False,
                    message="An error occurred while processing the networks",
                    param=params.model_dump(),
                )
                for output in outputs:
                    failure.add_data(output.model_dump())
                return failure
            outputs.append(ListNetworksOutput(network=network))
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
            installation_id, owned, pending_unblocks = read_ownership(asset)
            ownership = {
                "installation_id": installation_id,
                "values": owned,
                "pending_unblocks": pending_unblocks,
            }
            target = [
                asset.firepower_host.casefold(),
                asset.domain_name.casefold(),
                group_id,
            ]
            changed = False
            if not add and value not in owned:
                if pending_unblocks.get(value) != target:
                    raise ActionFailure(
                        f"Refusing to unblock {value}: the entry was not created by this asset on this SOAR installation"
                    )
                # A retry may finish deployment of a removed literal. A new
                # literal with the same value could belong to someone else.
                if literal in client.group_literals(group_id):
                    del pending_unblocks[value]
                    asset.cache_state[OWNED_BLOCKS_KEY] = ownership
                    raise ActionFailure(
                        f"Refusing to unblock {value}: the entry was recreated after removal"
                    )
            else:
                changed = client.update_literal(group_id, literal, add=add)
                if not add:
                    owned.remove(value)
                    pending_unblocks[value] = target
                    asset.cache_state[OWNED_BLOCKS_KEY] = ownership
                elif changed:
                    if value not in owned:
                        owned.append(value)
                    pending_unblocks.pop(value, None)
                    asset.cache_state[OWNED_BLOCKS_KEY] = ownership
            client.deploy(group_id)
            if not add:
                del pending_unblocks[value]
                asset.cache_state[OWNED_BLOCKS_KEY] = ownership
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
