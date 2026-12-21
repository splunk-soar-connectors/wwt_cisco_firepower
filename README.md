# Cisco Firepower

Publisher: Splunk <br>
Connector Version: 4.0.0 <br>
Product Vendor: Cisco Systems <br>
Product Name: Cisco Firepower <br>
Minimum Product Version: 7.0.0

This app interfaces with Cisco Firepower devices to add or remove IPs or networks to a Firepower Network Group Object, which is configured with an ACL

## Explanation of the Asset Configuration Parameters

- **Device IP/Hostname:** The IP address or hostname of the Firepower Management Center instance.
- **Verify server certificate:** Verify the FMC HTTPS certificate.
- **User with access to the Firepower node:** FMC username.
- **Password:** FMC password.
- **Firepower Domain:** The FMC domain the actions use.
- **Network Group Object:** The FMC network group used by the block, unblock, and list actions.

## Authentication

Test connectivity fetches a fresh access token and verifies the configured domain and network
group. The app stores access tokens in the SDK's encrypted asset authentication state and
refreshes the token when FMC returns HTTP 401.

## Make request

The `make request` action sends an authenticated GET to the configured FMC host. Supply a
relative API path, including any query string. You can use `{domainUUID}` for the asset's
configured domain. For example:

```text
/api/fmc_config/v1/domain/{domainUUID}/devices/devicerecords?limit=25
```

The action returns the numeric HTTP status code and response body as text. Follow the
vendor's pagination scheme to retrieve additional pages.

## Port Information

The app uses HTTPS on port 443 by default.

### Configuration variables

This table lists the configuration variables required to operate Cisco Firepower. These variables are specified when configuring a Cisco Firepower asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**firepower_host** | required | string | Device IP/Hostname |
**verify_server_cert** | optional | boolean | Verify server certificate |
**username** | required | string | User with access to the Firepower node |
**password** | required | password | Password |
**domain_name** | required | string | Firepower Domain |
**network_group_object** | required | string | Network Group Object |

### Supported Actions

[test connectivity](#action-test-connectivity) - Validate the asset configuration for connectivity <br>
[list networks](#action-list-networks) - Lists currently blocked networks <br>
[block ip](#action-block-ip) - Blocks an IP network <br>
[unblock ip](#action-unblock-ip) - Unblocks an IP network <br>
[make request](#action-make-request) - Send a GET request to the configured FMC API

## action: 'test connectivity'

Validate the asset configuration for connectivity

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'list networks'

Lists currently blocked networks

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.data.\*.network | string | `ip` `ip network` | 10.10.10.10 10.10.0.0/16 |
action_result.summary.total_routes | numeric | | 2 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'block ip'

Blocks an IP network

Type: **contain** <br>
Read only: **False**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**ip** | required | IP/network to block (X.X.X.X/NM) | string | `ip` `ip network` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.ip | string | `ip` `ip network` | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'unblock ip'

Unblocks an IP network

Type: **correct** <br>
Read only: **False**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**ip** | required | IP/network to unBlock (X.X.X.X/NM) | string | `ip` `ip network` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.ip | string | `ip` `ip network` | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'make request'

Send a GET request to the configured FMC API

Type: **generic** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**endpoint** | required | Relative FMC API path with optional query string. Use {domainUUID} for the configured domain. | string | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.endpoint | string | | |
action_result.data.\*.status_code | numeric | | 200 |
action_result.data.\*.body | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
