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
