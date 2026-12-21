**Unreleased**

* Migrate the Cisco Firepower connector to Splunk SOAR SDK 10.1.1. The app ID, package name, asset fields, existing action identifiers, and playbook result fields for blocked networks, route counts, and IP inputs are preserved. Existing block ownership is carried forward on the same asset and SOAR installation.
* The SDK package requires Splunk SOAR 7.0.0 or later and declares Python 3.13 and 3.15 support. Test connectivity returns the SDK message `Test connectivity successful`.
* The generated manifest omits the legacy undo links, table titles and dimensions, and the Status table column for block and unblock. Status and messages remain available in action results. It also omits the legacy empty data and summary declarations for block and unblock. The SDK supplies standard status examples and omits the legacy examples for IP input and action messages.
* Add the read-only `make request` action for FMC REST GET endpoints. It returns a numeric HTTP status and the response body as text.
* Accept the zero-count FMC pending-changes response when it omits the item list. Deployments still require a pending change for the configured group.
