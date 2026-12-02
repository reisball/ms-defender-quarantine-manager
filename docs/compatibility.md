# App and runbook compatibility

[Back to README](../README.md)

## Supported version pairs

| SOAR app | Runbook start method | Azure runbook |
|---|---|---|
| 1.0.0 | Webhook | 1.0.0 |
| 1.1.0 | Webhook | 1.1.0 |
| 1.1.1 | Webhook (default) | 1.1.0 or 1.1.1 |
| 1.1.1 | Azure REST API | 1.1.1 |
| 1.1.2 | Webhook (default) | 1.1.0, 1.1.1, or 1.1.2 |
| 1.1.2 | Azure REST API | 1.1.1 or 1.1.2 |

For a new installation, use the matching app and runbook versions. Existing
assets can keep their runbook when upgrading the app if the pair is listed
above. To switch from runbook 1.1.0 to Azure REST API, publish a supported newer
runbook first. Installing the app does not update the runbook in Azure.

**Test Connectivity** reports the app and runbook versions separately. It does
not warn for the supported pairs listed above.
Other version mismatches or unavailable version information produce a warning
if the connectivity check succeeds. Compare the reported runbook build ID with
`$RunbookBuildId` in the shipped runbook to identify the installed build.

## Polling support in app 1.1.2

The app requires Splunk SOAR 8.7 or later with Python 3.13 and ships with SDK 8.1.1.

| Execution mode | SOAR events | Linked ES findings |
|---|---|---|
| Native SOAR | Scheduled polling and Poll Now | Supported with a linked ES instance |
| Automation Broker (including the internal SOAR Cloud broker) | Scheduled polling and Poll Now | Supported with a linked ES instance |

Do not switch assets with existing import history between native and broker
execution. See [Ingestion](ingestion.md) for details.

## First installation

Create a new asset, follow the [install order](installation.md#install-order), and
run [Test Connectivity](installation.md#7-create-and-test-the-soar-asset) on the exact app/runbook pair.
