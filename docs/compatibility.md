# App and runbook compatibility

[Back to README](../README.md)

## Supported version pairs

| SOAR app | Runbook start method | Azure runbook |
|---|---|---|
| 1.0.0 | Webhook | 1.0.0 |
| 1.1.0 | Webhook | 1.1.0 |
| 1.1.1 | Webhook (default) | 1.1.0 or 1.1.1 |
| 1.1.1 | Azure REST API | 1.1.1 |

When upgrading the app from 1.1.0 to 1.1.1, you can keep the existing runbook and
webhook URL if you continue to use Webhook. To switch to Azure REST API, publish
runbook 1.1.1 before changing the asset's start method. Installing the app does
not update the runbook in Azure.

**Test Connectivity** reports the app and runbook versions separately. It does
not warn about the supported 1.1.1 app / 1.1.0 runbook pairing when using Webhook.
Other version mismatches or unavailable version information produce a warning
if the connectivity check succeeds. Compare the reported runbook build ID with
`$RunbookBuildId` in the shipped runbook to identify the installed build.

## First installation

Create a new asset, follow the [install order](installation.md#install-order), and
run [Test Connectivity](installation.md#7-create-and-test-the-soar-asset) on the exact app/runbook pair.
