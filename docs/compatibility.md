# App and runbook compatibility

[Back to README](../README.md)

The SOAR app and the Azure runbook share one release version. Matching version labels alone do not prove compatibility, and any combination not listed here is **not verified**.

## Version pair

| SOAR app | Required Azure runbook |
|---|---|
| 1.0.0 | 1.0.0 |
| 1.1.0 | 1.1.0 |
| 1.1.1 | 1.1.1 |

The 1.1.1 source pair is checked by the release build and automated contract tests. Live SOAR-to-Azure validation of this exact pair is **not verified**.

Use the matching runbook and app from the same build. The app installer does not update the runbook in Azure. Other pairings are not verified.

**Test connectivity** warns if the installed app and the runbook report different
release versions or if either version is unavailable. A warning does not change the
connectivity result. Compare the separately reported runbook build ID with the
`$RunbookBuildId` in the shipped runbook. Matching version labels are not proof
that the builds match.

## First installation

Create a new asset, follow the [install order](installation.md#install-order), and
run [Test Connectivity](installation.md#7-create-and-test-the-soar-asset) on the exact app/runbook pair.
