# Security and data handling

[Back to README](../README.md)

## Identities and credentials

### Azure Automation access

The SOAR asset uses a Microsoft Entra app registration to read Azure Automation
job status and output in either mode. Assign a custom Azure RBAC role to its
service principal at the **Automation Account** scope. The required Actions are:

| Azure RBAC Action | Webhook | Azure REST API |
|---|---|---|
| `Microsoft.Automation/automationAccounts/jobs/read` | Required | Required |
| `Microsoft.Automation/automationAccounts/jobs/output/read` | Required | Required |
| `Microsoft.Automation/automationAccounts/jobs/write` | Not needed | Required |

In Webhook mode, possession of the token-bearing URL authorizes the start. In
REST mode, the Entra app's access token authorizes the start. See the
[installation guide](installation.md#3-create-an-azure-job-reader-role) for role setup.

### Exchange Online access

In both modes, the runbook signs in to Exchange Online with the Automation
Account's **system-assigned managed identity**. Grant it the `Exchange.ManageAsApp`
application role and add its service principal to an Exchange role group that
permits listing, exporting, releasing, and denying release requests for
quarantined messages. See [Grant Exchange permissions](installation.md#2-grant-exchange-permissions)
for the cmdlets and role setup. Successful Azure job access does not prove
Exchange authorization. The Entra app's client secret is not used for Exchange.

### Credential storage

The app declares the **client secret value** and the **token-bearing webhook URL**
as sensitive asset fields using the [Splunk SOAR SDK](https://help.splunk.com/en/splunk-soar/soar-cloud/develop-apps/develop-apps/develop-an-app-using-the-splunk-soar-sdk).
SOAR manages their storage in the protected asset configuration; the app does
not maintain a separate credential store. Keep these values out of playbooks,
logs, issues, and Git.

## Transport

- **Webhook:** The app sends an HTTPS `POST` to the [Azure Automation webhook URL](https://learn.microsoft.com/en-us/azure/automation/automation-webhooks).
  The URL contains the credential; no OAuth token is used for this request.
- **Azure REST API:** The app sends an HTTPS `PUT` to the [Azure Automation Job Create API](https://learn.microsoft.com/en-us/rest/api/automation/job/create)
  with a Microsoft Entra bearer access token and the published runbook name.

Both modes use a Microsoft Entra access token to [read job status](https://learn.microsoft.com/en-us/rest/api/automation/job/get)
and [retrieve job output](https://learn.microsoft.com/en-us/rest/api/automation/job/get-output)
over HTTPS. The app verifies Azure TLS certificates and does not follow redirects
on these requests. No asset option disables certificate validation. Native SOAR
calls follow the platform TLS policy.

## Quarantined content

Through the Splunk SOAR SDK, the app creates a SOAR event (container) and saves
the configured mail fields as one or more artifacts. It attaches the original
EML and extracted attachments to the event as files in the SOAR Vault. See
[Email import](ingestion.md) for the artifact layouts and stored fields.

Original mail and attachments can contain malware or personal data. Restrict access to SOAR containers, the Vault, app state and Azure job output, and apply retention and backup policies to each. The MIME parser is bounded ([limits](ingestion.md#limits)) but is not an antivirus boundary. Check your sandbox's submission and privacy policy before sending mail to an analyzer.

### Protected job output

![SOAR sends the job's public key to the runbook. The runbook writes encrypted records and the wrapped AES key to Azure job output. SOAR retrieves the output over HTTPS and decrypts it using its private key.](images/protected-job-output.svg)

HTTPS protects the connection. In addition, the runbook encrypts mail-bearing
list and export records before writing them to Azure job output. SOAR creates a fresh RSA key pair per job; the start request carries the public key, never the private key. The runbook wraps a new AES-256 key with RSA-OAEP-SHA-256 and uses AES-GCM for each record. Missing, altered, or reordered records are rejected; there is no plaintext fallback. The app verifies the original EML digest after reassembling a chunked export.

This protects against readers of stored job output, not operators who can change the runbook or compromise either endpoint. Azure still sees job timing, sizes/count of encrypted records, and request metadata (action, organization, and the quarantine identity for an export). Reconcile and disposition can still report identities, statuses and bounded errors. Existing plaintext output from older jobs is not retroactively protected.

Check effective Azure access at the account, resource-group and subscription scopes, including inherited and group assignments. A principal with job output or stream read access can read the records, and other runbooks in the same account may emit unprotected output. Prefer a dedicated account with the [scoped reader role](installation.md#3-create-an-azure-job-reader-role). Azure Automation documents up to 30 days of native job-log retention; forwarded diagnostic logs follow the destination's separate retention and access policy. See [Azure limits](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits#automation-limits) and [diagnostic log forwarding](https://learn.microsoft.com/en-us/azure/automation/automation-manage-send-joblogs-log-analytics).

## Disposition safety

Release and Deny apply only to messages for which a recipient has requested release (`ReleaseStatus = Requested`). The app reports success only after Exchange confirms the expected outcome. Writes are never retried automatically. Follow [uncertain outcomes](operations.md#timeouts-and-uncertain-outcomes) before starting another action, and never clear app state to force processing.

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).
