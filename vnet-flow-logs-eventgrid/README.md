[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FPaloAltoNetworks%2Fcortex-azure-functions%2Fmaster%2Fvnet-flow-logs-eventgrid%2Farm_template%2Fprivate_storage.json)


## Cortex Azure VNET Flow Logs Collector
This repository contains an Azure Function that collects VNET Flow Logs from Azure and forwards them to Cortex. The Azure Function is deployed using an ARM template that creates all the necessary Azure resources such as a private storage account (for internal usage), a private Event Hub, private endpoints, and subnets.

*Please note that this Azure Function uses the **P0v3 App Service Premium plan** for optimal performance and advanced features, such as virtual network integration. The premium plan is required to enable the Azure Function to securely access its private resources through virtual network integration, ensuring that the communication remains within the designated virtual network.*

### Prerequisites
Before deploying the Azure Function, ensure you have the following:

- Azure subscription with permissions to deploy ARM templates and create the required resources
- **Owner** (or Contributor + User Access Administrator) on the collector's resource group **and** on the storage account's resource group. The template creates role assignments in both.
- Cortex HTTP endpoint and Cortex access token

### Deployment
To deploy the Azure Function and the required resources, follow these steps:

1. Click the "Deploy to Azure" button above.

2. Fill in the required parameters in the Azure Portal:

   * **uniqueName**: A unique name for the Azure Function.
   * **cortexAccessToken**: The Cortex access token.
   * **targetStorageAccountResourceGroup**: The name of the resource group where the storage account containing the VNET Flow Logs was created.
   * **targetStorageAccountName**: The name of the Azure Storage Account from which you want to capture the log blobs.
   * **targetContainerName**: The name of the container that holds the logs you want to forward (default: `insights-logs-flowlogflowevent`).
   * **location**: The region where all the resources will be deployed (leave blank to use the same region as the resource group).
   * **cortexHttpEndpoint**: The Cortex HTTP endpoint.
   * **remotePackage**: The URL of the remote package ZIP file containing the Azure Function code.
   * **existingSystemTopicName**: Leave empty, unless the storage account already has an Event Grid system topic (see below).

3. Click **Review + Create** to review your deployment settings.
4. If the validation passes, click **Create** to start the deployment process.

### What the template adds to your storage account's resource group
- An **Event Grid system topic** on the storage account (only if it has none), named `cortex-vnet-topic-…` and tagged `cortex-collector: vnet-eventgrid`.
- One **event subscription** named `cortex-vnet-…`. It forwards only `PT1H.json` writes in the flow-log container.
- The **Storage Blob Data Reader** role for the collector, on the storage account. The collector never uses account keys, so you can turn off **Allow storage account key access** on the account.

Nothing else in that resource group is changed, and your data is never modified.

#### Your storage account already has a system topic
Azure allows one system topic per storage account. Enter its name in **existingSystemTopicName**. The template adds only its own subscription. It does not change the topic or your other subscriptions. The topic must be in the storage account's resource group.

That topic needs a **system-assigned identity**. Turn it on in the portal: **Event Grid system topic > Identity > System assigned > On > Save**.

#### Keep in mind
- Do not delete the system topic, our event subscription, or the topic's identity. Collection stops, and Azure drops undelivered events after 24 hours.
- To deploy a second collector on the same storage account, enter the existing topic's name (`cortex-vnet-topic-…`) in **existingSystemTopicName**. A topic created by this template already has a system-assigned identity.
- If the deployment fails on a short-lived error, for example `Managed Identity Authorization Error` while a new role assignment is still applying (up to 10 minutes), run it again with the same parameters.
- If Cortex cannot be reached, the collector keeps retrying and loses nothing. It catches up by itself within about 10 minutes after Cortex is back. Events wait in the Event Hub for up to 7 days; an outage longer than that loses data.

#### Removing the collector
Deleting the collector's resource group does not remove what it added to the storage account's resource group. Delete these by hand:
1. The event subscription `cortex-vnet-…` on the system topic.
2. The **Storage Blob Data Reader** role assignment for the deleted function app, on the storage account.
3. The system topic `cortex-vnet-topic-…`, only if it has no other subscriptions.

### Moving from the previous (blob trigger) collector
Deploy the new collector first, then remove the old one. This order never loses data.

1. **Deploy the new collector** next to the old one, with a new **uniqueName**, using the steps above. Both collectors run for a short time.
2. If your storage account restricts network access, **authorize the new collector's virtual network** on it (see the next section). The new collector has its own virtual network.
3. **Check that the new collector is sending.** In the new function app, open **Log stream** (or the function's **Invocations**). Look for lines like `sent 3 new record(s)`. This normally starts within a few minutes of the deployment.
4. **Delete the old function app** (`cortex-nfl-…`). Wait until it is gone from the resource group.
5. **Delete the rest of the old collector's resources** by name: its App Service plan, internal storage account, virtual network, private endpoints and private DNS zones. If the old collector has its own resource group with nothing else in it, you can delete that resource group instead.

**Expect some duplicate records for about one hour.** Flow-log files that are still being written when you switch are read again from the start by the new collector. Their records from that hour can appear twice in Cortex. Files that start after the switch are sent once. No records are lost.

### Important: Storage Account Network Access Configuration
If your Storage Account restricts public access, you must manually authorize the Collector's Virtual Network to allow the function app to pull flow logs.

**When is this required?** This step is necessary if your Storage Account's public network access is **enabled from selected virtual networks and IP addresses**.

If public network access is **disabled**, a virtual network rule has no effect and the collector cannot read the flow logs. Change it to **Enabled from selected virtual networks and IP addresses**, then do the steps below.

#### Required Steps:
1. In the Azure Portal, go to your Storage Account > **Security + networking** > **Networking**.
2. Locate the **Virtual networks** section.
3. Click **+ Add existing virtual network**.
4. Select the VNET and Subnet created during the Cortex Flow Logs Collector deployment.
5. Click **Add** and then **Save** at the bottom of the page.

> **Note:** It may take 5–10 minutes for the Azure network policy to propagate. Ingestion should begin automatically once the connection is authorized.

### How It Works
Each time Azure writes to a flow-log file (`PT1H.json`), Event Grid sends an event to the collector's private Event Hub. The function reads these events, downloads only the bytes added since its last read, turns each flow record into flow tuples, and sends them to Cortex in compressed batches over HTTPS.

The function saves how far it has read each file in a table in its private storage account. So a file that is written many times is not sent again from the start. If a send fails, the function retries until Cortex is back; at most one batch can then be sent twice.

### Provisioned Azure Resources

The ARM template deploys the following resources into the collector's resource group:

| Resource | Purpose |
|---|---|
| **Storage Account** (private) | Internal use by the Function App: function state and the table that records how far each file was read |
| **Event Hub namespace** (Standard, private) | Holds the flow-log events until the function handles them |
| **Managed identity** (user-assigned) | Lets Event Grid send events to the Event Hub |
| **App Service Plan** (P0v3 Premium) | Hosts the Function App with VNet integration support |
| **Function App** | Runs the log collection and forwarding logic |
| **Virtual Network** | Isolates the Function App and its private resources from the public internet |
| **Private Endpoints** (×5) | Expose the internal storage account (blob, file, queue, table) and the Event Hub within the VNet |
| **Private DNS Zones** (×5) | Enable DNS resolution for the private endpoints within the VNet |
| **Application Insights** + **Log Analytics workspace** | Keep the function's logs and errors for 30 days. Ingestion is capped at 1 GB per day |

The Function App has two functions: `vnet_flow_log_trigger` reads the events, and `checkpoint_cleanup` (a timer, every 6 hours) deletes progress rows of files not written for `CHECKPOINT_RETENTION_DAYS` days.

### Optional tuning (app settings)
The defaults work for most accounts. Change an app setting only to fix a measured problem. The app restarts when you save. A bad value is ignored and the default is used, so check the value after you save it.

| App setting | Default | What it does |
|---|---|---|
| `AzureFunctionsJobHost__extensions__eventHubs__maxEventBatchSize` | `10` (from `host.json`) | Max events per function call. Must be at least `5` (`minEventBatchSize`), or the host does not start |
| `BATCH_SIZE` | `1000` | Flow tuples per Cortex payload |
| `HTTP_MAX_RETRIES` / `RETRY_INTERVAL` | `3` / `2000` (ms) | Quick retries of one Cortex send |
| `CORTEX_CONNECT_TIMEOUT` / `CORTEX_READ_TIMEOUT` | `10` / `120` (s) | Timeouts of one Cortex send |
| `RETRY_MAX_COUNT` | `-1` (forever) | Host retries of a failed batch. A positive number can lose data after that many tries |
| `RETRY_MIN_INTERVAL` / `RETRY_MAX_INTERVAL` | `00:00:10` / `00:10:00` | Wait between host retries (grows from min to max). Format `HH:MM:SS` |
| `CHECKPOINT_RETENTION_DAYS` | `30` | Days before a progress row is deleted |

Any value in `host.json` can be changed the same way: add an app setting named `AzureFunctionsJobHost__` + the JSON path, with `__` between levels. Example: `AzureFunctionsJobHost__functionTimeout` = `06:00:00`. See [Override host.json values](https://learn.microsoft.com/azure/azure-functions/functions-host-json#override-hostjson-values).

### Usage
Once the deployment is complete, the Azure Function will automatically start collecting VNET flow logs from the specified storage account and container. The logs will be forwarded to the configured Cortex HTTP endpoint using the provided access token.

### Troubleshooting

#### No data reaches Cortex
1. **Is the function receiving events?** In the function app, open **Log stream**, or query the `traces` and `exceptions` tables in the collector's Application Insights. Lines with `Processing blob` mean events arrive. A line with `missing app setting(s)` names an empty app setting; set it, and the waiting events are read.
2. **Is Event Grid delivering?** On the system topic, open **Metrics** and check **Delivered Events** and **Delivery Failed Events** for the `cortex-vnet-…` subscription.
3. **Can the function read the storage account?** Errors such as `AuthorizationFailure` or `403` mean the storage account blocks the collector's network. Follow the Network Access steps above. Check that the **Storage Blob Data Reader** role assignment is still on the storage account.
4. **Is the Cortex endpoint or token wrong?** Lines with `send or read failed` show the status code. `401` or `403` points to the `CORTEX_ACCESS_TOKEN` app setting; other codes point to `CORTEX_HTTP_ENDPOINT` or to Cortex itself.

### License
This project is licensed under the MIT License.
