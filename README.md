# Orange Cyberdefense Datalake CTI integration for Google SecOps

This repository is a fork of the official [Google SecOps content repository](https://github.com/chronicle/content-hub).

- For general documentation about Google SecOps integrations, please refer to the official documentation: https://docs.cloud.google.com/chronicle/docs.
- For specific documentation about our integration, continue to read this document.

## Integration

The **Orange Cyberdefense Datalake CTI** integration brings [Datalake](https://datalake.cert.orangecyberdefense.com), Orange Cyberdefense's Cyber Threat Intelligence platform, into Google SecOps.

### Content

We maintain the code and provide support for this integration.

It contains the following actions:

| Action            | Description |
|-------------------|-------------|
| `Ping`            | Test connectivity with the Datalake API. |
| `Enrich Entities` | Look up supported entities in Datalake and add the results as enrichment (all keys prefixed with `Datalake_`). Parameter `Flag Suspicious Entities` (default: enabled) marks entities as suspicious when their highest risk score reaches the `Suspicious Score Threshold`. |

### Supported entities

| SecOps entity type | Datalake atom type |
|--------------------|--------------------|
| IP Address         | IP                 |
| Domain / Hostname  | Domain             |
| URL                | URL                |
| File Hash          | File               |

## How is this repository organized

- The branch `home` contains this documentation.
- The branch `main` contains a copy of the main branch from the official repository.
- The branch `develop` contains the integration code (`content/response_integrations/third_party/partner/orange_cyberdefense_datalake_cti/`). It is the work-in-progress code for the next release and might not be stable.
- The [GitHub release page](https://github.com/cert-orangecyberdefense/datalake2googlesecops/releases) contains builds of this integration that you can download and install.

## Installation

### 1. Download the integration

Download the latest `.zip` file from the [GitHub release page](https://github.com/cert-orangecyberdefense/datalake2googlesecops/releases).

### 2. Import it in Google SecOps

The integration can be installed on any Google SecOps platform from the GUI:

1. Go to "Response" > "IDE".
2. Click the "Import Package" button and select the downloaded `.zip` file. Confirm the import.
3. The newly imported integration package should now show up on the "IDE" and "Integrations Setup" tab.

### 3. Configure your integration instance

1. Go to "Response" > "Integrations Setup".
2. Click on the "+" button on the top-right corner to create a new instance of this integration.
3. Configure the newly created instance with the parameters described below.
4. Click "Test" to run the Ping action and validate connectivity.

#### 3.1. Parameters

| Parameter                  | Description |
|----------------------------|-------------|
| `API Key`                  | Datalake API "long term" token. You can get one from [your Datalake account](https://datalake.cert.orangecyberdefense.com/gui/my-account). |
| `Datalake Environment`     | Datalake environment to use: `PROD` or `PREPROD` (default: `PROD`). |
| `Suspicious Score Threshold` | Entities whose highest Datalake risk score (0-100) is equal to or above this value are considered suspicious (default: `75`). |

### 4. Use this integration

#### 4.1. Entity lookup

Add the **Enrich Entities** action to your playbooks, then use the `Datalake_` enrichment fields or the JSON result in your conditions and following actions. For example, when an entity is flagged as suspicious, you can escalate the case, add a comment with the Datalake details, or tag the case.
