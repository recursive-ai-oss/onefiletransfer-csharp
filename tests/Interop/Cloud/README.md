# A check against the real services

One script each for Amazon S3, Cloudflare R2, Azure Blob Storage and Google Cloud Storage. It creates a bucket or
container with a random name, and a key or identity that reaches only that and expires, runs the checks with that key
only, deletes everything, looks that nothing is left and says so.

```sh
bash tests/Interop/Cloud/aws.sh            # or r2.sh, azure.sh, gcs.sh
bash tests/Interop/Cloud/aws.sh cleanup    # removes what a killed run left behind
```

Needs the .NET SDK and bash. The administrator's credentials come only from the `OFT_GATE_*` variables below; the usual
credential variables and files are not read, and the script starts with an empty `HOME`. Set the variables in the
environment (for example with `read -rs`), never on a command line.

Deletion also happens when a check fails and on Ctrl+C, SIGTERM or a closed terminal. After `kill -9`, a crash or a lost
machine, run `cleanup`. It finds buckets and identities **by name pattern only** (`oft-gate-` and 16 hex digits; on Azure,
storage accounts and app registrations named `oftgate` and 16 hex digits), so do not run it while another run is under
way in the same account.

A run transfers about 150 MB and is stopped at 2 GB (2,000,000,000 bytes, everything sent and received by the clients and
the set-up). It stores less than that, only while it runs. `OFT_GATE_CAP` lowers the cap.

## What is checked

Single and multipart or block upload, ranged download, listing over several pages with awkward names, copy, rename,
delete, conditional create, replace, an aborted replacement, wrong credentials and a missing bucket as typed errors,
signed URLs, and uploads and downloads through `FtpServer` over FTPS with a prefix per user. All compare bytes. Also: on
AWS a profile file, temporary credentials with a session token and a client set to the wrong region; on Azure a shared key,
a container SAS and client credentials; on Google a service account key.

## What the administrator credentials need

Use an account, resource group or project that holds nothing else.

### Amazon S3

`OFT_GATE_AWS_ACCESS_KEY_ID`, `OFT_GATE_AWS_SECRET_ACCESS_KEY`; optional `OFT_GATE_AWS_SESSION_TOKEN`,
`OFT_GATE_AWS_REGION` (us-east-1), `OFT_GATE_AWS_OTHER_REGION` (eu-west-1).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["iam:CreateUser", "iam:GetUser", "iam:DeleteUser", "iam:PutUserPolicy", "iam:DeleteUserPolicy",
                 "iam:CreateAccessKey", "iam:ListAccessKeys", "iam:DeleteAccessKey"],
      "Resource": "arn:aws:iam::*:user/oft-gate-*" },
    { "Effect": "Allow", "Action": ["iam:ListUsers", "s3:ListAllMyBuckets"], "Resource": "*" },
    { "Effect": "Allow",
      "Action": ["s3:CreateBucket", "s3:DeleteBucket", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
      "Resource": "arn:aws:s3:::oft-gate-*" },
    { "Effect": "Allow", "Action": ["s3:DeleteObject", "s3:AbortMultipartUpload"], "Resource": "arn:aws:s3:::oft-gate-*/*" }
  ]
}
```

An administrator who can write user policies can grant such a user anything: that is why the account should be empty.
The run's own user may use its one bucket (and ask about one name that is never created, to see the missing-bucket
error), and its policy stops allowing anything after 3 hours.

### Cloudflare R2

`OFT_GATE_R2_ACCOUNT_ID`, `OFT_GATE_R2_API_TOKEN`: an API token of the account with **Account API Tokens: Edit** and
**Workers R2 Storage: Edit**. The run's token is scoped to its bucket (object read and write) and expires after 3 hours.

### Azure Blob Storage

`OFT_GATE_AZURE_TENANT_ID`, `OFT_GATE_AZURE_CLIENT_ID`, `OFT_GATE_AZURE_CLIENT_SECRET` (an app registration for the
administrator), `OFT_GATE_AZURE_SUBSCRIPTION_ID`, `OFT_GATE_AZURE_RESOURCE_GROUP` (must exist; the
`Microsoft.Storage` provider registered); optional `OFT_GATE_AZURE_LOCATION` (eastus).

- On the resource group: **Contributor** and **Role Based Access Control Administrator**.
- Microsoft Graph application permission **Application.ReadWrite.OwnedBy**, with admin consent.

A shared key cannot be limited to a container, so each run makes a storage account of its own and deletes it: its keys
reach only the run's container. The run's app registration has a 3 hour secret and one role, on the container.

### Google Cloud Storage

`OFT_GATE_GCS_KEY_FILE`: the path of a JSON key of the administrator's service account; optional `OFT_GATE_GCS_PROJECT`
(the key's), `OFT_GATE_GCS_LOCATION` (us-central1). On the project: **roles/storage.admin**,
**roles/iam.serviceAccountAdmin**, **roles/iam.serviceAccountKeyAdmin**; the Cloud Storage and IAM APIs enabled; no
organization policy that forbids service account keys. The run's account has one role, on its bucket, ending after 3
hours. Its key does not expire by itself; it is deleted with the account.

## Prices

Published list prices, read on 2026-12-23. A run makes a few hundred requests (it prints the count), transfers about
0.15 GB and keeps a few tens of MB for some minutes. The figures for "2 GB" are the price of the whole cap, were all of
it downloaded or stored for a month. Taxes and the account's own terms apply.

| Service | Storage, per GB and month | Requests | Download to the internet | 2 GB at these prices |
|---|---|---|---|---|
| Amazon S3 Standard, us-east-1 | $0.023 | PUT, COPY, POST, LIST $0.005 per 1,000; GET and others $0.0004 per 1,000 | first 100 GB a month free; the page's example beyond it (Europe, Ireland) is $0.09 per GB | stored $0.046; downloaded $0 within the free 100 GB, else $0.18 |
| Cloudflare R2 Standard | $0.0185 | Class A $4.50, Class B $0.36 per million | free | stored $0.037, or $0 within the free 10 GB-month |
| Azure Blob Hot LRS, East US | $0.0208 | write, list and create $0.05 per 10,000; others $0.004 per 10,000 | first 100 GB a month free, then $0.087 (North America and Europe) | stored $0.042; downloaded $0 within the free 100 GB, else $0.17 |
| Google Standard, us-central1 | $0.000027397 per GiB and hour (about $0.020 a month) | Class A $0.005, Class B $0.0004 per 1,000 | $0.12 per GiB (up to 10 TiB, worldwide except Asia and Australia) | stored $0.037; downloaded $0.22 |

Sources:

- AWS: <https://aws.amazon.com/s3/pricing/> (transfer), and the price list that page shows its tables from,
  <https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/s3/USD/current/s3.json>, published 2026-12-14.
- Cloudflare: <https://developers.cloudflare.com/r2/pricing/>. The page gives $0.015 for subscriptions from before 2027,
  until 2027-03-15.
- Azure: <https://azure.microsoft.com/en-us/pricing/details/storage/blobs/> and
  <https://azure.microsoft.com/en-us/pricing/details/bandwidth/>.
- Google: <https://cloud.google.com/storage/pricing>.

## On the emulators

`emulator.sh aws|r2|azure|gcs` runs a script against MinIO, Azurite or fake-gcs-server, with a small stand-in
(`FakeAdmin.cs`) for the management APIs none of them has: a whole run, a run stopped with Ctrl+C, and a killed run
followed by `cleanup`. The stand-in verifies nothing, so only a run against the real service shows:

- that the management requests (IAM, STS, Cloudflare's API, Resource Manager, Graph, Google IAM and bucket policies) are
  accepted with the rights listed above, and that the run's key is as limited and as short-lived as intended;
- how long new keys and roles take to work;
- TLS to the real addresses, the addressing the clients choose there, and what a wrong region answers;
- on Google, that signed URLs verify, a changed one is refused, and wrong credentials are refused;
- on Azure, whether a small create succeeds while a block upload of the same name is under way (Azurite says no);
- each service's own answers to the awkward names, conditional writes and error cases.
