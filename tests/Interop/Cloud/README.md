# A check against the real services

One script each for Amazon S3, Cloudflare R2, Azure Blob Storage and Google Cloud Storage. It takes an **existing, empty**
bucket or container and a key limited to it, runs the checks, and deletes what it wrote. It creates and deletes nothing
but objects and unfinished uploads: a person makes the bucket and the key beforehand and deletes them afterwards.

```sh
bash tests/Interop/Cloud/aws.sh                               # or r2.sh, azure.sh, gcs.sh
bash tests/Interop/Cloud/aws.sh cleanup                       # after a killed run: lists what runs left, deletes nothing
bash tests/Interop/Cloud/aws.sh cleanup oft-gate-0123456789abcdef  # deletes what lies under that run's prefix
```

Needs the .NET SDK and bash. Credentials come only from the `OFT_GATE_*` variables below; the usual credential variables
and files are not read, and the script starts with an empty `HOME`. Set the variables in the environment (for example with
`read -rs`), never on a command line.

- It **refuses to start** unless the bucket or container is empty, counting unfinished uploads where they can be listed.
- Every object goes under one random prefix, `oft-gate-` and 16 hex digits, which it prints.
- At the end, when a check fails, and on Ctrl+C, SIGTERM or a closed terminal, it deletes what lies under that prefix and
  nothing else, then looks that the bucket is empty again. After `kill -9`, a crash or a lost machine, use `cleanup` with
  the printed prefix, and only when that run is over.
- It contacts only the storage host of the bucket, and the token host where a credential needs one.
- A run transfers about 150 MB and is stopped at 2 GB (2,000,000,000 bytes sent and received). It stores less than that,
  only while it runs. `OFT_GATE_CAP` lowers the cap.

When you make the bucket, leave versioning and soft delete off, so that deleted objects do not stay.

## What is checked

Single and multipart or block upload, ranged download, listing over several pages with awkward names, copy, rename,
delete, conditional create, replace, an aborted replacement, wrong credentials as a typed error, signed URLs, and uploads
and downloads through `FtpServer` over FTPS with a prefix per user. All compare bytes. On AWS also a profile file and,
if the key is temporary, its session token. Optional, by variable: a missing bucket and another region on AWS; on Azure a
shared key with signed URLs, and client credentials.

## The key for each service

### Amazon S3

Make a general purpose bucket (Block Public Access on, versioning off), an IAM user with no other permissions, this as the
user's inline policy with `BUCKET` replaced, and an access key for it. Afterwards delete the access key, the user and the
bucket.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"],
      "Resource": ["arn:aws:s3:::BUCKET"] },
    { "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::BUCKET/*" }
  ]
}
```

| Variable | |
|---|---|
| `OFT_GATE_AWS_BUCKET`, `OFT_GATE_AWS_ACCESS_KEY_ID`, `OFT_GATE_AWS_SECRET_ACCESS_KEY` | required |
| `OFT_GATE_AWS_REGION` | the bucket's region, if not us-east-1 |
| `OFT_GATE_AWS_SESSION_TOKEN` | only for temporary credentials |
| `OFT_GATE_AWS_OTHER_REGION` | any region that is not the bucket's, such as eu-west-1: checks the error |
| `OFT_GATE_AWS_ABSENT_BUCKET` | a name of no bucket, added to the first statement's `Resource`: checks the error |

| Permission | Calls that need it |
|---|---|
| `s3:ListBucket` | ListObjectsV2: the emptiness check, listings, the clean-up. It also makes a HEAD of a missing object answer 404, not 403 |
| `s3:ListBucketMultipartUploads` | ListMultipartUploads: the emptiness check, the clean-up |
| `s3:GetObject` | GetObject, ranged and signed too; HeadObject; the source of CopyObject |
| `s3:PutObject` | PutObject, also signed; CreateMultipartUpload, UploadPart, CompleteMultipartUpload; the target of CopyObject |
| `s3:DeleteObject` | DeleteObject: delete, rename, the clean-up |
| `s3:AbortMultipartUpload` | AbortMultipartUpload: aborted uploads, the clean-up |

No other call is made (no ListParts, HeadBucket, tagging or ACL request). On MinIO the run fails when any one of the six
is left out.

### Cloudflare R2

Make a bucket in the default jurisdiction, then an R2 API token with the permission **Object Read & Write**, applied to
that bucket only, with a short expiry. Take its Access Key ID and Secret Access Key. Afterwards delete the token and the
bucket.

`OFT_GATE_R2_ACCOUNT_ID`, `OFT_GATE_R2_BUCKET`, `OFT_GATE_R2_ACCESS_KEY_ID`, `OFT_GATE_R2_SECRET_ACCESS_KEY`.

The calls are those in the AWS table. Object Read & Write is the narrowest token that writes; Cloudflare describes it as
reading, writing and listing objects in the chosen buckets. That it covers listing and aborting unfinished uploads can
only be confirmed by the real service.

### Azure Blob Storage

Make a storage account (blob soft delete and versioning off) and a container in it. On the container, generate a shared
access token signed with the account key, HTTPS only, expiring in a few hours, with exactly **Read, Write, Delete, List**
(`rwdl`). Afterwards delete the container, and the account if it was made for this; rotating the account key also ends
the token.

| Variable | |
|---|---|
| `OFT_GATE_AZURE_ACCOUNT`, `OFT_GATE_AZURE_CONTAINER`, `OFT_GATE_AZURE_SAS` | required. The SAS is the token, the part after `?` |
| `OFT_GATE_AZURE_ACCOUNT_KEY` | optional: shared key, and signed URLs, which the client can only make with the key |
| `OFT_GATE_AZURE_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` | optional: an app registration that has **Storage Blob Data Contributor** on the container |

| Letter | Calls that need it |
|---|---|
| `r` | Get Blob, also ranged; Get Blob Properties; the source of Copy Blob |
| `w` | Put Blob, Put Block, Put Block List; the target of Copy Blob |
| `d` | Delete Blob: delete, rename, the clean-up |
| `l` | List Blobs, with uncommitted blobs: the emptiness check, listings, the clean-up |

On Azurite the run fails when any one of the four is left out. Create (`c`) and Add (`a`) are not needed: Write covers new blobs, and there are no append blobs.

### Google Cloud Storage

Make a bucket (uniform access, soft delete off), a service account with no project roles, grant it **Storage Object
User** (`roles/storage.objectUser`) on that bucket only, and create a JSON key. Afterwards delete the key, the service
account and the bucket.

`OFT_GATE_GCS_BUCKET`, `OFT_GATE_GCS_KEY_FILE` (the path of the JSON key; keep it readable by you alone).

| Permission | Calls that need it |
|---|---|
| `storage.objects.create` | objects.insert, resumable uploads, compose, rewrite (target), signed PUT |
| `storage.objects.get` | objects.get with and without the content, signed GET, compose and rewrite (sources) |
| `storage.objects.delete` | objects.delete; replacing an existing object |
| `storage.objects.list` | objects.list: the emptiness check, listings, the clean-up |

A custom role with these four permissions is narrower than Storage Object User, which also allows changing metadata and
managing XML multipart uploads and managed folders. Signing a URL needs no permission: it is done with the key. The
emulator checks no permissions, so only the real service can confirm this list. Unfinished resumable uploads cannot be
listed, so neither the emptiness check nor the clean-up sees them; the service drops them after a week.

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

`emulator.sh aws|r2|azure|gcs` runs a script against MinIO, Azurite or fake-gcs-server. It makes the bucket or container
and the key, then shows: a bucket that is not empty is refused; a whole run; Ctrl+C; an object outside the run's prefix
left alone; a killed run and `cleanup`.

- **aws**: the key is an STS session limited by the policy above, taken from this file, with the absent bucket added.
  MinIO enforces it.
- **azure**: a container SAS with `rwdl`, which Azurite enforces; a second run adds the account key and client credentials.
- **r2** and **gcs**: no limited key; neither emulator has the service's kind.
- MinIO lists unfinished uploads for a whole bucket or an exact name, not under a prefix; the scripts list the whole
  bucket and pick.

Only a run against the real service shows:

- that each service accepts exactly the permissions above: AWS's own policy evaluation, the R2 token, the Azure SAS and
  the Google role;
- TLS to the real addresses, the addressing the clients choose there, and what a wrong region answers;
- on Google, that signed URLs verify, a changed one is refused, and wrong credentials are refused;
- on Azure, whether a small create succeeds while a block upload of the same name is under way (Azurite says no);
- on Azure, client credentials against Entra ID (the emulator run answers the token request itself);
- each service's own answers to the awkward names, conditional writes and error cases.
