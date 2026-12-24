# A check against the real services

One script each for Amazon S3, Cloudflare R2, Azure Blob Storage and Google Cloud Storage. Each is run on its own: it
reads only its own service's variables, and needs no account, key or variable of another. It runs the checks and deletes
what it wrote.

- **With no bucket or container given:** the run makes one, uses it and deletes it.
- **With one given**, for a key that may not make one: it must exist and be empty, and it
  is never deleted. A person makes it and the key beforehand and deletes them afterwards.

```sh
bash tests/Interop/Cloud/aws.sh                               # or r2.sh, azure.sh, gcs.sh
bash tests/Interop/Cloud/aws.sh cleanup oft-gate-0123456789abcdef  # after a killed run, with the name it printed
bash tests/Interop/Cloud/aws.sh cleanup                       # given bucket only: lists what runs left, deletes nothing
```

Needs the .NET SDK and bash. Credentials come only from the `OFT_GATE_*` variables below; the usual credential variables
and files are not read, and the script starts with an empty `HOME`. Set the variables in the environment (for example with
`read -rs`), never on a command line.

- Every object goes under one random prefix, `oft-gate-` and 16 hex digits, which it prints. A bucket the run makes has
  the same name.
- A run deletes a bucket only if the service answered that this run's request made it, and only after a listing shows it
  empty. If it holds anything the run did not write, it is left there and the run says so.
- A bucket given to it must be empty, counting unfinished uploads where they can be listed, or it **refuses to start**.
- If the key may not make a bucket, it says so and stops before doing anything else.
- At the end, when a check fails, and on Ctrl+C, SIGTERM or a closed terminal, it deletes what lies under its prefix and
  nothing else, then the bucket it made. After `kill -9`, a crash or a lost machine, use `cleanup` with the printed name,
  only when that run is over, and with the bucket variable set or unset as it was for the run. It takes no other names.
- It contacts only the storage host, and the token host where a credential needs one, and refuses to send a request about
  any bucket or container but its own.
- A run transfers about 150 MB and is stopped at 2 GB (2,000,000,000 bytes sent and received). It stores less than that,
  only while it runs. `OFT_GATE_CAP` lowers the cap.

When you make the bucket yourself, leave versioning and soft delete off, so that deleted objects do not stay.

## What is checked

Single and multipart or block upload, ranged download, listing over several pages with awkward names, copy, rename,
delete, conditional create, replace, an aborted replacement, wrong credentials as a typed error, signed URLs, and uploads
and downloads through `FtpServer` over FTPS with a prefix per user. All compare bytes. On AWS also a profile file and,
if the key is temporary, its session token. Optional, by variable: a missing bucket and another region on AWS; on Azure a
shared key with signed URLs, and client credentials.

## The key for each service

### Amazon S3

#### With no bucket given: the run makes its own

Leave `OFT_GATE_AWS_BUCKET` unset. The run makes a bucket named `oft-gate-` and 16 random hex digits in
`OFT_GATE_AWS_REGION`, uses it, and deletes it. A new bucket has Block Public Access on, ACLs disabled and versioning off
without being asked, and S3 has no soft delete, so nothing remains afterwards.

The key may belong to an account with other buckets. The run sends no request about any bucket but its own: it lists no
buckets and does not even ask whether a name is free, and the tool refuses to send a request for another bucket. Give the
key's IAM user this inline policy and nothing else; it reaches only buckets whose name starts with `oft-gate-`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["s3:CreateBucket", "s3:DeleteBucket", "s3:ListBucket", "s3:ListBucketMultipartUploads"],
      "Resource": "arn:aws:s3:::oft-gate-*" },
    { "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::oft-gate-*/*" }
  ]
}
```

For one run set:

| Variable | |
|---|---|
| `OFT_GATE_AWS_ACCESS_KEY_ID`, `OFT_GATE_AWS_SECRET_ACCESS_KEY` | required |
| `OFT_GATE_AWS_REGION` | where the bucket is made, if not us-east-1 |
| `OFT_GATE_AWS_SESSION_TOKEN` | only for temporary credentials |
| `OFT_GATE_AWS_OTHER_REGION` | any other region, such as eu-west-1: checks the error |

In us-east-1 the service answers success to making a bucket the account owns already. The name is random for each run,
and the run lists the new bucket and finds it empty before it writes into it.

#### With a bucket you give it

For a key that may not make buckets. Make a general purpose bucket (Block Public Access on, versioning off), an IAM user
with no other permissions, this as the user's inline policy with `BUCKET` replaced, and an access key for it. Afterwards
delete the access key, the user and the bucket.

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

Set the variables above and `OFT_GATE_AWS_BUCKET`. `OFT_GATE_AWS_ABSENT_BUCKET`, optional, is a name of no bucket, added
to the first statement's `Resource`: it checks the error for a missing bucket, by asking after that name.

| Permission | Calls that need it |
|---|---|
| `s3:CreateBucket` | CreateBucket, with no ACL, ownership or lock setting |
| `s3:DeleteBucket` | DeleteBucket, of the bucket the run made, once a listing shows it empty |
| `s3:ListBucket` | ListObjectsV2: the emptiness check, listings, the clean-up. It also makes a HEAD of a missing object answer 404, not 403 |
| `s3:ListBucketMultipartUploads` | ListMultipartUploads: the emptiness check, the clean-up |
| `s3:GetObject` | GetObject, ranged and signed too; HeadObject; the source of CopyObject |
| `s3:PutObject` | PutObject, also signed; CreateMultipartUpload, UploadPart, CompleteMultipartUpload; the target of CopyObject |
| `s3:DeleteObject` | DeleteObject: delete, rename, the clean-up |
| `s3:AbortMultipartUpload` | AbortMultipartUpload: aborted uploads, the clean-up |

No other call is made (no ListBuckets, HeadBucket, ListParts, tagging or ACL request).

### Cloudflare R2

**With a bucket you give it** (the narrower key): make a bucket in the default jurisdiction, then an R2 API token with the
permission **Object Read & Write**, applied to that bucket only, with a short expiry. Take its Access Key ID and Secret
Access Key. Afterwards delete the token and the bucket. Set `OFT_GATE_R2_ACCOUNT_ID`, `OFT_GATE_R2_BUCKET`,
`OFT_GATE_R2_ACCESS_KEY_ID` and `OFT_GATE_R2_SECRET_ACCESS_KEY`.

**With no bucket given**: leave `OFT_GATE_R2_BUCKET` unset and set the other three. The token needs **Admin Read &
Write**, which Cloudflare describes as allowing to create, list and delete buckets, edit their configuration, and read,
write and list objects (also data catalog tables). It cannot be limited to names with a prefix: Cloudflare offers a
choice of buckets only for the object permissions. **Such a token reaches every bucket of the account.** The run still
sends requests about its own bucket only, and lists no buckets; but where the account holds other data, give the run a
bucket instead, or use an account that holds nothing else. A new bucket is private, and nothing of it remains.

The calls are those in the AWS table. That Object Read & Write covers listing and aborting unfinished uploads, and that
Admin Read & Write is accepted for CreateBucket, can only be confirmed by the real service.

### Azure Blob Storage

In both cases make a storage account with blob soft delete, container soft delete and versioning **off**. They are settings
of the account and cannot be chosen when a container is made. Where soft delete is on, what the run deletes is kept for
the account's retention period (1 to 365 days; 7 is the usual default) and can be restored; with versioning on, earlier
versions stay until they are deleted.

**With no container given**: leave `OFT_GATE_AZURE_CONTAINER` unset. On the account, generate an **account** shared access
signature: service **Blob**, resource types **Container and Object**, permissions exactly **Read, Write, Delete, List**
(`ss=b&srt=co&sp=rwdl`), HTTPS only, expiring in a few hours. A signature for one container cannot make one. An account
signature cannot be limited to names: **it reaches every container of the account**, so use an account that holds nothing
else, or give the run a container. The run itself sends requests about its own container only, lists no containers, and
makes a private one. Set `OFT_GATE_AZURE_ACCOUNT` and `OFT_GATE_AZURE_SAS`. Afterwards rotate the account key, which ends
the signature, or delete the account.

**With a container you give it** (the narrower key): make the container, and on it generate a shared access token signed
with the account key, HTTPS only, expiring in a few hours, with exactly **Read, Write, Delete, List** (`rwdl`). Afterwards
delete the container, and the account if it was made for this; rotating the account key also ends the token.

| Variable | |
|---|---|
| `OFT_GATE_AZURE_ACCOUNT`, `OFT_GATE_AZURE_SAS` | required. The SAS is the token, the part after `?` |
| `OFT_GATE_AZURE_CONTAINER` | only to give the run a container |
| `OFT_GATE_AZURE_ACCOUNT_KEY` | optional: shared key, and signed URLs, which the client can only make with the key |
| `OFT_GATE_AZURE_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` | optional: an app registration that has **Storage Blob Data Contributor** on the container, or on the account when no container is given |

| Letter | Calls that need it |
|---|---|
| `r` | Get Blob, also ranged; Get Blob Properties; the source of Copy Blob |
| `w` | Create Container; Put Blob, Put Block, Put Block List; the target of Copy Blob |
| `d` | Delete Blob: delete, rename, the clean-up. Delete Container |
| `l` | List Blobs, with uncommitted blobs: the emptiness check, listings, the clean-up |

Create (`c`) and Add (`a`) are not needed: Write covers new blobs and containers, and there are no append blobs. Delete
Container removes a container whatever it holds, so the run sends it only right after a listing shows the container empty.

### Google Cloud Storage

Use a service account with a JSON key, and set `OFT_GATE_GCS_KEY_FILE` to the key's path (keep it readable by you alone).
Afterwards delete the key and the service account.

**With no bucket given**: leave `OFT_GATE_GCS_BUCKET` unset. The run makes a bucket in us-central1, in the project the key
file names (`OFT_GATE_GCS_PROJECT` for another), with uniform access, public access prevented, versioning off and soft
delete off, so nothing remains. Give the service account no other role than these two custom roles on the project:

1. `storage.buckets.create`, without a condition (it is checked on the project, not on a bucket).
2. `storage.buckets.delete`, `storage.objects.create`, `storage.objects.get`, `storage.objects.delete` and
   `storage.objects.list`, with the IAM condition
   `resource.name.startsWith("projects/_/buckets/oft-gate-")`, so that it reaches only buckets with such a name.

**With a bucket you give it** (for a key that may not make one): make a bucket (uniform access, soft delete off), grant the
service account **Storage Object User** (`roles/storage.objectUser`) on that bucket only, and no project roles, and set
`OFT_GATE_GCS_BUCKET`. Delete the bucket afterwards. A custom role with the four `storage.objects` permissions is narrower
than Storage Object User, which also allows changing metadata and managing XML multipart uploads and managed folders.

| Permission | Calls that need it |
|---|---|
| `storage.buckets.create` | buckets.insert |
| `storage.buckets.delete` | buckets.delete, of the bucket the run made, once a listing shows it empty |
| `storage.objects.create` | objects.insert, resumable uploads, compose, rewrite (target), signed PUT |
| `storage.objects.get` | objects.get with and without the content, signed GET, compose and rewrite (sources) |
| `storage.objects.delete` | objects.delete; replacing an existing object |
| `storage.objects.list` | objects.list: the emptiness check, listings, the clean-up |

Signing a URL needs no permission: it is done with the key. The emulator checks no permissions, so only the real service
can confirm these lists and the condition. Unfinished resumable uploads cannot be listed, so neither the emptiness check
nor the clean-up sees them; the service drops them after a week.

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
left alone; a killed run and `cleanup`. It then runs with no bucket or container given: the one the run made is gone after a whole
run, failed checks, Ctrl+C, SIGTERM and SIGHUP, and after `cleanup` of a killed run; one that holds something else stays;
another bucket or container of the same account is untouched. `EMULATOR_ONLY=given` or `own` runs one half.

`refusals.sh aws|r2|azure|gcs` uses a fake that only records requests: when making the bucket is refused, answered "exists", fails
or is not answered, nothing else is sent; Ctrl+C while it is being made still removes it; what the request to make it says (the region, and for Google the
privacy, versioning and soft delete settings).

- **aws**: the key is an STS session limited by one of the two policies above, taken from this file (for a given bucket,
  with the absent bucket added). MinIO enforces it: it refuses the limited key another bucket's listing, objects and
  deletion.
- **azure**: a SAS with `rwdl`, for the container or for the account, which Azurite enforces; a second run adds the account
  key and client credentials. A container SAS may not make a container, and one without `d` leaves it behind.
- **r2** and **gcs**: no limited key; neither emulator has the service's kind. A key that may not make a bucket is shown by
  the fake only.
- MinIO lists unfinished uploads for a whole bucket or an exact name, not under a prefix; the scripts list the whole
  bucket and pick.

Only a run against the real service shows:

- that each service accepts exactly the permissions above: AWS's own policy evaluation, the R2 tokens, the Azure SAS and
  the Google role;
- that each service answers the making and removing of a bucket or container as the run expects, and that a new one takes
  objects at once;
- TLS to the real addresses, the addressing the clients choose there, and what a wrong region answers;
- on Google, that signed URLs verify, a changed one is refused, and wrong credentials are refused;
- on Azure, whether a small create succeeds while a block upload of the same name is under way (Azurite says no);
- on Azure, client credentials against Entra ID (the emulator run answers the token request itself);
- each service's own answers to the awkward names, conditional writes and error cases.
