# Samples

Small programs, one for each job. Copy the closest one.

| To | Sample |
|---|---|
| Take uploads over FTPS, each user in their own folder | [FtpsServer](FtpsServer/Program.cs) |
| Take uploads over SFTP and process each file | [SftpServer](SftpServer/Program.cs) |
| Give each user their own prefix in an S3 bucket | [S3StorageServer](S3StorageServer/Program.cs) |
| Share folders over WebDAV | [WebDavServer](WebDavServer/Program.cs) |
| Accept uploads from S3 tools into local folders | [S3Server](S3Server/Program.cs) |
| Receive files from an AS2 partner | [As2Receive](As2Receive/Program.cs) |
| Send a file to an AS2 partner and check the receipt | [As2Send](As2Send/Program.cs) |
| Refuse an upload by its content (pre-commit hook) | [RejectUpload](RejectUpload/Program.cs) |
| Pull a partner's files over FTPS into a storage target | [FtpsPull](FtpsPull/Program.cs) |
| Pull a partner's files over SFTP into S3 | [SftpPull](SftpPull/Program.cs) |
| Host every protocol in one ASP.NET Core application | [AspNetCoreHost](AspNetCoreHost/Program.cs) |

## Set up

Run everything below from this folder. The servers listen on this machine only.

[users.json](users.json) holds two users, `alice` and `bob`, with the password `sample-password` and published access keys. They
are for trying the samples: replace them before anyone else can reach a server. To hash your own passwords, see
[users and passwords](../docs/users-and-passwords.md); in C#, `PasswordHash.Create("the password")` gives the string for
`passwordHash`.

Ctrl+C stops a server.

The servers need a certificate. This makes a self-signed one for `localhost`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=localhost \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" -keyout server.key -out server.pem
```

## FtpsServer

```sh
dotnet run --project FtpsServer
curl --ssl-reqd --cacert server.pem -u alice:sample-password -T README.md ftp://127.0.0.1:2121/outbox/ --ftp-create-dirs
```

The file is in `files/alice/outbox/`.

## SftpServer

SFTP is built on the `RecursiveAI.OneSsh` package, so it is switched on with `-p:IncludeSftp=true`. The server makes its host
key in the file `host_key` on the first run.

```sh
dotnet run --project SftpServer -p:IncludeSftp=true
sftp -P 2222 alice@127.0.0.1
```

At the `sftp>` prompt, `mkdir outbox` (unless it is there already) and `put README.md outbox/`.

## S3StorageServer

Needs an S3 service. As written it uses a MinIO at `http://127.0.0.1:9000` with a bucket called `uploads`; remove the
`endpoint:` argument to use AWS (or whatever endpoint your AWS configuration names).

```sh
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...   # the service's keys, not the sample users'
aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://uploads
dotnet run --project S3StorageServer
curl --ssl-reqd --cacert server.pem -u alice:sample-password -T README.md ftp://127.0.0.1:2121/
aws --endpoint-url http://127.0.0.1:9000 s3 ls --recursive s3://uploads
```

The object is `customers/alice/README.md`.

## WebDavServer

```sh
dotnet run --project WebDavServer
curl --cacert server.pem -u alice:sample-password -T README.md https://localhost:8443/README.md
curl --cacert server.pem -u alice:sample-password -X PROPFIND -H "Depth: 1" https://localhost:8443/
```

To open the share from a desktop, connect its file manager to `https://localhost:8443/` (`davs://localhost:8443/` in some).
Desktops are strict about certificates: some ask before accepting a self-signed one and others refuse it until it is added to
the system's trusted certificates.

## S3Server

```sh
dotnet run --project S3Server
export AWS_ACCESS_KEY_ID=SAMPLEALICE AWS_SECRET_ACCESS_KEY=sample-secret-alice-not-for-real-use AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url https://localhost:9100 --ca-bundle server.pem s3 mb s3://inbox
aws --endpoint-url https://localhost:9100 --ca-bundle server.pem s3 cp README.md s3://inbox/
```

The file is in `files/alice/inbox/`.

## As2Receive and As2Send

Each partner has a key and certificate, and is given the other's certificate:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=Acme -keyout acme.key -out acme.pem
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=Globex -keyout globex.key -out globex.pem
```

Start Globex, then send from Acme in a second terminal:

```sh
dotnet run --project As2Receive
dotnet run --project As2Send -- README.md
```

The file is in `files/Acme/`.

## RejectUpload

```sh
dotnet run --project RejectUpload
printf 'MZ not really a program' > program.txt
curl --ssl-reqd --cacert server.pem -u alice:sample-password -T program.txt ftp://127.0.0.1:2121/
curl --ssl-reqd --cacert server.pem -u alice:sample-password -T README.md ftp://127.0.0.1:2121/
```

The first upload fails and leaves nothing behind; the second is accepted.

## FtpsPull

Start FtpsServer and upload to its `outbox` as shown above, then:

```sh
dotnet run --project FtpsPull
```

The files are in `incoming/`.

## SftpPull

Start SftpServer and put a file in `outbox` as shown above. The client accepts only the host key written in `known_hosts`, and
stores into a bucket called `inbound` on the same MinIO as S3StorageServer:

```sh
echo "[127.0.0.1]:2222 $(ssh-keygen -y -f host_key | cut -d' ' -f1,2)" > known_hosts
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=...
aws --endpoint-url http://127.0.0.1:9000 s3 mb s3://inbound
dotnet run --project SftpPull -p:IncludeSftp=true
```

## AspNetCoreHost

FTPS, S3, WebDAV and AS2 in one application, set up in [appsettings.json](AspNetCoreHost/appsettings.json). Run it from its own
folder. It makes its certificates in `data/certificates` on the first run, and its user `alice` has the password given in that file.

```sh
cd AspNetCoreHost
dotnet run
curl --cacert data/certificates/server.pem -u alice:sample-password-change-me -T ../README.md https://localhost:8443/dav/README.md
curl --ssl-reqd --cacert data/certificates/server.pem -u alice:sample-password-change-me ftp://127.0.0.1:2121/
```
