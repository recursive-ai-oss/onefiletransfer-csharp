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

Run these from this folder. The servers listen on this machine only; Ctrl+C stops one. [users.json](users.json) holds the
sample users `alice` and `bob`, password `sample-password`, with published keys: replace them before anyone else can reach
a server. Certificates and host keys are made on the first run; files land in `files/` or `incoming/`.

The SFTP samples need OneSsh, which isn't on nuget.org yet: add `-p:RestoreAdditionalProjectSources=DIR`, naming a folder that holds its package.

```sh
# FtpsServer
dotnet run --project FtpsServer
curl --ssl-reqd --cacert server.pem -u alice:sample-password -T README.md --ftp-create-dirs ftp://127.0.0.1:2121/outbox/

# SftpServer (at the sftp prompt: put README.md)
dotnet run --project SftpServer -p:IncludeSftp=true
sftp -o PubkeyAuthentication=no -P 2222 alice@127.0.0.1

# WebDavServer
dotnet run --project WebDavServer
curl --cacert server.pem -u alice:sample-password -T README.md https://localhost:8443/README.md

# S3Server
dotnet run --project S3Server
AWS_ACCESS_KEY_ID=SAMPLEALICE AWS_SECRET_ACCESS_KEY=sample-secret-alice-not-for-real-use AWS_DEFAULT_REGION=us-east-1 \
  aws --endpoint-url https://127.0.0.1:9100 --ca-bundle server.pem s3 cp README.md s3://uploads/

# S3StorageServer (start S3Server first: it is the S3 service)
dotnet run --project S3StorageServer
curl --ssl-reqd --cacert server.pem -u alice:sample-password -T README.md ftp://127.0.0.1:2121/

# As2Receive, then As2Send in a second terminal
dotnet run --project As2Receive
dotnet run --project As2Send -- README.md

# RejectUpload (refuses programs: this upload fails)
dotnet run --project RejectUpload
echo MZ | curl --ssl-reqd --cacert server.pem -u alice:sample-password -T - ftp://127.0.0.1:2121/program.txt

# FtpsPull (start FtpsServer and upload to outbox/ as above)
dotnet run --project FtpsPull

# SftpPull (start SftpServer and S3Server, and give alice something to fetch)
mkdir -p files/alice/outbox && cp README.md files/alice/outbox/
dotnet run --project SftpPull -p:IncludeSftp=true

# AspNetCoreHost: FTPS, S3, WebDAV and AS2 in one application (stop the other servers first)
cd AspNetCoreHost && dotnet run
curl --cacert AspNetCoreHost/data/certificates/server.pem -u alice:sample-password-change-me -T README.md https://localhost:8443/dav/README.md
```
