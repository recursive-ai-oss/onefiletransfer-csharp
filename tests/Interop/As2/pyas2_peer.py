"""pyas2lib as the other partner, through the calls its README documents.

    pyas2_peer.py serve <certs> <port> <inbox>      take messages from "ofx" and answer with synchronous receipts
    pyas2_peer.py send <certs> <url> <file>         send a file to "ofx" and check the receipt

Only the kind and message of a failure are printed.
"""
import hashlib
import http.server
import os
import sys
import urllib.request

from pyas2lib.as2 import Mdn, Message, Organization, Partner


def read(directory, name):
    with open(os.path.join(directory, name), "rb") as f:
        return f.read()


def parties(certs):
    key = read(certs, "pyas2.key") + read(certs, "pyas2.pem")
    us = Organization(as2_name="pyas2", sign_key=key, sign_key_pass="", decrypt_key=key, decrypt_key_pass="")
    ofx = read(certs, "ofx.pem")
    # The certificates are self-signed; accept them as they are.
    them = Partner(as2_name="ofx", sign=True, encrypt=True, verify_cert=ofx, encrypt_cert=ofx,
                   enc_alg="aes_256_cbc", digest_alg="sha256", mdn_mode="SYNC", mdn_digest_alg="sha256",
                   validate_certs=False)
    return us, them


def with_headers(headers, body):
    return b"".join(f"{k}: {v}\r\n".encode() for k, v in headers.items()) + b"\r\n" + body


def serve(certs, port, inbox):
    us, them = parties(certs)
    seen = set()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            try:
                message = Message()
                status, error, mdn = message.parse(
                    with_headers(self.headers, body),
                    lambda name: us if name == "pyas2" else None,
                    lambda name: them if name == "ofx" else None,
                    lambda message_id, partner: message_id in seen)
                print("received", status, error[0] if error else "", "signed", message.signed,
                      "encrypted", message.encrypted, "mic", bool(message.mic), flush=True)
                if status == "processed":
                    seen.add(message.message_id)
                    content = message.content
                    with open(os.path.join(inbox, hashlib.sha256(content).hexdigest()), "wb") as f:
                        f.write(content)
                self.send_response(200)
                for k, v in mdn.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(mdn.content)))
                self.end_headers()
                self.wfile.write(mdn.content)
            except Exception as e:
                print("receive failed", type(e).__name__, e, flush=True)
                self.send_error(500)

        def log_message(self, *args):
            pass

    http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()


def send(certs, url, path):
    us, them = parties(certs)
    message = Message(sender=us, receiver=them)
    with open(path, "rb") as f:
        message.build(f.read(), filename=os.path.basename(path), content_type="application/edi-x12")
    request = urllib.request.Request(url, data=message.content, headers=dict(message.headers), method="POST")
    with urllib.request.urlopen(request, timeout=30) as response:
        answer = with_headers(response.headers, response.read())
    # parse() checks the receipt's signature and compares its integrity check with the message's.
    status, detail = Mdn().parse(answer, lambda message_id, recipient: message)
    print("receipt", status, detail or "", flush=True)
    return 0 if status == "processed" else 1


if __name__ == "__main__":
    sys.tracebacklimit = 0
    try:
        if sys.argv[1] == "serve":
            serve(sys.argv[2], int(sys.argv[3]), sys.argv[4])
        else:
            sys.exit(send(sys.argv[2], sys.argv[3], sys.argv[4]))
    except Exception as e:
        print("failed", type(e).__name__, e)
        sys.exit(1)
