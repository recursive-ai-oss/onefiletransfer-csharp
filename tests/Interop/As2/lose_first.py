# A relay in front of our AS2 server that loses the first answer: it passes the first request on, keeps the answer to itself
# and closes the connection, as a network fault would. Later requests wait for the file <work>/restarted, then pass through.
# Usage: lose_first.py <listen-port> <server-port> <work-directory>
import http.client
import http.server
import os
import sys
import time

listen, server, work = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
count = 0


class Relay(http.server.BaseHTTPRequestHandler):
    # OpenAS2 sends its messages chunked.
    def read_body(self):
        if self.headers["Content-Length"] is not None:
            return self.rfile.read(int(self.headers["Content-Length"]))
        body = bytearray()
        while (size := int(self.rfile.readline().split(b";")[0], 16)) > 0:
            body += self.rfile.read(size)
            self.rfile.readline()
        while self.rfile.readline().strip():
            pass
        return bytes(body)

    def do_POST(self):
        global count
        count += 1
        body = self.read_body()
        while count > 1 and not os.path.exists(os.path.join(work, "restarted")):
            time.sleep(0.2)
        upstream = http.client.HTTPConnection("127.0.0.1", server, timeout=30)
        upstream.putrequest("POST", self.path, skip_host=True, skip_accept_encoding=True)
        for name, value in self.headers.items():
            if name.lower() not in ("transfer-encoding", "content-length"):
                upstream.putheader(name, value)
        upstream.putheader("Content-Length", str(len(body)))
        upstream.endheaders(body)
        response = upstream.getresponse()
        answer = response.read()
        with open(os.path.join(work, f"answer-{count}"), "wb") as f:
            f.write(answer)
        with open(os.path.join(work, f"id-{count}"), "w") as f:
            f.write(self.headers["Message-ID"])
        if count == 1:
            self.close_connection = True
            return
        self.send_response_only(response.status)
        for name, value in response.getheaders():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(answer)


http.server.ThreadingHTTPServer(("127.0.0.1", listen), Relay).serve_forever()
