#!/usr/bin/env python3
"""A TCP relay on loopback that harms one client's requests, for the refused and broken-off cases.

relay.py <listen port> <server port> cut <bytes>       passes <bytes> from the client, then drops every connection and stops
relay.py <listen port> <server port> alter <old> <new> replaces <old> with <new> (same length) in request lines
"""
import asyncio
import sys

LISTEN, SERVER, MODE = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
sent = 0
writers = []


async def main():
    stop = asyncio.Event()

    async def client(reader, writer):
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", SERVER)
        writers.extend([writer, up_writer])

        async def requests():
            global sent
            while data := await reader.read(65536):
                if MODE == "alter" and data.split(b" ", 1)[0] in (b"GET", b"PUT", b"HEAD", b"POST", b"DELETE"):
                    line, end, rest = data.partition(b"\r\n")
                    changed = line.replace(sys.argv[4].encode(), sys.argv[5].encode())
                    if changed != line:
                        print("altered:", changed.split(b"?")[0].decode(), flush=True)
                    data = changed + end + rest
                if MODE == "cut":
                    sent += len(data)
                    if sent > int(sys.argv[4]):
                        print("cut after", sent, "bytes", flush=True)
                        stop.set()
                        return
                up_writer.write(data)
                await up_writer.drain()

        async def replies():
            while data := await up_reader.read(65536):
                writer.write(data)
                await writer.drain()

        tasks = [asyncio.create_task(requests()), asyncio.create_task(replies())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            writer.transport.abort() if stop.is_set() else writer.close()
            up_writer.transport.abort() if stop.is_set() else up_writer.close()

    server = await asyncio.start_server(client, "127.0.0.1", LISTEN)
    await stop.wait()
    server.close()
    for writer in writers:
        writer.transport.abort()
    await asyncio.sleep(0.5)


asyncio.run(main())
