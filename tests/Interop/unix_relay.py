#!/usr/bin/env python3
"""Carries a loopback TCP port into a network namespace over a Unix socket, for checks that run a peer in a namespace of its
own and keep the storage stand-in outside it.

unix_relay.py out <socket> <port>   listens on the socket and connects to 127.0.0.1:<port>   (outside)
unix_relay.py in <port> <socket>    listens on 127.0.0.1:<port> and connects to the socket   (inside)
"""
import asyncio
import sys


async def pump(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, OSError):
        writer.close()


async def main():
    mode, first, second = sys.argv[1:4]

    async def client(reader, writer):
        try:
            if mode == "out":
                up_reader, up_writer = await asyncio.open_connection("127.0.0.1", int(second))
            else:
                up_reader, up_writer = await asyncio.open_unix_connection(second)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))
        writer.close()
        up_writer.close()

    if mode == "out":
        server = await asyncio.start_unix_server(client, first)
    else:
        server = await asyncio.start_server(client, "127.0.0.1", int(first))
    async with server:
        await server.serve_forever()


asyncio.run(main())
