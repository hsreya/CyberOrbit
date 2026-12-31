"""Plays the visitor for test-honeypot-sandbox.ts, from inside Ubuntu. Traffic from Ubuntu to itself never passes the
network card that Suricata watches, so these tests add nothing to the real alerts. One JSON job per input line."""
import asyncio
import json
import sys

gate = asyncio.Semaphore(20)


async def visit(job):
    got = b""
    async with gate:
        try:
            reader, writer = await asyncio.open_connection(job["host"], job["port"])

            async def send():
                for text in job["sends"]:
                    await asyncio.sleep(job["pause"])
                    writer.write(text.encode("latin-1"))
                    await writer.drain()

            sending = asyncio.create_task(send())
            try:
                while part := await asyncio.wait_for(reader.read(65536), job["patience"]):
                    got += part
                ended = True
            except asyncio.TimeoutError:
                ended = False
            except OSError:
                ended = True
            sending.cancel()
            await asyncio.gather(sending, return_exceptions=True)
            writer.close()
        except OSError:
            ended = True
    print(json.dumps({"id": job["id"], "got": got.decode("latin-1"), "ended": ended}), flush=True)


async def main():
    lines = asyncio.StreamReader(limit=2**22)
    await asyncio.get_running_loop().connect_read_pipe(lambda: asyncio.StreamReaderProtocol(lines), sys.stdin)
    jobs = set()
    while line := await lines.readline():
        task = asyncio.create_task(visit(json.loads(line)))
        jobs.add(task)
        task.add_done_callback(jobs.discard)


asyncio.run(main())
