#!/usr/bin/env python3
"""Exercise an existing desktop binary's MCP stdio endpoint without a GUI session."""

import argparse
import asyncio
import json
import os
from pathlib import Path


BINARY = Path(__file__).resolve().parents[1] / 'target/debug/martyrdom-desktop'
VERSION = '2025-03-26'
NAVIGATE = 'martyrdom_navigate'
TOOLS = ('martyrdom_status', 'martyrdom_sources', 'martyrdom_artifact_counts', NAVIGATE)
VIEWS = {'files', 'artifacts', 'accounts', 'registry', 'summary'}


async def exercise(process):
    async def send(method, params, request_id=None):
        message = {'jsonrpc': '2.0', 'method': method, 'params': params}
        if request_id is not None:
            message['id'] = request_id
        process.stdin.write((json.dumps(message) + '\n').encode())
        await process.stdin.drain()
        if request_id is None:
            return
        line = await process.stdout.readline()
        if not line:
            raise AssertionError(f'Unexpected EOF during {method}')
        reply = json.loads(line)
        assert reply['jsonrpc'] == '2.0' and reply['id'] == request_id, method
        assert ('result' in reply) != ('error' in reply), method
        return reply

    hello = await send('initialize', {
        'protocolVersion': VERSION,
        'clientInfo': {'name': 'synthetic-stdio-test', 'version': '1'},
        'capabilities': {},
    }, 1)
    assert hello['result']['protocolVersion'] == VERSION
    assert 'tools' in hello['result']['capabilities']
    assert hello['result']['serverInfo']['name']
    await send('notifications/initialized', {})

    listing = await send('tools/list', {}, 2)
    tools = listing['result']['tools']
    assert sorted(tool['name'] for tool in tools) == sorted(TOOLS)
    for tool in tools:
        schema = tool['inputSchema']
        assert schema['type'] == 'object'
        if tool['name'] == NAVIGATE:
            assert schema['required'] == ['view']
            assert set(schema['properties']['view']['enum']) == VIEWS
        else:
            assert not schema.get('properties')

    for request_id, name in enumerate(TOOLS, 3):
        arguments = {'view': 'summary'} if name == NAVIGATE else {}
        reply = await send('tools/call', {'name': name, 'arguments': arguments}, request_id)
        assert reply['result']['isError'] is True, name
        assert reply['result']['content'][0]['text'].strip(), name

    process.stdin.close()
    assert not await process.stdout.read(), 'Unexpected extra stdio output'
    assert await process.wait() == 0, 'Bridge failed on EOF'


async def run(binary):
    env = os.environ.copy()
    for key in ('MARTYRDOM_MCP_TOKEN', 'MARTYRDOM_MCP_PORT', 'DISPLAY', 'WAYLAND_DISPLAY'):
        env.pop(key, None)
    process = await asyncio.create_subprocess_exec(
        binary.resolve(), '--mcp', env=env,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        await asyncio.wait_for(exercise(process), timeout=10)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=BINARY)
    if not __debug__:
        parser.error('Run without Python optimization to enable assertions')
    asyncio.run(run(parser.parse_args().binary))
    print('Disconnected MCP stdio checks passed')
