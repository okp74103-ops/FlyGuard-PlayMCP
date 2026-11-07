import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets


def main():
    parser = argparse.ArgumentParser(description='FlyGuard fictional MCP experience')
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init', help='Explicitly create synthetic invitations; never overwrite')
    init.add_argument('--directory', type=Path, required=True)
    init.add_argument('--count', type=int, default=2, choices=range(1,9))
    serve = sub.add_parser('serve')
    serve.add_argument('--invitations', type=Path, default=os.environ.get('FLYGUARD_INVITATIONS_FILE'))
    serve.add_argument('--state-dir', type=Path, default=os.environ.get('FLYGUARD_DEMO_STATE', '.local-state/playmcp'))
    serve.add_argument('--host', default=os.environ.get('BIND_HOST', '127.0.0.1'))
    serve.add_argument('--public-host', default=os.environ.get('PUBLIC_HOST'))
    serve.add_argument('--port', type=int, default=int(os.environ.get('PORT', '8795')))
    serve.add_argument('--stop-file', type=Path)
    args = parser.parse_args()
    if args.command == 'init':
        args.directory.mkdir(parents=True, exist_ok=False)
        entries, raw = [], []
        for i in range(args.count):
            key = secrets.token_urlsafe(32)
            label = f'visitor-{i+1}'
            entries.append({'id': label, 'key_sha256': hashlib.sha256(key.encode()).hexdigest()})
            raw.append(label + ': ' + key)
        (args.directory/'invitations.json').write_text(json.dumps({'invitations':entries},indent=2),encoding='utf-8')
        (args.directory/'invitation-keys.txt').write_text('\n'.join(raw)+'\n',encoding='utf-8')
        print('Created invitations. Private keys are in invitation-keys.txt; do not publish or include in archives.')
        return
    if args.invitations is None or not args.invitations.is_file():
        parser.error('An explicitly provisioned invitation manifest is required; run init separately')
    if args.host != '127.0.0.1' and not args.public_host:
        parser.error('A non-loopback bind requires an exact --public-host')
    import uvicorn
    from .server import DemoApplication
    app = DemoApplication(args.invitations, args.state_dir, public_host=args.public_host)
    server = uvicorn.Server(uvicorn.Config(app, host=args.host, port=args.port,
        log_level='warning', access_log=False, proxy_headers=False, timeout_graceful_shutdown=20))

    async def run():
        async def stop_when_requested():
            while not server.should_exit:
                if args.stop_file and args.stop_file.exists():
                    server.should_exit = True
                    return
                await asyncio.sleep(.25)
        watcher = asyncio.create_task(stop_when_requested())
        try:
            await server.serve()
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)
    asyncio.run(run())


if __name__ == '__main__':
    main()
