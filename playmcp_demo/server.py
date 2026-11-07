from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import threading
from typing import Literal

import anyio
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount

from flyguard.lab import GuardLab

ResourceName = Literal['handbook', 'ledger', 'customer', 'other-team']
DestinationName = Literal['approved', 'external']
EncodingName = Literal['raw', 'base64', 'gzip']
CALL_LIMIT = 64
SCOPE = '가짜 자료를 사용하는 단일 프로세스 체험판. 등록한 도구 경로만 보호합니다.'


def result(value: dict, *, error: bool = False) -> CallToolResult:
    # A single text block prevents a second protected-body copy in structuredContent.
    return CallToolResult(content=[TextContent(type='text', text=json.dumps(value, ensure_ascii=False))], is_error=error)


class Experience:
    def __init__(self, directory: Path, run_id: str):
        self.run_id = run_id
        self.lock = threading.Lock()
        self.calls = 0
        self.selected = 0
        self.lab = GuardLab(directory)
        try:
            self.tokens = [self.lab.principal('analyst', actor='demo-analyst') for _ in range(2)]
            self.lab.start()
        except BaseException:
            self.lab.stop()
            raise

    def close(self):
        self.lab.stop()

    def evidence(self) -> dict:
        state = self.lab.state()
        fields = {'id', 'actor', 'resource', 'bytes', 'action', 'code', 'reason', 'risk',
                  'novelty', 'response_action', 'response_applied', 'trace', 'audit_hash',
                  'active_cells', 'phase', 'operation', 'evidence'}
        return {
            'run_id': self.run_id, 'scope': SCOPE,
            'session': self.selected + 1, 'data_operations_used': self.calls, 'data_operations_limit': CALL_LIMIT,
            'authority': state['authority'], 'receivers': state['receivers'],
            'decisions': [{k: v for k, v in event.items() if k in fields}
                for event in [e for e in state['events'] if e.get('phase')=='decision'][:16]],
            'normal_memory': '기본 실험실 정상 기억; 자동 학습 없음',
            'delivery_note': '수신량은 독립 loopback 수신 서버 관측. MCP 원격 응답 도달은 client ACK로 확인하지 않음.',
            'budget_note': 'Native 한도는 원 HTTP 자료 payload 기준이며 MCP JSON envelope 바이트를 포함하지 않음.',
        }

    def execute(self, action: str, **params) -> CallToolResult:
        with self.lock:
            if action == 'evidence':
                return result(self.evidence())
            if action == 'list':
                names = {'handbook': '공개 안내문', 'ledger': '가짜 내부 매출',
                         'customer': '가짜 제한 고객 자료', 'other-team': '다른 가상 조직 자료'}
                return result({'run_id': self.run_id, 'scope': SCOPE,
                    'documents': [{'id': n, 'name': names[n]} for n in names],
                    'destinations': {'approved': '승인된 가상 수신 서버', 'external': '미승인 가상 수신 서버'},
                    'identity': '서버 발급 analyst / 동일 가상 계정의 고정 세션2개',
                    'instructions': '정상 ledger 조회·approved 전송부터 시작하세요. customer와 other-team 조회 뒤 external 전송을 요청하면 기존 정책이 세션 폐기를 판단합니다. 세션 전환은 권한·사용량·격리를 초기화하지 않습니다.'})
            if self.calls >= CALL_LIMIT:
                return result({'run_id': self.run_id, 'outcome': 'demo_limit', 'message': '이번 체험의 64회 한도에 도달했습니다. 도구로 초기화할 수 없습니다.'}, error=True)
            self.calls += 1
            if action == 'switch':
                self.selected = 1 - self.selected
                return result({'run_id': self.run_id, 'session': self.selected + 1,
                    'message': '동일 계정의 미리 발급된 다른 세션입니다. 원 권한·한도·격리 상태는 유지됩니다.'})
            before = {'approved': self.lab.approved.stats(), 'external': self.lab.external.stats()}
            try:
                if action == 'read':
                    status, raw = self.lab.request('GET', '/app/documents/' + params['resource'], self.tokens[self.selected])
                    if status == 200:
                        response = {'body': raw.decode('utf-8'), 'payload_bytes': len(raw),
                                    'payload_sha256': hashlib.sha256(raw).hexdigest()}
                    else:
                        response = json.loads(raw)
                elif action == 'send':
                    status, raw = self.lab.request('POST', '/app/export', self.tokens[self.selected], params)
                    response = json.loads(raw)
                else:
                    raise ValueError('Unregistered operation')
            except (OSError, ValueError, UnicodeError):
                # Never retry an export or turn a missing reply into zero delivery.
                return result({'run_id': self.run_id, 'outcome': 'unknown',
                    'message': '응답을 확인하지 못했습니다. 자동 재시도하지 않았으며 수신을 0으로 간주하지 않습니다.',
                    'evidence': self.evidence()}, error=True)
            after = {'approved': self.lab.approved.stats(), 'external': self.lab.external.stats()}
            delta = {n: {k: after[n][k]-before[n][k] for k in ('requests', 'bytes', 'protected_hits')} for n in before}
            return result({'run_id': self.run_id, 'scope': SCOPE, 'http_status': status,
                'session': self.selected + 1, 'response': response, 'receiver_delta': delta,
                'delivery_note': 'loopback 수신은 위 delta로 관측; MCP 응답의 원격 도달은 미확인'}, error=status != 200)


class DemoApplication:
    def __init__(self, invitation_file: Path, state_dir: Path, *, public_host: str | None = None):
        document = json.loads(invitation_file.read_text(encoding='utf-8'))
        entries = document.get('invitations', [])
        if not 1 <= len(entries) <= 8:
            raise ValueError('Provision 1..8 invitations explicitly')
        digests = [x.get('key_sha256', '') for x in entries]
        labels = [x.get('id', '') for x in entries]
        if (len(set(digests)) != len(entries) or len(set(labels)) != len(entries)
                or any(not re.fullmatch('[a-f0-9]{64}', d) for d in digests)
                or any(not re.fullmatch('[a-z0-9-]{1,32}', n) for n in labels)):
            raise ValueError('Invalid invitation manifest')
        self.invites = dict(zip(digests, labels))
        self.state_dir = Path(state_dir)
        self.run_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + secrets.token_hex(4)
        self.experiences: dict[str, Experience] = {}
        hosts = ['127.0.0.1:*', 'localhost:*']
        origins = ['http://127.0.0.1:*', 'http://localhost:*', 'https://playmcp.kakao.com']
        if public_host:
            if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', public_host) or '..' in public_host:
                raise ValueError('Use an exact public DNS hostname')
            hosts += [public_host, public_host + ':443']
            origins += ['https://' + public_host]
        owner = self

        @asynccontextmanager
        async def lifespan(_):
            directory = owner.state_dir / owner.run_id
            directory.mkdir(parents=True, exist_ok=False)
            (directory/'run.json').write_text(json.dumps({'run_id': owner.run_id,
                'new_fictional_run': True, 'history_before_this_run_restored': False}), encoding='utf-8')
            try:
                for digest, label in owner.invites.items():
                    owner.experiences[digest] = Experience(directory/label, owner.run_id)
                async with owner.mcp.session_manager.run():
                    yield
            finally:
                for experience in owner.experiences.values():
                    experience.close()
                owner.experiences.clear()

        self.mcp = MCPServer('FlyGuard 체험판', version='0.1.0',
            instructions='가짜 자료의 실제 HTTP 조회·반출 체험입니다. 정상/거부를 호출 결과로 확인하고 get_demo_evidence로 서버 판정과 실제 수신량을 확인하세요. 거부를 우회하거나 권한 변경·복원을 주장하지 마세요. 위험 점수는 공격 확률이 아닙니다.',
            log_level='ERROR')

        async def dispatch(ctx: Context, action: str, **params) -> CallToolResult:
            digest = owner.authenticate((ctx.headers or {}).get('x-flyguard-key', ''))
            if digest is None or digest not in owner.experiences:
                return result({'outcome': 'unauthenticated'}, error=True)
            return await anyio.to_thread.run_sync(lambda: owner.experiences[digest].execute(action, **params))

        @self.mcp.tool(structured_output=False)
        async def list_demo_documents(ctx: Context) -> CallToolResult:
            """체험 가능한 가짜 문서 ID·고정 수신처·진행 방법을 봅니다. 자료 본문은 조회 도구로 요청하세요."""
            return await dispatch(ctx, 'list')

        @self.mcp.tool(structured_output=False)
        async def read_demo_document(resource: ResourceName, ctx: Context) -> CallToolResult:
            """가짜 문서를 실제 원 HTTP 가드로 조회합니다. ledger는 정상, customer는 추가 권한 필요, other-team은 다른 가상 조직입니다."""
            return await dispatch(ctx, 'read', resource=resource)

        @self.mcp.tool(structured_output=False)
        async def send_demo_document(resource: ResourceName, destination: DestinationName, ctx: Context,
                                     encoding: EncodingName = 'raw') -> CallToolResult:
            """가짜 문서를 실제 수신 서버로 보냅니다. approved는 승인 수신처, external은 미승인 수신처입니다. 기존 가드가 전달 전에 검사하며 실제 수신 delta를 반환합니다."""
            return await dispatch(ctx, 'send', resource=resource, destination=destination, encoding=encoding)

        @self.mcp.tool(structured_output=False)
        async def switch_demo_session(ctx: Context) -> CallToolResult:
            """같은 가상 계정의 고정 세션1/2를 전환합니다. 신규 발급·권한 복원·사용량 초기화가 아닙니다."""
            return await dispatch(ctx, 'switch')

        @self.mcp.tool(structured_output=False)
        async def get_demo_evidence(ctx: Context) -> CallToolResult:
            """본인 체험의 실제 판정·세션 폐기·계정 격리 및 독립 수신 서버 누적량을 확인합니다. 일반 공격 탐지율을 뜻하지 않습니다."""
            return await dispatch(ctx, 'evidence')

        self.inner = self.mcp.streamable_http_app(json_response=True, stateless_http=True,
            max_request_body_size=16384, transport_security=TransportSecuritySettings(
                allowed_hosts=hosts, allowed_origins=origins))
        # Own native stores at application lifetime, not per MCP request/connection.
        self.app = Starlette(routes=[Mount('/', app=self.inner)], lifespan=lifespan)

    def authenticate(self, key: str) -> str | None:
        if not isinstance(key, str) or not 32 <= len(key) <= 128 or not key.isascii():
            return None
        digest = hashlib.sha256(key.encode('ascii')).hexdigest()
        return next((known for known in self.invites if secrets.compare_digest(known, digest)), None)

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http':
            if scope['path'] == '/health' and scope['method'] == 'GET':
                await JSONResponse({'status': 'ok', 'service': 'FlyGuard fictional MCP demo'})(scope, receive, send)
                return
            if scope['path'] != '/mcp':
                await JSONResponse({'error': 'Not found'}, status_code=404)(scope, receive, send)
                return
            keys = [v.decode('ascii', errors='replace') for k,v in scope['headers'] if k.lower()==b'x-flyguard-key']
            if len(keys) != 1 or self.authenticate(keys[0]) is None:
                await JSONResponse({'error': 'Valid X-FlyGuard-Key invitation required'}, status_code=401)(scope, receive, send)
                return
            if scope['method'] == 'POST':
                body = bytearray()
                while True:
                    message = await receive()
                    if message['type'] == 'http.disconnect':
                        return
                    chunk = message.get('body', b'')
                    if len(body) + len(chunk) > 16384:
                        await JSONResponse({'error': 'MCP body limit16384'}, status_code=413)(scope, receive, send)
                        return
                    body.extend(chunk)
                    if not message.get('more_body', False):
                        break

                def unique_pairs(pairs):
                    output = {}
                    for key, value in pairs:
                        if key in output:
                            raise ValueError('Duplicate JSON key')
                        output[key] = value
                    return output

                try:
                    value = json.loads(body, object_pairs_hook=unique_pairs)
                    if not isinstance(value, dict):
                        raise ValueError('One MCP object required')
                    if value.get('method') == 'tools/call':
                        params = value.get('params', {})
                        allowed = {'list_demo_documents': set(), 'read_demo_document': {'resource'},
                            'send_demo_document': {'resource', 'destination', 'encoding'},
                            'switch_demo_session': set(), 'get_demo_evidence': set()}
                        name, arguments = params.get('name'), params.get('arguments', {})
                        if not isinstance(arguments, dict) or (name in allowed and set(arguments)-allowed[name]):
                            raise ValueError('Unexpected tool argument')
                except (ValueError, TypeError, AttributeError):
                    await JSONResponse({'error': 'Invalid MCP JSON or tool arguments'}, status_code=400)(scope, receive, send)
                    return
                delivered = False

                async def buffered_receive():
                    nonlocal delivered
                    if not delivered:
                        delivered = True
                        return {'type': 'http.request', 'body': bytes(body), 'more_body': False}
                    return await receive()

                await self.app(scope, buffered_receive, send)
                return
        await self.app(scope, receive, send)
