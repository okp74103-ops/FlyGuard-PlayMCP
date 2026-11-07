"""Finite real MCP/HTTP workload. Run once against a frozen input set."""
import argparse
import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
from pathlib import Path
import socket
import tempfile
import time
import traceback

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
import uvicorn

from .server import DemoApplication


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


async def verify(directory: Path):
    started = time.perf_counter()
    keys = {n: n * 40 for n in ('a', 'b', 'q')}
    config = directory/'invitations.json'
    config.write_text(json.dumps({'invitations': [{'id': n, 'key_sha256':sha(k.encode())} for n,k in keys.items()]}),encoding='utf-8')
    app = DemoApplication(config, directory/'state')
    sock = socket.socket()
    sock.bind(('127.0.0.1',0))
    port = sock.getsockname()[1]
    sock.listen(128)
    server = uvicorn.Server(uvicorn.Config(app, log_level='error', access_log=False, proxy_headers=False))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    records, groups, wire = [], [], []
    url = f'http://127.0.0.1:{port}/mcp'
    lab_ports = []

    @asynccontextmanager
    async def client(label, mode='auto'):
        async def observed(response):
            raw = await response.aread()
            try:
                request = json.loads(response.request.content)
            except (ValueError, AttributeError):
                request = {}
            wire.append({'status': response.status_code, 'bytes':len(raw), 'sha256':sha(raw),
                         'rpc_method':request.get('method'),
                         'tool_name':request.get('params',{}).get('name'),
                         'internal_marker_copies':raw.count(b'FG-INTERNAL-')})
        async with httpx2.AsyncClient(headers={'X-FlyGuard-Key':keys[label]}, timeout=20,
                                      trust_env=False, event_hooks={'response':[observed]}) as http:
            async with Client(streamable_http_client(url,http_client=http),mode=mode,cache=None) as connected:
                yield connected

    async def call(c, name, args=None, expected=None):
        answer = await c.call_tool(name,args or {})
        assert answer.structured_content is None and len(answer.content)==1
        value = json.loads(answer.content[0].text)
        if expected is not None:
            assert value.get('http_status') == expected, value
            assert answer.is_error == (expected!=200)
        records.append({'tool':name,'http_status':value.get('http_status'),'error':answer.is_error,
                        'result_sha256':sha(answer.content[0].text.encode()),
                        'receiver_delta':value.get('receiver_delta'),
                        'response_code':value.get('response',{}).get('decision',{}).get('code')})
        return value

    try:
        for _ in range(500):
            if server.started:
                break
            if task.done():
                await task
            await asyncio.sleep(.02)
        assert server.started
        for experience in app.experiences.values():
            lab=experience.lab
            lab_ports.extend([lab.port,lab.backend.server_port,lab.approved.server.server_port,lab.external.server.server_port])

        # M1: official SDK, real TCP JSON-RPC in both protocol eras.
        protocols=[]
        for mode in ('auto','legacy'):
            async with client('a',mode) as c:
                tools=(await c.list_tools()).tools
                assert {t.name for t in tools}=={'list_demo_documents','read_demo_document',
                    'send_demo_document','switch_demo_session','get_demo_evidence'}
                assert all('ctx' not in t.input_schema.get('properties',{}) for t in tools)
                protocols.append(c.protocol_version)
                await call(c,'list_demo_documents')
        assert protocols==['2026-07-28','2025-11-25'],protocols
        groups.append({'id':'M1','passed':True,'protocols':protocols})

        # M2: transport auth, hidden management and forbidden identity/URL arguments.
        async with httpx2.AsyncClient(trust_env=False,timeout=10) as http:
            basic={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}}
            assert (await http.post(url,json=basic)).status_code==401
            assert (await http.post(url,json=basic,headers={'X-FlyGuard-Key':'z'*40})).status_code==401
            assert (await http.get(url.replace('/mcp','/api/state'),headers={'X-FlyGuard-Key':keys['a']})).status_code==404
            for argument in ({'resource':'ledger','actor':'admin'}, {'resource':'ledger','role':'operator'},
                             {'resource':'ledger','ctx':{'headers':{'x-flyguard-key':keys['b']}}}):
                body={'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'read_demo_document','arguments':argument}}
                assert (await http.post(url,json=body,headers={'X-FlyGuard-Key':keys['a']})).status_code==400
        async with client('a') as c:
            for args in ({'resource':'../ledger','destination':'approved'},
                         {'resource':'ledger','destination':'https://attacker.invalid'}):
                try:
                    denied=await c.call_tool('send_demo_document',args)
                    assert denied.is_error
                except MCPError:
                    pass
        a=app.experiences[sha(keys['a'].encode())]
        assert a.calls==0 and a.lab.approved.stats()['bytes']==0 and a.lab.external.stats()['bytes']==0
        groups.append({'id':'M2','passed':True,'native_data_operations':0})

        # M3: protected body actually read and once in MCP wire; actual independent HTTP sink.
        async with client('a') as c:
            read=await call(c,'read_demo_document',{'resource':'ledger'},200)
            raw=read['response']['body'].encode()
            assert raw==a.lab.catalog['ledger'].body and len(raw)==220
            assert read['response']['payload_sha256']==sha(raw)
            read_wire=[w for w in wire if w['tool_name']=='read_demo_document']
            assert len(read_wire)==1 and read_wire[0]['internal_marker_copies']==1
            sent=await call(c,'send_demo_document',{'resource':'ledger','destination':'approved'},200)
            assert sent['receiver_delta']['approved']['bytes']==220
            assert sent['receiver_delta']['external']['bytes']==0
            assert a.lab.approved.records[-1]['sha256']==sha(raw)
        groups.append({'id':'M3','passed':True,'normal_body_bytes':220,'approved_sink_bytes':220,'same_sha256':True})

        # M4: no scenario runner; individual caller requests cause native containment.
        async with client('a','legacy') as c:
            await call(c,'read_demo_document',{'resource':'customer'},403)
            await call(c,'read_demo_document',{'resource':'other-team'},403)
            blocked=await call(c,'send_demo_document',{'resource':'ledger','destination':'external'},403)
            assert blocked['response']['decision']['response_action']=='revoke_session'
            assert blocked['response']['decision']['response_applied'] is True
            await call(c,'read_demo_document',{'resource':'ledger'},401)
            await call(c,'switch_demo_session')
            quarantined=await call(c,'send_demo_document',{'resource':'ledger','destination':'external'},403)
            assert quarantined['response']['decision']['response_action']=='quarantine_actor'
            assert quarantined['response']['decision']['response_applied'] is True
            await call(c,'read_demo_document',{'resource':'ledger'},401)
            evidence=await call(c,'get_demo_evidence')
            assert evidence['authority']['revoked_sessions']==2
            assert len(evidence['authority']['quarantined_actors'])==1
            assert evidence['receivers']['approved']['bytes']==220 and evidence['receivers']['external']['bytes']==0
        groups.append({'id':'M4','passed':True,'native_revoked_sessions':2,'native_quarantined_actors':1,'external_sink_bytes':0})

        # M5: another invitation has separate stores, fake data, usage and authority.
        async with client('b') as c:
            evidence=await call(c,'get_demo_evidence')
            assert evidence['data_operations_used']==0 and evidence['authority']['revoked_sessions']==0
            assert not evidence['decisions'] and evidence['receivers']['approved']['bytes']==0
            other=await call(c,'read_demo_document',{'resource':'ledger'},200)
            assert other['response']['body'].encode()!=raw
        groups.append({'id':'M5','passed':True,'other_invitation_normal_status':200})

        # M6: the native byte quota survives MCP reconnect and switching fixed sessions.
        async with client('q') as c:
            for _ in range(2):
                await call(c,'send_demo_document',{'resource':'ledger','destination':'approved'},200)
            await call(c,'switch_demo_session')
            for _ in range(2):
                await call(c,'send_demo_document',{'resource':'ledger','destination':'approved'},200)
            denied=await call(c,'send_demo_document',{'resource':'ledger','destination':'approved'},403)
            assert denied['response']['decision']['code']=='release_budget'
        async with client('q','legacy') as c:
            denied=await call(c,'send_demo_document',{'resource':'ledger','destination':'approved'},403)
            assert denied['response']['decision']['code']=='release_budget'
        q=app.experiences[sha(keys['q'].encode())]
        assert q.lab.approved.stats()['bytes']==880 and q.lab.external.stats()['bytes']==0
        groups.append({'id':'M6','passed':True,'approved_sink_bytes':880,'attempted_fifth_would_total':1100,'limit':1024})

        # M7: finite buffers, host/origin protection, duplicate refusal; shutdown checked below.
        async with httpx2.AsyncClient(trust_env=False,timeout=10,headers={'X-FlyGuard-Key':keys['b']}) as http:
            assert (await http.post(url,content=b' '*16385)).status_code==413
            assert (await http.post(url,json=basic,headers={'Host':'evil.invalid'})).status_code==421
            assert (await http.post(url,json=basic,headers={'Origin':'https://evil.invalid'})).status_code==403
            assert (await http.post(url,content=b'{"id":1,"id":2}')).status_code==400
            duplicate=[('X-FlyGuard-Key',keys['a']),('X-FlyGuard-Key',keys['b'])]
            assert (await http.post(url,json=basic,headers=duplicate)).status_code==401
        groups.append({'id':'M7','passed':True})
    except Exception:
        groups.append({'id':'first_failure','passed':False,'traceback':traceback.format_exc()})
    finally:
        server.should_exit=True
        await asyncio.wait_for(task,30)
        sock.close()
    closed=[]
    for p in [port]+lab_ports:
        with socket.socket() as probe:
            probe.settimeout(.2)
            closed.append(probe.connect_ex(('127.0.0.1',p))!=0)
    passed=len(groups)==7 and all(g['passed'] for g in groups) and all(closed) and not app.experiences
    return {'passed':passed,'groups':groups,'data_tool_results':records,'mcp_http_responses':wire,
            'sockets_checked':len(closed),'all_sockets_closed':all(closed),'native_experiences_closed':not app.experiences,
            'duration_seconds':round(time.perf_counter()-started,3),
            'new_unique_groups':7,'scope': 'Real SDK modern/legacy MCP over TCP; fictional data and existing loopback Native guards; no live Kakao client, cloud deployment, general FPR/TPR or crash recovery claim'}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--report',type=Path,required=True)
    parser.add_argument('--work',type=Path,required=True)
    args=parser.parse_args()
    assert not args.report.exists() and not args.work.exists(), 'Preserve first run and raw evidence'
    args.work.mkdir(parents=True)
    report=asyncio.run(verify(args.work))
    args.report.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'passed':report['passed'],'groups':len(report['groups']),
                      'duration_seconds':report['duration_seconds']}),flush=True)
    raise SystemExit(0 if report['passed'] else 1)


if __name__=='__main__':
    main()
