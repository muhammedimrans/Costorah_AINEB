#!/usr/bin/env python3
"""Phase 22, test 6: TLS across hosts, including post-quantum (hybrid X25519MLKEM768) interop with OpenSSL 3.5.

Gateway B (aineb-gw2, us-central1-b) serves TLS 1.3 with mutual TLS. The client is aineb-pq (Debian 13, OpenSSL 3.5,
which implements ML-KEM), on another VM in zone a. Phase 11 tested the hybrid only rustls <-> rustls, because the
lab's OpenSSL 3.0 had no ML-KEM: this is the first interop test against an independent TLS stack.

A signed AINEB request is captured from aineb-tool (plain HTTP to a local recorder on aineb-gw), copied to aineb-pq
and sent over each TLS connection with `openssl s_client`; the signature binds the method, path and gateway id,
not the transport, so the same bytes are valid over TLS.
Usage: python3 tls_lab.py      (needs what ra_cluster_lab.py needs)
"""
import json, os, re, statistics, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_cluster_lab as L
import redis_lab as RL  # the Recorder
from ra_cluster_lab import check, log, sh, push, wait, health

L.RESULTS = os.environ.get('RESULTS', '/opt/aineb-lab/results/phase22_tls_results.json')
PQ = '10.20.0.40'
GWB = L.GWS[1][1]
P = '/opt/aineb-lab/pki'


def pki():
    os.makedirs(P, exist_ok=True)
    o = lambda *a: subprocess.run(['openssl', *a], check=True, capture_output=True)
    for ca in ('ca', 'rogue-ca'):
        o('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', f'/CN=aineb lab {ca}',
          '-keyout', f'{P}/{ca}.key', '-out', f'{P}/{ca}.pem')
    for name, ca, san in (('server', 'ca', f'IP:{GWB}'), ('client', 'ca', None), ('rogue-client', 'rogue-ca', None)):
        o('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', f'/CN=aineb lab {name}', '-keyout', f'{P}/{name}.key', '-out', f'{P}/{name}.csr')
        ext = f'{P}/{name}.ext'
        open(ext, 'w').write((f'subjectAltName={san}\n' if san else '') + ('extendedKeyUsage=serverAuth\n' if san else 'extendedKeyUsage=clientAuth\n'))
        o('x509', '-req', '-in', f'{P}/{name}.csr', '-CA', f'{P}/{ca}.pem', '-CAkey', f'{P}/{ca}.key', '-CAcreateserial', '-days', '2', '-extfile', ext, '-out', f'{P}/{name}.pem')


def tls_gateway(kx):
    n = L.GWS[1][0]; d = f'{L.R}/{n}'
    L.gw_kill(1)
    L.gw_config(1, {'tls': {'cert_file': f'{d}/tls/server.pem', 'key_file': f'{d}/tls/server.key', 'client_ca_file': f'{d}/tls/ca.pem', 'kx': kx}})
    L.gw_start(1)
    return wait(lambda: health(1) == 200, 20, 0.2) is not None


def metrics():
    c, j = L.http(f'http://{GWB}:9444/metrics', tok=L.gw_admin_tok[1])
    return {k: j.get(k) for k in ('tls_hybrid_handshakes', 'tls_classical_handshakes', 'tls_handshake_failures')}


def client(groups, cert='client', send=True):
    """openssl s_client on aineb-pq; returns (negotiated group or None, HTTP status line or None, raw tail)."""
    certargs = f'-cert /opt/aineb-lab/pki/{cert}.pem -key /opt/aineb-lab/pki/{cert}.key' if cert else ''
    if send:
        capture_request(f'tls-{time.time_ns()}')
    inp = '/opt/aineb-lab/req.raw' if send else '/dev/null'
    rc, out = sh(PQ, f'timeout 10 openssl s_client -connect {GWB}:9443 -tls1_3 -groups {groups} -CAfile /opt/aineb-lab/pki/ca.pem {certargs} '
                     f'-verify_return_error -ign_eof < {inp} 2>&1', timeout=20)
    g = re.search(r'Negotiated TLS1.3 group: (\S+)', out) or re.search(r'(?:Server Temp Key|Peer Temp Key|group): (\S+)', out)
    st = re.search(r'HTTP/1\.1 (\d{3})', out)
    return (g.group(1).rstrip(',') if g else None), (int(st.group(1)) if st else None), out[-300:].replace('\n', ' | ')


def timed(groups, n=15):
    xs = []
    for _ in range(n):
        rc, out = sh(PQ, f'start=$(date +%s%N); timeout 10 openssl s_client -connect {GWB}:9443 -tls1_3 -groups {groups} -CAfile /opt/aineb-lab/pki/ca.pem '
                         f'-cert /opt/aineb-lab/pki/client.pem -key /opt/aineb-lab/pki/client.key -brief < /dev/null > /dev/null 2>&1; echo $(( ($(date +%s%N) - start) / 1000000 ))')
        try:
            xs.append(int(out.strip().splitlines()[-1]))
        except Exception:
            pass
    return xs


def capture_request(agent='tls-agent'):
    rec = RL.rec if RL.rec else RL.Recorder((L.SELF, 9))  # target unused: the gateway behind it is never asked
    RL.rec = rec
    try:
        subprocess.run([L.T, 'request', '--sk', f'{L.WORK}/agent.sk', '--token', L.token(agent), '--gw-id', 'gw-lab', '--url', 'http://127.0.0.1:9555/api/tls'],
                       capture_output=True, text=True, timeout=3)
    except Exception:
        pass
    raw = rec.last
    open('/tmp/req.raw', 'wb').write(raw)
    push(PQ, '/tmp/req.raw', '/opt/aineb-lab/req.raw', '0644')


def run():
    S = 'setup'
    v = sh(PQ, 'openssl version')[1]
    L.env['client'] = f'aineb-pq (us-central1-a, Debian 13): {v}'
    L.env['server'] = 'aineb-gw2 (us-central1-b): aineb-gateway, rustls 0.23 + aws-lc-rs'
    check(S, 'client VM runs OpenSSL 3.5 or later (ML-KEM support)', bool(re.search(r'OpenSSL 3\.([5-9]|\d\d)', v)), v)
    pki()
    for f in ('ca.pem', 'client.pem', 'client.key', 'rogue-client.pem', 'rogue-client.key'):
        push(PQ, f'{P}/{f}', f'/opt/aineb-lab/pki/{f}', '0644')
    d = f'{L.R}/{L.GWS[1][0]}'
    for f in ('server.pem', 'server.key', 'ca.pem'):
        push(GWB, f'{P}/{f}', f'{d}/tls/{f}')
    check(S, 'gateway B serves TLS 1.3 with mutual TLS (hybrid_preferred)', tls_gateway('hybrid_preferred'))
    capture_request()

    S = 'hybrid_preferred'
    m0 = metrics()
    g, st, raw = client('X25519MLKEM768')
    check(S, 'OpenSSL 3.5 offering only X25519MLKEM768: the hybrid is negotiated and the signed request is served', g == 'X25519MLKEM768' and st == 200, f'group {g}, HTTP {st}')
    g2, st2, raw2 = client('X25519MLKEM768:X25519')
    check(S, "OpenSSL's usual offer (hybrid first, X25519 as well): the hybrid is chosen and served", g2 == 'X25519MLKEM768' and st2 == 200, f'group {g2}, HTTP {st2}')
    g3, st3, _ = client('X25519')
    check(S, 'a classical-only client still works (X25519) and is served', g3 == 'X25519' and st3 == 200, f'group {g3}, HTTP {st3}')
    m1 = metrics()
    dh = (m1['tls_hybrid_handshakes'] or 0) - (m0['tls_hybrid_handshakes'] or 0); dc = (m1['tls_classical_handshakes'] or 0) - (m0['tls_classical_handshakes'] or 0)
    check(S, "the gateway's own counters agree with the client (2 hybrid, 1 classical)", dh == 2 and dc == 1, f'hybrid +{dh}, classical +{dc}')

    S = 'mutual_tls'
    g, st, raw = client('X25519MLKEM768', cert=None)
    check(S, 'no client certificate: refused (no HTTP response)', st is None, raw[-160:])
    g, st, raw = client('X25519MLKEM768', cert='rogue-client')
    check(S, 'a client certificate from another CA: refused', st is None, raw[-160:])

    S = 'hybrid_required'
    check(S, 'gateway B restarted with kx = hybrid_required', tls_gateway('hybrid_required'))
    capture_request('tls-agent-2')
    g, st, _ = client('X25519MLKEM768')
    check(S, 'the hybrid client is served', g == 'X25519MLKEM768' and st == 200, f'group {g}, HTTP {st}')
    f0 = metrics()['tls_handshake_failures'] or 0
    g, st, raw = client('X25519')
    f1 = metrics()['tls_handshake_failures'] or 0
    check(S, 'a classical-only client is refused, and the refusal is counted', st is None and f1 == f0 + 1, f'{raw[-120:]} | failures +{f1 - f0}')

    S = 'classical_only'
    check(S, 'gateway B restarted with kx = classical_only', tls_gateway('classical_only'))
    g, st, raw = client('X25519MLKEM768')
    check(S, 'a client that offers ONLY the hybrid gets no handshake (the gateway really does not offer it)', st is None and g != 'X25519MLKEM768', raw[-140:])
    g, st, _ = client('X25519MLKEM768:X25519')
    check(S, 'a client offering both falls back to X25519', g == 'X25519', f'group {g}')

    S = 'cost'
    tls_gateway('hybrid_preferred')
    h, c = timed('X25519MLKEM768'), timed('X25519')
    L.metrics['handshake_ms_cross_zone_incl_process_start'] = {'hybrid': L.stats(h), 'classical': L.stats(c)}
    check(S, 'full mutual-TLS handshake across zones a -> b, hybrid vs classical (openssl s_client, process start included)', len(h) > 10 and len(c) > 10,
          f'hybrid p50 {L.pct(h, .5)} ms, classical p50 {L.pct(c, .5)} ms')


if __name__ == '__main__':
    L.prepare()
    L.s_setup()
    try:
        log('---- tls')
        try:
            run()
        except Exception as e:
            check('tls', 'scenario ran to completion', False, f'{type(e).__name__}: {e}')
    finally:
        L.save()
        bad = [r for r in L.results if not r['ok']]
        log(f'{len(L.results)} checks, {len(bad)} failed; results in {L.RESULTS}')
