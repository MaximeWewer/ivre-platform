"""Checks run inside the test stack, see tests/run.sh.

    smoke.py first     after the import of the connect scan
    smoke.py second    after the import of the SYN scan
"""

import http.server
import json
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

WEB = 'http://web:8080'
TARGET = '172.31.250.3'
UDP_TARGET = '172.31.250.5'
KEY = ec.generate_private_key(ec.SECP256R1())
# A new key at each start: a new name, so that the web server fetches it.
KEY_ID = secrets.token_hex(8)


def token(user, roles, audience='http://web:8080', lifetime=300):
    claims = {'username': user, 'roles': roles, 'iss': 'https://proxy.example.com', 'aud': audience,
              'exp': int(time.time()) + lifetime}
    return jwt.encode(claims, KEY, algorithm='ES256', headers={'kid': KEY_ID})


class Keys(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # pylint: disable=invalid-name
        jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key()))
        jwk.update(kid=KEY_ID, use='sig', alg='ES256')
        body = json.dumps({'keys': [jwk]}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def get(path, headers=None):
    request = urllib.request.Request(WEB + path, headers={'Referer': WEB + '/', **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read(), error.headers


def check(name, condition, detail=''):
    print(('ok   ' if condition else 'FAIL ') + name + (f': {detail}' if detail and not condition else ''), flush=True)
    if not condition:
        sys.exit(1)


def as_user(user='bob', roles=('analysts',), **options):
    return {'Teleport-Jwt-Assertion': token(user, list(roles), **options)}


def test_access():
    check('health without token', get('/healthz')[0] == 200)
    check('no token refused', get('/cgi/view?limit=1')[0] == 401)
    check('static files need a token', get('/index.html')[0] == 401)
    check('forged user header refused', get('/cgi/view?limit=1', {'Remote-User': 'alice', 'X-Remote-User': 'alice'})[0] == 401)
    check('role without access refused', get('/cgi/view?limit=1', as_user('carol', ['other']))[0] == 403)
    check('wrong audience refused', get('/cgi/view?limit=1', as_user(audience='http://elsewhere'))[0] == 403)
    check('expired token refused', get('/cgi/view?limit=1', as_user(lifetime=-600))[0] == 403)
    check('unsigned token refused', get('/cgi/view?limit=1', {'Teleport-Jwt-Assertion': 'a.b.c'})[0] == 403)
    status, body, headers = get('/index.html', as_user())
    check('interface served', status == 200 and b'<html' in body.lower(), str(len(body)))
    check('browser kept on this server', "default-src 'self'" in (headers.get('Content-Security-Policy') or ''))
    check('user accepted', get('/cgi/view?limit=1', as_user())[0] == 200)
    check('administrator accepted', get('/cgi/view?limit=1', as_user('alice', ['ivre-admins']))[0] == 200)

    from ivre.db import db  # pylint: disable=import-outside-toplevel

    check('administrator follows the proxy', bool(db.auth.get_user_by_email('alice').get('is_admin')))
    check('user is not administrator', not db.auth.get_user_by_email('bob').get('is_admin'))


def test_results(step):
    # The web server waits 30 seconds between two fetches of the keys: a new key may be refused meanwhile.
    for _ in range(9):
        status, body, _ = get('/cgi/view?limit=50', as_user())
        if status != 403:
            break
        time.sleep(5)
    check('results readable', status == 200, str(status))
    hosts = {host['addr']: host for host in json.loads(body)}
    check('target in the view', TARGET in hosts, str(sorted(hosts)))
    host = hosts[TARGET]
    ports = {port['port']: port for port in host.get('ports', []) if port.get('state_state') == 'open'}
    check('open port found', 8080 in ports, str(sorted(ports)))
    check('closed port not reported', 9 not in ports)
    check('service identified by Nmap', bool(ports[8080].get('service_name')), str(ports[8080]))
    scripts = {script['id'] for port in host.get('ports', []) for script in port.get('scripts', [])}
    check('web server described by httpx', any('httpx' in name for name in scripts), str(sorted(scripts)))
    sources = host.get('source') if isinstance(host.get('source'), list) else [host.get('source')]
    expected = ['test-scanner'] if step == 'first' else ['test-scanner', 'test-scanner-syn']
    check('one run of each source in the view', sorted(sources) == expected, str(sources))
    runs = [category for category in host.get('categories', []) if category.startswith('run-')]
    check('one run per source', len(runs) == len(expected), str(runs))
    if step == 'second':
        udp = [port['port'] for port in hosts.get(UDP_TARGET, {}).get('ports', [])
               if port.get('protocol') == 'udp' and port.get('state_state') == 'open']
        check('UDP service found', udp == [5353], f'{sorted(hosts)} {udp}')

    from ivre.db import db  # pylint: disable=import-outside-toplevel

    imported = db.nmap.db['platform_imports'].count_documents({'files': {'$gt': 0}})
    check('runs remembered', imported == (1 if step == 'first' else 2), str(imported))
    check('refused run left no trace', db.nmap.db['platform_imports'].count_documents({'files': 0}) == 0)


def main():
    step = sys.argv[1]
    server = http.server.HTTPServer(('0.0.0.0', 8099), Keys)  # nosec B104: test network only
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if step == 'first':
        test_access()
    test_results(step)
    print('smoke: ok', flush=True)


if __name__ == '__main__':
    main()
