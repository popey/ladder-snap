"""Exercise a disposable strict HTTP service using content from an owned origin."""
import base64
import http.client
import http.server
import threading
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request

import yaml

UNIT = 'snap.ladder.ladder.service'
ROOT = Path(__file__).resolve().parents[1]


def require(value, message):
    if not value:
        raise RuntimeError(message)


def run(args, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=60, **kwargs)
    if result.returncode:
        raise RuntimeError(args[0] + ' failed: ' + result.stderr[-4000:])
    return result.stdout.strip()


def sha(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def identity(recipe, metadata, source):
    for field in ('name', 'version', 'base', 'grade', 'confinement'):
        require(metadata.get(field) == recipe[field], 'Installed metadata mismatch: ' + field)
    require(metadata['confinement'] == 'strict', 'Strict confinement required')
    require(source == recipe['parts']['ladder']['source-commit'], 'Installed source mismatch')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SnapdConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/run/snapd.socket')


def snapd_configuration(values=None):
    client = SnapdConnection('localhost', timeout=15)
    try:
        client.request('GET' if values is None else 'PUT', '/v2/snaps/ladder/conf',
                       body=None if values is None else json.dumps(values),
                       headers={'Content-Type': 'application/json'})
        response = client.getresponse()
        payload = response.read(1024 * 1024)
        require(response.status == (200 if values is None else 202), 'Snapd configuration API rejected request')
        data = json.loads(payload)
        if values is None:
            require(isinstance(data.get('result'), dict), 'Unexpected snapd configuration response')
            return data['result']
        change = data.get('change', '')
        require(isinstance(change, str) and change.isascii() and change.isdigit(), 'Missing snapd change identity')
        return subprocess.run(['snap', 'watch', change], capture_output=True, text=True, timeout=60)
    finally:
        client.close()


def main():
    require(os.geteuid() == 0, 'Run in a disposable guest as root for service lifecycle checks')
    require(snapd_configuration() == {}, 'Refusing existing service settings')
    evidence = ROOT / 'test-results'
    evidence.mkdir(exist_ok=True)
    report = {'passed': False, 'checks': [], 'scope': 'amd64 strict HTTP service with test-owned content'}
    password = secrets.token_hex(24)
    userpass = 'fixture:' + password
    authorization = 'Basic ' + base64.b64encode(userpass.encode()).decode()
    marker = 'snapstead-owned-' + secrets.token_hex(12)
    content = ('<!doctype html><html><body><h1>' + marker + '</h1></body></html>').encode()
    requests = []
    server = None
    owned = False
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def clean(text):
        for value in (authorization, userpass, password):
            text = text.replace(value, '[redacted]')
        return text

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            if self.path != '/owned':
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, *args):
            pass

    def request(port, path='/', authenticated=False):
        headers = {'Authorization': authorization} if authenticated else {}
        req = urllib.request.Request(f'http://127.0.0.1:{port}' + path, headers=headers)
        try:
            with opener.open(req, timeout=2) as response:
                return response.status, response.read(1024 * 1024)
        except urllib.error.HTTPError as error:
            return error.code, error.read(1024 * 1024)

    def wait(predicate, message):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                pass
            time.sleep(0.25)
        raise RuntimeError(message)

    def pid():
        return int(run(['systemctl', 'show', UNIT, '-p', 'MainPID', '--value']))

    def confined():
        process = pid()
        require(process > 0, 'Missing service process')
        require(Path(f'/proc/{process}/attr/current').read_text().strip() ==
                'snap.ladder.ladder (enforce)', 'Service confinement mismatch')
        require(Path(f'/proc/{process}/exe').resolve() == binary.resolve(), 'Service executable mismatch')
        return process

    def settings(values):
        # Send credentials directly over snapd's local root-authenticated socket.
        result = snapd_configuration(values)
        require(result.returncode == 0, 'Configuration change failed: ' + result.stderr[-2000:])

    def owned_content(port, authenticated):
        target = f'http://127.0.0.1:{server.server_port}/owned'
        status, data = request(port, '/api/' + target, authenticated)
        require(status == 200, 'Owned content API request failed')
        api = json.loads(data)
        require(api['version'] == recipe['version'], 'API binary version mismatch')
        require(marker in api['body'], 'Owned content absent from API response')
        status, raw = request(port, '/raw/' + target, authenticated)
        require(status == 200 and marker.encode() in raw, 'Owned raw content request failed')
        require(requests and set(requests) == {'/owned'}, 'Unexpected origin request')

    try:
        recipe = yaml.safe_load((ROOT / 'snap/snapcraft.yaml').read_text())
        root = Path('/snap/ladder/current').resolve(strict=True)
        meta = yaml.safe_load((root / 'meta/snap.yaml').read_text())
        source = (root / 'usr/share/ladder/upstream-revision').read_text().strip()
        identity(recipe, meta, source)
        require(yaml.safe_load((root / 'snap/snapcraft.yaml').read_text()) == recipe, 'Embedded recipe mismatch')
        artifact = Path(os.environ['SNAP_FILE']).resolve(strict=True)
        digest = sha(artifact)
        require(sha('/var/lib/snapd/snaps/ladder_' + root.name + '.snap') == digest,
                'Installed artifact differs from candidate')
        binary = root / 'ladder'
        report.update(artifact_sha256=digest, binary_sha256=sha(binary), source_commit=source,
                      version=meta['version'])
        report['checks'].append('installed-identity')
        owned = True
        run(['snap', 'stop', 'ladder'])
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        sockets = [socket.socket(), socket.socket()]
        try:
            for sock in sockets:
                sock.bind(('127.0.0.1', 0))
            first, second = [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets:
                sock.close()
        settings({'port': str(first)})
        run(['snap', 'start', 'ladder'])
        wait(lambda: request(first)[0] == 200, 'Service did not become ready')
        require(b'Proxy Search' in request(first)[1], 'Application form missing')
        initial_pid = confined()
        report['checks'].append('service-start-and-confinement')
        owned_content(first, False)
        report['checks'].append('owned-http-content-and-version')
        # Observe steady service health before the next batch of configuration
        # changes. Six scripted starts in a few seconds exceed systemd's normal
        # Ubuntu runner rate limit even when every process exits successfully.
        require(run(['systemctl', 'show', UNIT, '-p', 'StartLimitIntervalUSec', '--value']) == '10s',
                'Unexpected runner restart limit; review the lifecycle pacing')
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            require(pid() == initial_pid and request(first)[0] == 200, 'Service failed during steady health check')
            time.sleep(0.5)
        report['checks'].append('sustained-service-health')
        for values in ({'port': '0'}, {'port': '65536'}, {'port': '9' * 40}, {'userpass': 'missing-separator'}):
            invalid = snapd_configuration(values)
            require(invalid.returncode != 0, 'Invalid service configuration accepted')
            require(snapd_configuration() == {'port': str(first)},
                    'Rejected configuration changed stored settings')
            require(pid() == initial_pid and request(first)[0] == 200, 'Rejected configuration interrupted service')
        report['checks'].append('invalid-configuration-rollback')
        settings({'userpass': userpass})
        wait(lambda: request(first)[0] == 401, 'Basic authentication was not applied')
        require(request(first, authenticated=True)[0] == 200, 'Valid Basic authentication rejected')
        confined()
        owned_content(first, True)
        report['checks'].append('authentication-and-owned-content')
        settings({'port': str(second)})
        wait(lambda: request(second, authenticated=True)[0] == 200, 'Port update did not become ready')
        with socket.socket() as sock:
            require(sock.connect_ex(('127.0.0.1', first)) != 0, 'Old listener remains after port update')
        before = confined()
        run(['snap', 'restart', 'ladder'])
        wait(lambda: request(second, authenticated=True)[0] == 200, 'Restart did not become ready')
        require(confined() != before, 'Restart did not replace service process')
        require(snapd_configuration() == {'port': str(second), 'userpass': userpass},
                'Restart changed service settings')
        owned_content(second, True)
        report['checks'].append('port-change-and-restart-persistence')
        run(['snap', 'stop', 'ladder'])
        require(pid() == 0, 'Service remains after shutdown')
        with socket.socket() as sock:
            require(sock.connect_ex(('127.0.0.1', second)) != 0, 'Listener remains after shutdown')
        report['checks'].append('service-stop')
        report['origin_requests'] = requests
    except Exception as error:
        report['error'] = clean(type(error).__name__ + ': ' + str(error))
        raise RuntimeError(report['error']) from None
    finally:
        try:
            try:
                logs = subprocess.run(['journalctl', '-u', UNIT, '--no-pager', '-n', '200'],
                                      capture_output=True, text=True, timeout=15)
                (evidence / 'service.log').write_text(clean(logs.stdout + logs.stderr))
            except Exception:
                report['service_log_unavailable'] = True
            if owned:
                try:
                    run(['snap', 'unset', 'ladder', 'port', 'userpass'])
                    require(snapd_configuration() == {}, 'Owned settings remain')
                    report['checks'].append('owned-fixture-cleanup')
                finally:
                    run(['snap', 'stop', 'ladder'])
            report['passed'] = not report.get('error') and len(report['checks']) == 9
        finally:
            if server is not None:
                server.shutdown()
                server.server_close()
            (evidence / 'result.json').write_text(json.dumps(report, indent=2) + '\n')
    require(report['passed'], 'Incomplete service checks')
    print('Strict installed identity, configuration and owned HTTP service checks passed')


if __name__ == '__main__':
    main()
