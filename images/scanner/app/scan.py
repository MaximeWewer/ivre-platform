#!/usr/bin/python3
"""Scan a perimeter and leave the results where IVRE imports them.

    scan.py run      scan, then write the results
    scan.py check    validate the settings and the perimeter, send nothing

Files:
    /config/scope.txt      perimeter that can never be left: one network or address per line
    /config/targets.txt    what to scan, inside the perimeter; the whole perimeter when missing
    /config/exclude.txt    addresses and networks never scanned (optional)

Settings:
    SCAN_SOURCE            name of this scanner in IVRE, "scanner" by default
    SCAN_CATEGORIES        categories given to the results, comma separated
    SCAN_STAGES            ports,names,services,web,tls by default; add "udp" for the UDP services
                           (needs SCAN_TYPE=syn) and "vulns" for Nuclei
    SCAN_TYPE              "connect", the default, or "syn": needs the NET_RAW capability and
                           no "no-new-privileges" option
    SCAN_PORTS             "top-100", "top-1000" (default), "full" or a list such as "22,80,443,8000-8100"
    SCAN_RATE              packets per second of the port scan, 1000 by default
    SCAN_RETRIES           times naabu sends each probe, 3 by default; 1 for a wide and fast scan
    SCAN_UDP_PORTS         ports of the "udp" stage, the most exposed UDP services by default
    SCAN_RESOLVERS         DNS servers of the "names" stage, comma separated; the ones of
                           /etc/resolv.conf by default
    SCAN_WEB_RATE          requests per second of httpx and tlsx, 50 by default
    SCAN_NUCLEI_RATE       requests per second of Nuclei, 150 by default
    SCAN_MAX_ADDRESSES     refuse a perimeter larger than this, 65536 by default
    SCAN_MAX_HOURS         stop a run after this time, 12 by default; what is finished is published
    SCAN_NMAP_PARALLEL     runs of Nmap at the same time for the services, 4 by default; they share SCAN_RATE
    SCAN_MAX_HOST_PORTS    ports kept for a host that answers on more of them, 256 by default
    SCAN_USER_AGENT        User-Agent of the web stages
    SCAN_NMAP_SCRIPTS      scripts of Nmap, "ssl-cert,ssh-hostkey,http-title,http-server-header,smb-protocols"
                           by default
    SCAN_NUCLEI_SEVERITY   "medium,high,critical" by default
    SCAN_OUTPUT_DIR        write the results in this directory instead of a bucket
    S3_*                   see s3.py

/work and /tmp must be writable; nothing else is written.

A run stops before any packet is sent when a target is outside of the perimeter.
A stopped or failed run leaves no manifest: IVRE ignores it. A run out of time publishes
its finished stages, with "partial" in the manifest.
"""

import concurrent.futures
import datetime
import hashlib
import ipaddress
import json
import os
import signal
import subprocess  # nosec B404: fixed commands, no shell
import sys
import time
import xml.etree.ElementTree as ET  # nosec B405: reads the output of Nmap only

CONFIG = '/config'
WORK = '/work'
TEMPLATES = '/opt/nuclei-templates'
STAGES = ('ports', 'udp', 'names', 'services', 'web', 'tls', 'vulns')
DEFAULT_STAGES = 'ports,names,services,web,tls'
# Never run, whatever the settings.
NUCLEI_EXCLUDED_TAGS = 'dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,oast'
PORTS_PER_NMAP_RUN = 200
# DNS, DHCP, TFTP, RPC, NTP, NetBIOS, SNMP, IKE, syslog, RIP, IPMI, OpenVPN, MS-SQL, SSDP, NFS, WS-Discovery,
# IPsec NAT-T, SIP, mDNS, memcached.
UDP_PORTS = '53,67,69,111,123,137,161,500,514,520,623,1194,1434,1900,2049,3702,4500,5060,5353,11211'
# Copies of naabu and Nmap that hold the raw socket capability.
RAW = '/opt/raw'

children = set()


class Refused(Exception):
    pass


def log(event, **fields):
    print(json.dumps({'time': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
                      'event': event, **fields}), flush=True)


def read_networks(name, required=False):
    path = os.path.join(CONFIG, name)
    if not os.path.isfile(path):
        if required:
            raise Refused(f'{path} is missing')
        return None
    networks = []
    with open(path, encoding='utf8') as handle:
        for number, line in enumerate(handle, 1):
            value = line.split('#', 1)[0].strip()
            if not value:
                continue
            try:
                networks.append(ipaddress.ip_network(value, strict=True))
            except ValueError:
                raise Refused(f'{name}, line {number}: not a network or an address: {value}') from None
    return networks


def read_resolvers():
    """DNS servers to ask: never the public ones that the tool would pick by itself."""
    values = [v.strip() for v in (os.environ.get('SCAN_RESOLVERS') or '').split(',') if v.strip()]
    if not values and os.path.isfile('/etc/resolv.conf'):
        with open('/etc/resolv.conf', encoding='utf8') as handle:
            values = [line.split()[1] for line in handle if line.startswith('nameserver') and len(line.split()) > 1]
    resolvers = []
    for value in values:
        try:
            resolvers.append(str(ipaddress.ip_address(value)))
        except ValueError:
            raise Refused(f'DNS server: not an address: {value}') from None
    return resolvers


def inside(network, perimeter):
    return any(network.version == allowed.version and network.subnet_of(allowed) for allowed in perimeter)


def setting(name, default, minimum, maximum):
    try:
        value = int(os.environ.get(name) or default)
    except ValueError:
        raise Refused(f'{name}: not a number') from None
    if not minimum <= value <= maximum:
        raise Refused(f'{name}: out of range ({minimum}-{maximum})')
    return value


def check_ports(name, value):
    for part in value.split(','):
        low, _, high = part.partition('-')
        if not (low.isdigit() and (not high or high.isdigit()) and 1 <= int(low) <= int(high or low) <= 65535):
            raise Refused(f'{name}: invalid value: {part}')
    return value


def parse_ports(value):
    """Options of naabu for a port selection."""
    if value in ('top-100', 'top-1000', 'full'):
        return ['-top-ports', value.removeprefix('top-')]
    return ['-port', check_ports('SCAN_PORTS', value)]


class Settings:
    def __init__(self):
        self.scope = read_networks('scope.txt', required=True)
        if not self.scope:
            raise Refused('scope.txt is empty')
        self.targets = read_networks('targets.txt') or self.scope
        self.exclude = read_networks('exclude.txt') or []
        outside = [str(target) for target in self.targets if not inside(target, self.scope)]
        if outside:
            raise Refused(f'targets outside of the perimeter: {", ".join(outside[:5])}')
        self.max_addresses = setting('SCAN_MAX_ADDRESSES', 65536, 1, 2 ** 24)
        size = sum(target.num_addresses for target in self.targets)
        if size > self.max_addresses:
            raise Refused(f'{size} addresses to scan, more than SCAN_MAX_ADDRESSES')
        self.size = size

        self.source = os.environ.get('SCAN_SOURCE') or 'scanner'
        self.categories = [c.strip() for c in (os.environ.get('SCAN_CATEGORIES') or '').split(',') if c.strip()]
        self.stages = [s.strip() for s in (os.environ.get('SCAN_STAGES') or DEFAULT_STAGES).split(',') if s.strip()]
        unknown = set(self.stages) - set(STAGES)
        if unknown or 'ports' not in self.stages:
            raise Refused(f'SCAN_STAGES: "ports" is needed, known stages: {", ".join(STAGES)}')
        self.scan_type = os.environ.get('SCAN_TYPE') or 'connect'
        if self.scan_type not in ('syn', 'connect'):
            raise Refused('SCAN_TYPE: "syn" or "connect"')
        self.ports = parse_ports(os.environ.get('SCAN_PORTS') or 'top-1000')
        self.rate = setting('SCAN_RATE', 1000, 1, 100000)
        self.retries = setting('SCAN_RETRIES', 3, 1, 10)
        self.udp_ports = check_ports('SCAN_UDP_PORTS', os.environ.get('SCAN_UDP_PORTS') or UDP_PORTS)
        if 'udp' in self.stages and self.scan_type != 'syn':
            raise Refused('SCAN_STAGES: "udp" needs SCAN_TYPE=syn')
        self.resolvers = read_resolvers()
        self.web_rate = setting('SCAN_WEB_RATE', 50, 1, 5000)
        self.nuclei_rate = setting('SCAN_NUCLEI_RATE', 150, 1, 5000)
        self.parallel = setting('SCAN_NMAP_PARALLEL', 4, 1, 16)
        self.max_host_ports = setting('SCAN_MAX_HOST_PORTS', 256, 1, 65535)
        self.deadline = time.monotonic() + 3600 * setting('SCAN_MAX_HOURS', 12, 1, 168)
        self.user_agent = os.environ.get('SCAN_USER_AGENT') or 'ivre-platform-scanner'
        self.nmap_scripts = os.environ.get('SCAN_NMAP_SCRIPTS') or 'ssl-cert,ssh-hostkey,http-title,http-server-header,smb-protocols'
        self.severity = os.environ.get('SCAN_NUCLEI_SEVERITY') or 'medium,high,critical'
        self.output_dir = os.environ.get('SCAN_OUTPUT_DIR')
        self.bucket = None
        if not self.output_dir:
            import s3  # pylint: disable=import-outside-toplevel

            self.bucket = s3.Bucket()

    def program(self, name):
        return os.path.join(RAW, name) if self.scan_type == 'syn' else name

    def allowed(self, address):
        """An address found by a tool is used again only inside the targets."""
        try:
            host = ipaddress.ip_network(address)
        except ValueError:
            return False
        return inside(host, self.targets) and not inside(host, self.exclude)


class OutOfTime(Refused):
    """SCAN_MAX_HOURS is reached: the run stops and publishes what is finished."""

    def __init__(self):
        super().__init__('SCAN_MAX_HOURS reached')


def run(settings, name, command, **options):
    """Run a tool until its end, the deadline or a stop request."""
    remaining = settings.deadline - time.monotonic()
    if remaining <= 0:
        raise OutOfTime
    started = time.monotonic()
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,  # nosec B603
                                   stderr=subprocess.PIPE, text=True, **options)
    except PermissionError:
        raise Refused(f'{name}: not allowed to start; a SYN scan needs the NET_RAW capability') from None
    with process:
        children.add(process)
        try:
            _, errors = process.communicate(timeout=remaining)
        except subprocess.TimeoutExpired:
            process.kill()
            raise OutOfTime from None
        finally:
            children.discard(process)
    if process.returncode:
        raise Refused(f'{name} failed ({process.returncode}): {errors.strip()[-500:]}')
    log('stage', name=name, seconds=round(time.monotonic() - started))


def write_list(path, lines):
    with open(path, 'w', encoding='utf8') as handle:
        handle.write(''.join(f'{line}\n' for line in lines))


def stage_ports(settings, folder):
    """Open ports of each address, with naabu."""
    targets = os.path.join(folder, 'targets.txt')
    write_list(targets, settings.targets)
    output = os.path.join(folder, 'ports.jsonl')
    command = [settings.program('naabu'), '-list', targets, *settings.ports, '-Pn', '-rate', str(settings.rate),
               '-retries', str(settings.retries),
               '-scan-type', 's' if settings.scan_type == 'syn' else 'c',
               '-json', '-output', output, '-silent', '-no-color', '-disable-update-check']
    if settings.exclude:
        excluded = os.path.join(folder, 'exclude.txt')
        write_list(excluded, settings.exclude)
        command += ['-exclude-file', excluded]
    run(settings, 'ports', command)
    found = {}
    if os.path.isfile(output):
        with open(output, encoding='utf8') as handle:
            for line in handle:
                try:
                    entry = json.loads(line)
                    address, port = str(entry['ip']), int(entry['port'])
                except (ValueError, KeyError, TypeError):
                    continue
                if settings.allowed(address) and 1 <= port <= 65535:
                    found.setdefault(address, set()).add(port)
    return found


def stage_udp(settings, folder, outputs):
    """UDP services, with Nmap: the ports that answer, then what answers. Returns the number of hosts."""
    targets = os.path.join(folder, 'targets.txt')
    env = dict(os.environ, NMAP_PRIVILEGED='1')
    common = [settings.program('nmap'), '-n', '-Pn', '-sU', '--max-rate', str(settings.rate), '--max-retries', '1']
    discovery = os.path.join(folder, 'udp-discovery.xml')
    command = [*common, '-T4', '-p', settings.udp_ports, '-iL', targets, '-oX', discovery]
    if settings.exclude:
        command += ['--excludefile', os.path.join(folder, 'exclude.txt')]
    run(settings, 'udp', command, env=env)
    # Without an answer a UDP port is "open|filtered": only the ones that answered are kept.
    found = {}
    for host in ET.parse(discovery).getroot().iter('host'):  # nosec B314
        address = next((a.get('addr') for a in host.iter('address') if a.get('addrtype') in ('ipv4', 'ipv6')), '')
        ports = {int(port.get('portid')) for port in host.iter('port')
                 if port.find('state') is not None and port.find('state').get('state') == 'open'}
        if ports and settings.allowed(address):
            found[address] = ports
    groups = {}
    for address, ports in found.items():
        groups.setdefault(tuple(sorted(ports)), []).append(address)
    for number, (ports, addresses) in enumerate(sorted(groups.items()), 1):
        hosts = os.path.join(folder, f'udp-hosts-{number}.txt')
        write_list(hosts, sorted(addresses))
        output = os.path.join(folder, f'nmap-udp-{number:05d}.xml')
        run(settings, 'udp', [*common, '-sV', '--version-intensity', '2', '-p', ','.join(map(str, ports)),
                              '-iL', hosts, '-oX', output], env=env)
        outputs.append(output)
    return len(found)


def stage_names(settings, folder, found):
    """Reverse DNS name of each address with an open port, with dnsx."""
    if not settings.resolvers:
        log('skipped', name='names', reason='no DNS server')
        return None
    targets = os.path.join(folder, 'addresses.txt')
    write_list(targets, sorted(found))
    output = os.path.join(folder, 'dnsx.json')
    run(settings, 'names', ['dnsx', '-list', targets, '-ptr', '-resp', '-json', '-omit-raw', '-output', output,
                            '-resolver', ','.join(settings.resolvers), '-rate-limit', str(settings.web_rate),
                            '-retry', '2', '-silent', '-no-color', '-disable-update-check'])
    return output


def stage_services(settings, folder, found, outputs):
    """Service of each open port, with Nmap: one run per group of hosts with the same ports."""
    groups = {}
    for address, ports in found.items():
        groups.setdefault((ipaddress.ip_address(address).version, tuple(sorted(ports))), []).append(address)
    env = dict(os.environ, NMAP_PRIVILEGED='1') if settings.scan_type == 'syn' else None
    # The runs share the rate: together they stay under SCAN_RATE.
    rate = max(1, settings.rate // settings.parallel)
    jobs = []
    for number, ((version, ports), addresses) in enumerate(sorted(groups.items()), 1):
        hosts = os.path.join(folder, f'hosts-{number}.txt')
        write_list(hosts, sorted(addresses))
        for start in range(0, len(ports), PORTS_PER_NMAP_RUN):
            output = os.path.join(folder, f'nmap-{number:05d}-{start // PORTS_PER_NMAP_RUN}.xml')
            command = [settings.program('nmap'), '-n', '-Pn', '-sS' if settings.scan_type == 'syn' else '-sT', '-sV',
                       '--script', settings.nmap_scripts, '--max-rate', str(rate),
                       '-p', ','.join(map(str, ports[start:start + PORTS_PER_NMAP_RUN])),
                       '-iL', hosts, '-oX', output]
            if version == 6:
                command.append('-6')
            jobs.append((output, command))

    def work(job):
        run(settings, 'services', job[1], env=env)
        return job[0]

    error = None
    with concurrent.futures.ThreadPoolExecutor(max_workers=settings.parallel) as pool:
        for future in [pool.submit(work, job) for job in jobs]:
            try:
                outputs.append(future.result())
            except Refused as refused:
                # Out of time: the finished runs are kept. Any other error wins.
                if error is None or not isinstance(refused, OutOfTime):
                    error = refused
    if error:
        raise error


def endpoints(found):
    return sorted(f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
                  for address, ports in found.items() for port in ports)


def stage_web(settings, folder, found):
    """Web servers, with httpx. Redirections are not followed: they may leave the perimeter."""
    targets = os.path.join(folder, 'endpoints.txt')
    write_list(targets, endpoints(found))
    output = os.path.join(folder, 'httpx.json')
    run(settings, 'web', ['httpx', '-list', targets, '-json', '-output', output, '-silent', '-no-color',
                          '-disable-update-check', '-title', '-tech-detect', '-status-code', '-web-server',
                          '-rate-limit', str(settings.web_rate), '-timeout', '10', '-retries', '1',
                          '-random-agent=false', '-header', f'User-Agent: {settings.user_agent}'])
    return output


def stage_tls(settings, folder, found):
    """Certificates, with tlsx."""
    targets = os.path.join(folder, 'endpoints.txt')
    write_list(targets, endpoints(found))
    output = os.path.join(folder, 'tlsx.json')
    run(settings, 'tls', ['tlsx', '-list', targets, '-json', '-output', output, '-silent', '-no-color',
                          '-disable-update-check', '-concurrency', str(min(settings.web_rate, 300)),
                          '-timeout', '5', '-retry', '1'])
    return output


def stage_vulns(settings, folder, web_output):
    """Known vulnerabilities of the web servers found, with Nuclei and its bundled templates."""
    urls = set()
    if web_output and os.path.isfile(web_output):
        with open(web_output, encoding='utf8') as handle:
            for line in handle:
                try:
                    entry = json.loads(line)
                    url, host = str(entry['url']), str(entry.get('host_ip') or entry['host'])
                except (ValueError, KeyError, TypeError):
                    continue
                if settings.allowed(host) and url.startswith(('http://', 'https://')):
                    urls.add(url)
    output = os.path.join(folder, 'nuclei.json')
    if not urls:
        return None
    targets = os.path.join(folder, 'urls.txt')
    write_list(targets, sorted(urls))
    run(settings, 'vulns', ['nuclei', '-list', targets, '-templates', TEMPLATES, '-type', 'http',
                            '-severity', settings.severity, '-exclude-tags', NUCLEI_EXCLUDED_TAGS,
                            '-no-interactsh', '-disable-redirects', '-disable-update-check',
                            '-jsonl', '-output', output, '-omit-raw', '-omit-template', '-silent', '-no-color',
                            '-rate-limit', str(settings.nuclei_rate), '-timeout', '10', '-retries', '1',
                            '-header', f'User-Agent: {settings.user_agent}'],
        env=dict(os.environ, HOME=folder))
    return output


def publish(settings, run_id, started, paths, partial=False):
    """Write the result files, then the manifest that marks the run as finished."""
    files = []
    for path in paths:
        if not path or not os.path.isfile(path) or not os.path.getsize(path):
            continue
        with open(path, 'rb') as handle:
            content = handle.read()
        name = os.path.basename(path)
        store(settings, run_id, name, content)
        files.append({'name': name, 'sha256': hashlib.sha256(content).hexdigest(), 'size': len(content)})
    manifest = {'version': 1, 'run': run_id, 'source': settings.source, 'categories': settings.categories,
                'started': started, 'finished': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
                'stages': settings.stages, 'partial': partial, 'files': files}
    store(settings, run_id, 'manifest.json', json.dumps(manifest, indent=1).encode())
    return files


def store(settings, run_id, name, content):
    if settings.bucket:
        settings.bucket.put(f'runs/{run_id}/{name}', content)
        return
    folder = os.path.join(settings.output_dir, 'runs', run_id)
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, name), 'wb') as handle:
        handle.write(content)


def limit_ports(settings, found):
    """A host that answers on every port hides nothing more behind them: its lowest ports are kept."""
    crowded = {address: len(ports) for address, ports in found.items() if len(ports) > settings.max_host_ports}
    for address in crowded:
        found[address] = set(sorted(found[address])[:settings.max_host_ports])
    if crowded:
        log('crowded', hosts=len(crowded), ports=sum(crowded.values()), kept=settings.max_host_ports,
            addresses=sorted(crowded)[:50])


def scan(settings):
    now = datetime.datetime.now(datetime.timezone.utc)
    run_id = now.strftime('%Y%m%dT%H%M%SZ')
    folder = os.path.join(WORK, run_id)
    os.makedirs(folder)
    log('start', run=run_id, addresses=settings.size, stages=settings.stages, type=settings.scan_type)

    # Without the ports there is nothing to publish: out of time here, the run fails.
    found = stage_ports(settings, folder)
    log('ports', hosts=len(found), ports=sum(map(len, found.values())))
    limit_ports(settings, found)
    outputs = []
    partial = False
    try:
        if 'udp' in settings.stages:
            log('udp', hosts=stage_udp(settings, folder, outputs))
        if found:
            web_output = None
            if 'names' in settings.stages:
                outputs.append(stage_names(settings, folder, found))
            if 'services' in settings.stages:
                stage_services(settings, folder, found, outputs)
            if 'web' in settings.stages or 'vulns' in settings.stages:
                web_output = stage_web(settings, folder, found)
                outputs.append(web_output)
            if 'tls' in settings.stages:
                outputs.append(stage_tls(settings, folder, found))
            if 'vulns' in settings.stages:
                outputs.append(stage_vulns(settings, folder, web_output))
    except OutOfTime:
        partial = True
        log('deadline', reason='SCAN_MAX_HOURS reached: the finished stages are published')
    files = publish(settings, run_id, now.isoformat(timespec='seconds'), outputs, partial)
    log('end', run=run_id, files=len(files), hosts=len(found), partial=partial)


def stop(signum, _frame):
    for process in list(children):
        process.kill()
    log('stopped', signal=signum)
    sys.exit(143)


def main():
    command = sys.argv[1] if len(sys.argv) > 1 else ''
    if command not in ('run', 'check'):
        sys.exit(__doc__)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        settings = Settings()
        if command == 'check':
            log('valid', addresses=settings.size, stages=settings.stages, type=settings.scan_type)
            return
        scan(settings)
    except Refused as error:
        log('refused', reason=str(error))
        sys.exit(1)
    except Exception as error:  # pylint: disable=broad-exception-caught
        # A bucket error included: the run has no manifest and is ignored.
        log('failed', reason=f'{type(error).__name__}: {error}')
        sys.exit(1)


if __name__ == '__main__':
    main()
