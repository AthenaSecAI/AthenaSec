#!/usr/bin/env python3
"""Scoped local Docker-bridge service managing AthenaSec-only nftables set."""
import hashlib
import pwd
import sqlite3
import time
import secrets
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import re
from pathlib import Path
import hmac, ipaddress, json, os, stat, subprocess, sys, threading
from socket import gethostname
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKEN_FILE='/etc/athenasec/secrets/cortex/host-firewall-token'
ENROLLMENT_FILE='/etc/athenasec/cortex-enforcement.json'
ENROLLED_TOKENS='/etc/athenasec/secrets/cortex/host-enrolled-{}-token'
PORT=18765
LOCK=threading.Lock()
PROTOCOL_EXCLUSIONS=tuple(ipaddress.ip_network(s) for s in (
    '127.0.0.0/8',
    '100.100.100.100/32','169.254.0.0/16','224.0.0.0/4','240.0.0.0/4','0.0.0.0/8'))

def nft(*args,check=True):
    return subprocess.run(['/usr/sbin/nft',*args],capture_output=True,text=True,check=check,timeout=10)

def _set_identity(version):
    if version == 4:
        return 'ip', 'ipv4_addr'
    if version == 6:
        return 'ip6', 'ipv6_addr'
    raise ValueError('unsupported address family')


def configured_ipv6_scopes(value):
    if not value.strip():
        return ()
    scopes = tuple(ipaddress.IPv6Network(item.strip(), strict=True) for item in value.split(','))
    ula = ipaddress.IPv6Network('fd00::/8')
    vpn = ipaddress.IPv6Network('fd7a:115c:a1e0::/48')
    if any(not ((scope.is_global and scope.subnet_of(ipaddress.IPv6Network('2000::/3')))
                or (scope.subnet_of(ula) and scope.prefixlen >= 48 and not scope.overlaps(vpn)))
           for scope in scopes):
        raise ValueError('IPv6 requires a global unicast scope or a site ULA /48 or narrower')
    return scopes


def is_local_address(ip):
    return ip in local_addresses(ip.version)


def managed_table(is_range):
    return ('athenasec_ranges', -11) if is_range else ('athenasec', -10)


def setup(version=4, *, is_range=False, expiring=False):
    family, address_type = _set_identity(version)
    table, priority = managed_table(is_range)
    # Never flush another table; initialize only the dedicated AthenaSec objects.
    if nft('list','table',family,table,check=False).returncode:
        nft('add','table',family,table)
    if nft('list','set',family,table,'blocked_ips',check=False).returncode:
        flags = ' flags timeout;' if expiring else ''
        nft('add','set',family,table,'blocked_ips',f'{{ type {address_type};{flags} }}')
    if nft('list','chain',family,table,'input',check=False).returncode:
        nft('add','chain',family,table,'input',f'{{ type filter hook input priority {priority}; policy accept; }}')
    rules=nft('-a','list','chain',family,table,'input').stdout
    if f'{family} saddr @blocked_ips drop' not in rules:
        nft('add','rule',family,table,'input',family,'saddr','@blocked_ips','drop')


def read_members(version, *, is_range=False, expiring=False):
    family, address_type = _set_identity(version)
    table, priority = managed_table(is_range)
    data = json.loads(nft('-j', 'list', 'table', family, table).stdout)['nftables']
    chain = {'family': family, 'table': table, 'name': 'input',
             'type': 'filter', 'hook': 'input', 'prio': priority, 'policy': 'accept'}
    chains = [item['chain'] for item in data if 'chain' in item]
    rules = [item['rule']['expr'] for item in data if 'rule' in item
             and item['rule'].get('chain') == 'input']
    required = [
        {'match': {'op': '==', 'left': {'payload': {'protocol': family, 'field': 'saddr'}},
                   'right': '@blocked_ips'}},
        {'drop': None},
    ]
    if (len(chains) != 1 or any(chains[0].get(key) != value for key, value in chain.items())
            or rules != [required]):
        raise ValueError('the managed source-blocking INPUT hook could not be verified')
    sets = [
        item['set'] for item in data
        if 'set' in item and all(item['set'].get(key) == value for key, value in {
            'family': family, 'table': table, 'name': 'blocked_ips', 'type': address_type,
        }.items())
    ]
    if len(sets) != 1:
        raise ValueError('cannot identify the managed IP set')
    if expiring and 'timeout' not in sets[0].get('flags', []):
        raise ValueError('remote managed set has no kernel expiry support')

    addresses = set()
    for element in sets[0].get('elem', []):
        if isinstance(element, dict):
            element = element.get('elem', {}).get('val')
        if not isinstance(element, str):
            raise ValueError('unsupported managed set element')
        address = ipaddress.ip_address(element)
        if address.version != version or "%" in element:
            raise ValueError('managed set contains an unexpected address family')
        addresses.add(address)
    return addresses


def existing(ip):
    return ip in read_members(ip.version)


def parse_range(target):
    network = ipaddress.ip_network(target, strict=True)
    if str(network) != target or network.num_addresses != 16 or not all(
        address.is_global and not address.is_multicast and not getattr(address, 'ipv4_mapped', None)
        for address in network
    ):
        raise ValueError('host range must be canonical global unicast /28 or /124')
    return network


def output(*command):
    return subprocess.run(command, check=True, text=True, capture_output=True, timeout=4).stdout


def local_addresses(version):
    """Discover interface, directed broadcast, next-hop, DNS and remote login addresses."""
    args = ('/usr/sbin/ip', '-j', f'-{version}')
    interfaces = json.loads(output(*args, 'address', 'show'))
    if not interfaces:
        raise PermissionError('interface discovery unavailable')
    addresses = set()
    for interface in interfaces:
        for address in interface['addr_info']:
            ip = ipaddress.ip_address(address['local'])
            addresses.add(ip)
            if ip.version == 4 and address['prefixlen'] < 31:
                network = ipaddress.ip_network((ip, address['prefixlen']), strict=False)
                addresses.update((network.broadcast_address, network.network_address))
            if address.get('broadcast'):
                addresses.add(ipaddress.ip_address(address['broadcast']))
    for route in json.loads(output(*args, 'route', 'show', 'table', 'all')):
        for hop in (route, *route.get('nexthops', [])):
            if hop.get('gateway'):
                addresses.add(ipaddress.ip_address(hop['gateway']))
    for line in Path('/etc/resolv.conf').read_text().splitlines():
        fields = line.split()
        if fields[:1] == ['nameserver']:
            addresses.add(ipaddress.ip_address(fields[1].split('%')[0]))
    if Path('/run/systemd/resolve').exists():
        for line in output('/usr/bin/resolvectl', 'dns').splitlines():
            for server in line.partition(':')[2].split():
                addresses.add(ipaddress.ip_address(server.split('%')[0].split('#')[0]))
    for line in output('/usr/bin/loginctl', 'list-sessions', '--no-legend', '--no-pager').splitlines():
        session = line.split()[0]
        if not re.fullmatch(r'[A-Za-z0-9_-]+', session):
            raise PermissionError('unsupported login session')
        properties = output('/usr/bin/loginctl','show-session',session,'-p','Remote','-p','RemoteHost')
        fields = dict(line.split('=',1) for line in properties.splitlines())
        if fields['Remote'] == 'yes':
            addresses.add(ipaddress.ip_address(fields['RemoteHost'].split('%')[0]))
    return addresses


def dispatch_job(peer, *, enrolled=False):
    # Docker assigns the bridge peer and Cortex mounts its job-specific directory at /job.
    bridge = json.loads(output('/usr/bin/docker','network','inspect','bridge'))[0]
    container, = [cid for cid, data in bridge['Containers'].items()
                  if data['IPv4Address'].split('/')[0] == peer]
    if not re.fullmatch(r'[a-f0-9]{64}', container):
        raise PermissionError('invalid worker identity')
    fields = '{"State":{"Running":{{.State.Running}}},"Image":{{json .Image}},"Mounts":{{json .Mounts}}}'
    inspect = json.loads(output('/usr/bin/docker','inspect','--format',fields,container))
    image_id = output('/usr/bin/docker','image','inspect','--format','{{.Id}}',
                      'athenasec/host-ip-responder:2.0' if enrolled else 'athenasec/host-ip-responder:1.0').strip()
    if not inspect['State']['Running'] or inspect['Image'] != image_id:
        raise PermissionError('unexpected Cortex worker image')
    cortex = json.loads(output('/usr/bin/docker','inspect','--format','{{json .Mounts}}','cortex'))
    root, = [Path(m['Source']) for m in cortex if m['Destination'] == '/tmp/cortex-jobs' and m['Type']=='bind']
    job, = [Path(m['Source']) for m in inspect['Mounts'] if m['Destination'] == '/job' and m['Type']=='bind']
    match = re.fullmatch(r'cortex-job-([A-Za-z0-9_-]{5,128})-[0-9]+', job.name)
    if job.parent != root or not match:
        raise PermissionError('untrusted Cortex job mount')
    return match[1]


TAILNET = ipaddress.ip_network("100.64.0.0/10")
MANAGEMENT_PEERS = Path("/etc/athenasec/tailscale-management-peers.json")


def verified_management_nodes(config, status):
    """Resolve explicitly authorized stable IDs using the local daemon's network map."""
    fields = {"version", "authorize_narrowing", "local_node_id", "management_peer_ids"}
    if (not isinstance(config, dict) or set(config) != fields
            or type(config["version"]) is not int or config["version"] != 1
            or config["authorize_narrowing"] is not True):
        raise ValueError("Explicit management authorization is required")
    peer_ids = config["management_peer_ids"]
    local_id = config["local_node_id"]
    if not isinstance(peer_ids, list) or not 1 <= len(peer_ids) <= 128 or not all(
        isinstance(node_id, str) and re.fullmatch(r"n[A-Za-z0-9]{3,64}", node_id)
        for node_id in [local_id, *peer_ids]
    ) or len(set(peer_ids)) != len(peer_ids) or local_id in peer_ids:
        raise ValueError("Invalid management peer set")
    if status["BackendState"] != "Running" or status["HaveNodeKey"] is not True:
        raise ValueError("Tailscale daemon is not authenticated")
    if status["Self"]["ID"] != local_id:
        raise ValueError("Management authorization belongs to another node")
    nodes = {}
    addresses = {}
    for node in [status["Self"], *status["Peer"].values()]:
        node_id = node["ID"]
        if not node_id or node_id in nodes:
            raise ValueError("Ambiguous Tailscale node identity")
        node_addresses = frozenset(ipaddress.ip_address(value) for value in node["TailscaleIPs"] or ())
        if node_addresses.intersection(addresses):
            raise ValueError("Ambiguous Tailscale address ownership")
        nodes[node_id] = node_addresses
        addresses.update(dict.fromkeys(node_addresses, node_id))
    if not all(any(address in TAILNET for address in nodes.get(node_id, ()))
               for node_id in (local_id, *peer_ids)):
        raise ValueError("A management identity has no current IPv4 assignment")
    return frozenset((local_id, *peer_ids)), addresses


def management_snapshot(path=None):
    """Read only a root-owned authorization, then check current local control-plane data."""
    if path is None:
        path = MANAGEMENT_PEERS
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd) as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 16384:
            raise ValueError("Untrusted Tailscale management configuration")
        config = json.loads(stream.read(16385))
    status = json.loads(management_status())
    return verified_management_nodes(config, status)


def management_status():
    return output('/usr/bin/tailscale', 'status', '--json')


def tailnet_target_allowed(ip):
    try:
        protected, addresses = management_snapshot()
        identity = addresses.get(ip)
        if not identity or identity in protected:
            return False
        who = json.loads(output('/usr/bin/tailscale', 'whois', '--json', str(ip)))
        if who['Node']['StableID'] != identity:
            return False
        route, = json.loads(output('/usr/sbin/ip', '-j', '-4', 'route', 'get', str(ip)))
        status = json.loads(management_status())
        local_id = status['Self']['ID']
        local_ips = {address for address, node in addresses.items()
                     if address.version == 4 and node == local_id and node in protected}
        if not local_ips or ipaddress.ip_address(route['prefsrc']) not in local_ips:
            return False
        interfaces = json.loads(output('/usr/sbin/ip', '-j', '-4', 'address', 'show'))
        matching = [interface['ifname'] for interface in interfaces
                    if any(ipaddress.ip_address(info['local']) in local_ips for info in interface['addr_info'])]
        return matching == [route['dev']] and not route.get('gateway')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return False


def service_settings():
    keys = {'ATHENASEC_DATABASE_URL', 'CORTEX_BLOCK_IP_RESPONDER_ID', 'CORTEX_UNBLOCK_IP_RESPONDER_ID'}
    uid = pwd.getpwnam('athenasec').pw_uid
    for unit in ('athenasec-backend.service', 'athenasec-containment-expiry.service'):
        pid = int(output('/usr/bin/systemctl','show',unit,'-p','MainPID','--value'))
        if pid <= 1:
            continue
        proc = Path('/proc') / str(pid)
        try:
            if proc.stat().st_uid != uid or not any(
                line.endswith('/'+unit) for line in (proc/'cgroup').read_text().splitlines()
            ):
                continue
            data = (proc/'environ').read_bytes().split(b'\0')
            settings = {k.decode():v.decode() for item in data
                        for k,sep,v in [item.partition(b'=')] if sep and k.decode() in keys}
            if keys <= settings.keys():
                return settings
        except FileNotFoundError:
            continue
    raise PermissionError('No trusted application service configuration')


def check_journal(*args):
    backend = '/opt/athenasec/platform/backend'
    subprocess.run(['/usr/bin/setpriv','--reuid=athenasec','--regid=athenasec','--clear-groups',
                    '--no-new-privs',backend+'/.venv/bin/python','-B','-s','-m',
                    'app.services.cortex.host_dispatch_guard',*args],
                   cwd=backend, env={'PATH':'/usr/bin:/bin','PYTHON_DOTENV_DISABLED':'1'},
                   input=json.dumps(service_settings()), text=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=9, check=True)


def authorize_native(peer, action, target, enrollment=None):
    route = [enrollment] if enrollment else []
    check_journal(dispatch_job(peer, enrolled=bool(enrollment)), action, str(target), *route)


REMOTE_GRANT_KEY = Path("/etc/athenasec/secrets/cortex/remote-firewall-grant.key")
REMOTE_GRANT_DIRECTORY = Path("/var/lib/athenasec-remote-firewall")


def remote_grant_key():
    fd = os.open(REMOTE_GRANT_KEY, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) not in {0o400, 0o600}):
            raise PermissionError("Unsafe remote firewall grant key")
        key = stream.read(4097).strip()
    if not 32 <= len(key) <= 4096:
        raise PermissionError("Invalid remote firewall grant key")
    return key


def consume_remote_nonce(nonce, expires, now):
    info = REMOTE_GRANT_DIRECTORY.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise PermissionError("Unsafe remote firewall grant state directory")
    path = REMOTE_GRANT_DIRECTORY / "grants.sqlite"
    if path.is_symlink():
        raise PermissionError("Unsafe remote firewall grant state file")
    from contextlib import closing
    with closing(sqlite3.connect(path, timeout=3)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS grants (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)")
        db.execute("DELETE FROM grants WHERE expires < ?", (now - 300,))
        try:
            db.execute("INSERT INTO grants VALUES (?,?)", (nonce, expires))
        except sqlite3.IntegrityError:
            raise PermissionError("Remote firewall grant was already used") from None


def policy_url(value):
    if not isinstance(value, str):
        raise PermissionError("A configured HTTPS policy authority is required")
    parts = urlsplit(value)
    if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query
            or parts.fragment or parts.path != "/api/v1/enforcement/confirm"):
        raise PermissionError("Invalid current policy authority URL")
    return value


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PermissionError("Policy authority redirects are not allowed")


def confirm_current_policy(url, grant, key):
    challenge = secrets.token_hex(16)
    request = urllib.request.Request(policy_url(url), method="POST",
                                     data=_canonical({"challenge": challenge, "grant": grant}),
                                     headers={"Content-Type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    for attempt in range(3):
        try:
            with opener.open(request, timeout=4) as connection:
                raw = connection.read(4097)
            break
        except urllib.error.HTTPError as exc:
            if exc.code != 409 or attempt == 2:
                raise PermissionError("Current policy authority rejected the exact operation") from exc
            time.sleep(0.25)
    if len(raw) > 4096:
        raise PermissionError("Invalid current policy response size")
    result = json.loads(raw)
    if not isinstance(result, dict) or set(result) != {"challenge", "grant_sha256", "expires_at", "proof"}:
        raise PermissionError("Invalid current policy response")
    payload = {field: result[field] for field in ("challenge", "grant_sha256", "expires_at")}
    proof = hmac.digest(key, b"athenasec/current-policy/v1\x00" + _canonical(payload), "sha256").hex()
    if (not isinstance(result["proof"], str) or not hmac.compare_digest(result["proof"], proof)
            or payload["challenge"] != challenge
            or payload["grant_sha256"] != hashlib.sha256(_canonical(grant)).hexdigest()
            or type(payload["expires_at"]) is not int
            or not 0 < payload["expires_at"] - int(time.time()) <= 10):
        raise PermissionError("Current policy proof is stale or mismatched")


def authorize_remote(grant, identity, operation, target, *, current_authority=None):
    fields = {"version", "enforcement_id", "operation", "target", "action_id",
              "issued_at", "expires_at", "nonce", "signature", "duration_minutes"}
    if not isinstance(grant, dict) or set(grant) not in (fields, fields | {"policy_version"}):
        raise PermissionError("Malformed remote firewall grant")
    issued, expires = grant["issued_at"], grant["expires_at"]
    nonce, signature, action_id = grant["nonce"], grant["signature"], grant["action_id"]
    now = int(time.time())
    if not (type(grant["version"]) is int and grant["version"] in {1, 2}
            and grant["enforcement_id"] == identity and grant["operation"] == operation
            and grant["target"] == target and operation in {"block_ip", "unblock_ip"}
            and isinstance(action_id, str) and re.fullmatch(r"[A-Za-z0-9_:-]{1,128}", action_id)
            and type(issued) is int and type(expires) is int
            and issued <= now + 5 and now < expires and 1 <= expires - issued <= 60
            and isinstance(nonce, str) and re.fullmatch(r"[0-9a-f]{32}", nonce)
            and isinstance(signature, str) and re.fullmatch(r"[0-9a-f]{64}", signature)):
        raise PermissionError("Remote firewall grant does not match the request")
    version = grant["version"]
    if (version == 2) != ("policy_version" in grant) or version == 2 and (
        (operation == "block_ip" and type(grant["policy_version"]) is not int)
        or (operation == "unblock_ip" and grant["policy_version"] is not None)
    ):
        raise PermissionError("Remote firewall policy version does not match the operation")
    if current_authority is not None and version != 2:
        raise PermissionError("A current policy firewall grant is required")
    duration = grant["duration_minutes"]
    cap = 5 if "/" in target else 1440
    if operation == "block_ip":
        if type(duration) is not int or not 1 <= duration <= cap:
            raise PermissionError("Remote firewall grant has an invalid expiry")
    elif duration is not None:
        raise PermissionError("Restoration grant cannot extend containment")
    body = {name: value for name, value in grant.items() if name != "signature"}
    message = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    key = remote_grant_key()
    expected = hmac.new(key, message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise PermissionError("Remote firewall grant signature is invalid")
    if version == 2:
        confirm_current_policy(current_authority, grant, key)
        if int(time.time()) >= expires:
            raise PermissionError("Remote firewall grant expired during confirmation")
    consume_remote_nonce(nonce, expires, now)
    return duration


PRIVATE_V4 = tuple(ipaddress.ip_network(v) for v in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))


def apply_range(action, network, allowed, *, expiring=False, duration=None):
    values = set(network)
    version = network.version
    family, _ = _set_identity(version)
    if action == 'block_ip':
        if str(network) not in allowed:
            raise PermissionError('prefix is outside the exact enrolled host scope')
        if values.intersection(local_addresses(version)) or any(
            address in protected for address in values for protected in PROTOCOL_EXCLUSIONS
        ):
            raise PermissionError('prefix overlaps a protected host address')
    with LOCK:
        options = {"is_range": True, **({"expiring": True} if expiring else {})}
        if action == 'block_ip':
            setup(version, **options)
        current = values & read_members(version, **options)
        if action == 'block_ip' and current and current != values:
            raise ValueError('managed range has a partial membership requiring recovery')
        if action == 'block_ip' and not current:
            nft('add', 'element', family, 'athenasec_ranges', 'blocked_ips',
                '{', ','.join(f'{ip} timeout {duration}m' if expiring else str(ip) for ip in sorted(values)), '}')
        elif action == 'unblock_ip' and current:
            nft('delete', 'element', family, 'athenasec_ranges', 'blocked_ips',
                '{', ','.join(map(str, sorted(current))), '}')
        observed = values & read_members(version, **options)
        if observed and observed != values:
            raise ValueError('the complete enrolled prefix state could not be verified')
        if action != 'verify_block_ip' and bool(observed) != (action == 'block_ip'):
            raise ValueError('the prefix did not reach the requested state')
        return bool(observed)


def parse_source_scopes(values):
    """An enrollment may permit exact observed addresses in configured scopes."""
    if not isinstance(values, list) or len(values) > 64:
        raise ValueError("Invalid enrolled source scopes")
    scopes = []
    for value in values:
        if not isinstance(value, str) or "/" not in value or "%" in value:
            raise ValueError("Enrolled source scopes must be canonical network prefixes")
        scope = ipaddress.ip_network(value, strict=True)
        if (str(scope) != value or scope.prefixlen == 0
                or scope.version == 6 and scope.overlaps(ipaddress.ip_network("::ffff:0:0/96"))):
            raise ValueError("Unsupported enrolled source scope")
        if scope in scopes:
            raise ValueError("Duplicate enrolled source scope")
        scopes.append(scope)
    return tuple(scopes)


def configured_input_route(*, remote_endpoint=False):
    try:
        with open(ENROLLMENT_FILE, 'rb') as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 65536:
                raise ValueError('untrusted enforcement enrollment file')
            routes = json.load(handle)
    except FileNotFoundError:
        return None
    kind = 'endpoint_firewall' if remote_endpoint else 'local_input'
    matches = [route for route in routes if route['kind'] == kind
               and (route['agent_id'] != '000') == remote_endpoint
               and route['observed_host'].casefold() == gethostname().casefold()]
    if len(matches) > 1:
        raise ValueError('ambiguous local firewall enrollment')
    if not matches:
        return None
    route = matches[0]
    return {
        'enforcement_id': route['enforcement_id'],
        'ips': frozenset(str(ipaddress.ip_address(item)) for item in route['ips']),
        'cidrs': frozenset(str(parse_range(item)) for item in route['cidrs']),
        'source_scopes': parse_source_scopes(route.get('source_scopes', [])),
        'policy_authority_url': route.get('policy_authority_url'),
    }


def native_listener_address():
    """Bind only to the host-side gateway of Cortex's managed Docker bridge."""
    bridge, = json.loads(output('/usr/bin/docker', 'network', 'inspect', 'bridge'))
    if bridge['Name'] != 'bridge' or bridge['Driver'] != 'bridge' or bridge['Scope'] != 'local':
        raise PermissionError('Unexpected Cortex transport network')
    gateways = set()
    for entry in bridge['IPAM']['Config']:
        if entry.get('Gateway'):
            address = ipaddress.ip_address(entry['Gateway'])
            if address.version == 4:
                if address not in ipaddress.IPv4Network(entry['Subnet']):
                    raise PermissionError('Invalid Cortex bridge gateway')
                gateways.add(address)
    address, = gateways
    interfaces = json.loads(output('/usr/sbin/ip', '-j', '-4', 'address', 'show'))
    if sum(info['local'] == str(address) for interface in interfaces
           for info in interface['addr_info']) != 1:
        raise PermissionError('Cortex bridge gateway is not a unique local address')
    return str(address)


def native_ip_eligible(ip, *, enrolled):
    if ip.version == 4:
        if ip in TAILNET:
            return not enrolled and tailnet_target_allowed(ip)
        return ip.is_global or any(ip in network for network in PRIVATE_V4)
    return not (ip.is_unspecified or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved)


class Handler(BaseHTTPRequestHandler):
    ipv6_scopes = ()
    enrollment = None
    enrolled_only = False
    current_authority = None

    def ipv6_target_allowed(self, ip):
        return (ip.scope_id is None and ip.ipv4_mapped is None and (ip.is_global or ip in ipaddress.IPv6Network('fd00::/8'))
                and any(ip in scope for scope in self.ipv6_scopes))

    def log_message(self,*args): pass
    def do_POST(self):
        try:
            enrolled = self.path.startswith('/enrolled/')
            action = self.path.removeprefix('/enrolled/') if enrolled else self.path.lstrip('/')
            if action not in ('block_ip','unblock_ip','verify_block_ip'):
                raise ValueError('invalid action')
            if enrolled and not self.enrollment:
                raise PermissionError('host firewall is not enrolled')
            if self.enrolled_only and not enrolled:
                raise PermissionError('only enrolled operations are available on this endpoint')
            with open(ENROLLED_TOKENS.format(action) if enrolled else TOKEN_FILE, 'rb') as file:
                token = file.read().strip()
            if not token:
                raise PermissionError('empty host firewall authorization token')
            auth=self.headers.get('Authorization','')
            if not hmac.compare_digest(auth.encode(),b'Bearer '+token):
                return self.respond(403,{'success':False,'errorMessage':'unauthorized'})
            size=int(self.headers.get('Content-Length','0'))
            if size<1 or size>4096: raise ValueError('invalid request size')
            obj=json.loads(self.rfile.read(size))
            remote_mutation = self.enrolled_only and action != "verify_block_ip"
            expected_fields = {"target", "grant"} if remote_mutation else {"target"}
            if not isinstance(obj, dict) or set(obj) != expected_fields:
                raise ValueError('unexpected request fields')
            target=obj.get('target')
            if not isinstance(target,str): raise ValueError('target must be string')
            route_details = ({'enforcement_id': self.enrollment['enforcement_id'], 'operation': action}
                             if enrolled else {})
            if enrolled and '/' in target:
                network = parse_range(target)
                if action == 'block_ip' and network.version == 6 and not any(
                    network.subnet_of(scope) for scope in self.ipv6_scopes
                ):
                    raise PermissionError('prefix is outside the configured IPv6 host scopes')
                duration = None
                if remote_mutation:
                    duration = authorize_remote(obj["grant"], self.enrollment["enforcement_id"], action, target,
                                                current_authority=self.current_authority)
                elif action != 'verify_block_ip':
                    authorize_native(self.client_address[0], action, network, self.enrollment['enforcement_id'])
                blocked = apply_range(action, network, self.enrollment['cidrs'],
                                      expiring=self.enrolled_only, duration=duration)
                return self.respond(200, {'success': True, 'full': {
                    'message': 'managed prefix state', 'target': str(network), 'blocked': blocked, **route_details,
                }, 'operations': []})
            ip=ipaddress.ip_address(target)
            if str(ip) != target or '%' in target or getattr(ip, 'ipv4_mapped', None):
                raise ValueError('noncanonical address')
            if enrolled and action == 'block_ip' and not (
                str(ip) in self.enrollment['ips'] or any(ip in net for net in self.enrollment.get('source_scopes', ()))
            ):
                raise PermissionError('address outside the enrolled IP scopes')
            if action == 'block_ip' and ip.version == 6 and not self.ipv6_target_allowed(ip):
                raise ValueError('IPv6 target is outside the configured host scopes')
            family, _ = _set_identity(ip.version)
            if action == 'block_ip':
                if not native_ip_eligible(ip, enrolled=enrolled) or any(ip in net for net in PROTOCOL_EXCLUSIONS):
                    raise ValueError('protected or non-global IP address')
                if is_local_address(ip):
                    raise PermissionError('protected local interface address')
            with LOCK:
                duration = None
                if action == 'verify_block_ip':
                    return self.respond(200, {'success': True, 'full': {
                        'message': f'{action}: {target}', 'target': str(ip),
                        'blocked': ip in read_members(ip.version, expiring=True) if self.enrolled_only else existing(ip),
                        **route_details,
                    }, 'operations': []})
                if remote_mutation:
                    duration = authorize_remote(obj["grant"], self.enrollment["enforcement_id"], action, target,
                                                current_authority=self.current_authority)
                else:
                    authorize_native(self.client_address[0], action, ip, self.enrollment['enforcement_id'] if enrolled else None)
                if self.enrolled_only:
                    setup(ip.version, expiring=True)
                    before = ip in read_members(ip.version, expiring=True)
                else:
                    setup(ip.version)
                    before = existing(ip)
                if action=='block_ip' and not before:
                    nft('add','element',family,'athenasec','blocked_ips','{',
                        f'{ip} timeout {duration}m' if self.enrolled_only else str(ip),'}')
                elif action=='unblock_ip' and before:
                    nft('delete','element',family,'athenasec','blocked_ips','{',str(ip),'}')
                after = ip in read_members(ip.version, expiring=True) if self.enrolled_only else existing(ip)
            if after != (action == 'block_ip'):
                raise ValueError('managed IP did not reach the requested state')
            return self.respond(200,{'success':True,'full':{'message':f'{action}: {target}', 'target':str(ip),'blocked':after, **route_details},'operations':[]})
        except (ValueError,PermissionError,subprocess.CalledProcessError,subprocess.TimeoutExpired) as e:
            return self.respond(400,{'success':False,'errorMessage':str(e)[:300]})
        except Exception as e:
            return self.respond(500,{'success':False,'errorMessage':type(e).__name__})
    def respond(self,status,payload):
        b=json.dumps(payload).encode()
        self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)

if __name__=='__main__':
    if sys.argv[1:] == ['--listen-address']:
        print(native_listener_address())
        raise SystemExit(0)
    if len(sys.argv) == 3 and sys.argv[1] == '--check-management':
        management_snapshot(Path(sys.argv[2]))
        print('Authorized management identities verified against the local Tailscale daemon.')
        raise SystemExit(0)
    if sys.argv[1:] == ['--check-dispatch']:
        local_addresses(4)
        check_journal('--check')
        print('Infrastructure discovery and read-only dispatch journal verified.')
        raise SystemExit(0)
    if sys.argv[1:] == ['--check-input']:
        existing(ipaddress.ip_address('0.0.0.0'))
        print('Managed IPv4 INPUT chain, drop rule, and address set verified.')
        raise SystemExit(0)
    if sys.argv[1:] not in ([], ['--endpoint'], ['--check-enrollment'], ['--check-endpoint']):
        raise SystemExit('Unexpected argument')
    Handler.enrolled_only = sys.argv[1:] in (['--endpoint'], ['--check-endpoint'])
    Handler.ipv6_scopes = configured_ipv6_scopes(os.environ.get('ATHENASEC_HOST_IPV6_SCOPES', ''))
    Handler.enrollment = configured_input_route(remote_endpoint=Handler.enrolled_only)
    if Handler.enrolled_only and not Handler.enrollment:
        raise SystemExit('This endpoint has no matching firewall enrollment.')
    if Handler.enrollment:
        tokens = []
        for action in ('block_ip', 'unblock_ip', 'verify_block_ip'):
            with open(ENROLLED_TOKENS.format(action), 'rb') as handle:
                info = os.fstat(handle.fileno())
                token = handle.read(4096).strip()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                        or info.st_mode & 0o077 or not 32 <= len(token) <= 256):
                    raise SystemExit('Enrolled firewall token file is untrusted or invalid.')
                tokens.append(token)
        if len(set(tokens)) != 3:
            raise SystemExit('Enrolled firewall operations need distinct tokens.')
    if Handler.enrolled_only:
        Handler.current_authority = policy_url(Handler.enrollment["policy_authority_url"])
        remote_grant_key()
    if sys.argv[1:] in (['--check-enrollment'], ['--check-endpoint']):
        raise SystemExit(0)
    setup(expiring=Handler.enrolled_only)
    if Handler.ipv6_scopes:
        setup(6, expiring=Handler.enrolled_only)
    address = '127.0.0.1' if Handler.enrolled_only else native_listener_address()
    ThreadingHTTPServer((address, PORT), Handler).serve_forever()
