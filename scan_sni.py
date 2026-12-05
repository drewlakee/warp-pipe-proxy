"""Discover concrete Reality handshake names on HTTPS listeners in an IPv4 subnet."""

import argparse
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET

import configure


def parse_cidr(value):
    try:
        network = ipaddress.IPv4Network(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError('use an IPv4 network address and prefix, e.g. 192.0.2.0/24') from error
    if network.prefixlen < 24:
        raise argparse.ArgumentTypeError('choose a subnet of at most 256 addresses (/24 through /32)')
    return network


def public_ipv4():
    value = os.environ.get('VPS_PUBLIC_IP')
    if value:
        address = ipaddress.IPv4Address(value)
        if not address.is_global or address.is_multicast:
            raise ValueError('VPS_PUBLIC_IP must be a public IPv4 address')
        return address
    for url in ('https://api.ipify.org', 'https://checkip.amazonaws.com'):
        result = subprocess.run(['curl', '-4fsS', '--max-time', '15', url], capture_output=True)
        if result.returncode == 0:
            try:
                address = ipaddress.IPv4Address(result.stdout.decode('ascii').strip())
            except ValueError:
                continue
            if address.is_global and not address.is_multicast:
                return address
    raise ValueError('Could not detect the public IPv4 address. Set VPS_PUBLIC_IP explicitly.')


def handshake(name, address, port=443):
    """Use the same trust store, hostname check and ALPN check during discovery and install."""
    try:
        result = subprocess.run(
            ['openssl', 's_client', '-connect', f'{address}:{port}', '-servername', name,
             '-verify_hostname', name, '-verify_return_error', '-tls1_3', '-alpn', 'h2'],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
    except subprocess.TimeoutExpired:
        return False, b'TLS handshake timed out\n'
    return result.returncode == 0 and b'ALPN protocol: h2' in result.stdout.splitlines(), result.stdout


def certificate_names(xml, targets):
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as error:
        raise ValueError('Nmap returned invalid XML') from error
    finished = root.find('runstats/finished')
    if finished is None or finished.get('exit') != 'success':
        raise ValueError('Nmap did not complete successfully')
    pairs = set()
    for host in root.findall('host'):
        address = host.find("address[@addrtype='ipv4']")
        if address is None or address.get('addr') not in targets:
            continue
        port = host.find("ports/port[@protocol='tcp'][@portid='443']")
        if port is None or port.find("state[@state='open']") is None:
            continue
        for ext in port.findall("script[@id='ssl-cert']/table[@key='extensions']/table"):
            if ext.findtext("elem[@key='name']") != 'X509v3 Subject Alternative Name':
                continue
            for field in ext.findtext("elem[@key='value']", '').split(','):
                kind, _, name = field.strip().partition(':')
                if kind == 'DNS' and configure.valid_reality_host(name):
                    pairs.add((name.lower(), address.get('addr')))
    return sorted(pairs)


def ipv4_answers(name):
    try:
        answers = socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as error:
        if error.errno in (socket.EAI_NONAME, socket.EAI_NODATA):
            return set()
        raise
    return {answer[4][0] for answer in answers}


def scan(network):
    if not shutil.which('nmap'):
        raise ValueError('nmap is missing. Install it with: sudo apt-get install nmap')
    if network is None and not sys.stdin.isatty():
        raise ValueError('Pass --cidr for a non-interactive scan')

    excluded = set()
    if network is None or network.is_global:
        public = public_ipv4()
        excluded.add(str(public))
    if network is None:
        network = ipaddress.IPv4Network((public, 24), strict=False)
        print(f'Public IP {public}. Scan the suggested {network}? [y/N] ', file=sys.stderr, end='', flush=True)
        if sys.stdin.readline().strip().lower() not in ('y', 'yes'):
            print('Scan cancelled.', file=sys.stderr)
            return
    interfaces = json.loads(subprocess.check_output(['ip', '-j', '-4', 'addr', 'show']))
    excluded.update(info['local'] for iface in interfaces for info in iface['addr_info'])
    targets = {str(ip) for ip in network.hosts()} - excluded
    pairs = []
    if targets:
        print(f'Checking TCP 443 in {network} ({len(targets)} addresses)...', file=sys.stderr, flush=True)
        result = subprocess.run(
            ['nmap', '--unprivileged', '-sT', '-n', '-Pn', '-p', '443', '--open', '-T3',
             '--max-retries', '1', '--script', 'ssl-cert', '-oX', '-', '-iL', '-'],
            input='\n'.join(sorted(targets)).encode(), stdout=subprocess.PIPE, check=True, timeout=300)
        pairs = certificate_names(result.stdout, targets)

    print('SNI\tIPv4\tTLS\tALPN\tA records')
    count = 0
    dns = {}
    for name, address in pairs:
        if name not in dns:
            dns[name] = ipv4_answers(name)
        if address in dns[name] and handshake(name, address)[0]:
            print(f'{name}\t{address}\t1.3\th2\t{len(dns[name])}', flush=True)
            count += 1
    print(f'Confirmed candidates: {count}', file=sys.stderr)


if __name__ == '__main__':
    # The installer uses the same helpers and keeps the full TLS transcript for diagnostics.
    try:
        if sys.argv[1:] == ['public-ip']:
            print(public_ipv4())
        else:
            action, name = sys.argv[1:]
            if action != 'check-host':
                raise ValueError('Expected check-host NAME')
            ok, output = handshake(name, name)
            sys.stdout.buffer.write(output)
            sys.exit(0 if ok else 1)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f'ERROR: {error}')
