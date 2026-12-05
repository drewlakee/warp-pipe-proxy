import contextlib
import io
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import admin
import scan_sni


IP = '192.0.2.10'
NAME = 'edge.example.test'
XML = b'''<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<script id="ssl-cert"><table key="extensions"><table>
<elem key="name">X509v3 Subject Alternative Name</elem>
<elem key="value">DNS:EDGE.example.test, DNS:edge.example.test, DNS:*.example.test,
IP Address:192.0.2.10, DNS:-bad.example.test, DNS:192.0.2.10</elem>
</table></table></script></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>'''


class ScanTests(unittest.TestCase):
    def test_scoped_concrete_dns_names_only(self):
        self.assertEqual(scan_sni.certificate_names(XML, {IP}), [(NAME, IP)])
        self.assertFalse(scan_sni.certificate_names(XML, {'192.0.2.9'}))
        self.assertFalse(scan_sni.certificate_names(XML.replace(b'"open"', b'"closed"'), {IP}))
        for invalid in (b'', XML.replace(b'"success"', b'"error"')):
            with self.assertRaises(ValueError):
                scan_sni.certificate_names(invalid, {IP})

    def test_cli_scope_validation(self):
        self.assertEqual(admin.parse_args(['scan-sni', '--cidr', IP + '/32']).cidr.num_addresses, 1)
        for args in (['status', '--cidr', IP], ['scan-sni', '--url', 'https://example.com'],
                     ['scan-sni', '--cidr', '::/128'], ['scan-sni', '--cidr', '192.0.2.0/23'],
                     ['scan-sni', '--cidr', '192.0.2.1/24']):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                admin.parse_args(args)

    def test_explicit_scan_uses_dns_and_excludes_local_ip(self):
        network = ipaddress.IPv4Network('192.0.2.8/30')
        for answers, matches in [({IP, '192.0.2.15'}, True), ({'192.0.2.15'}, False)]:
            output, summary = io.StringIO(), io.StringIO()
            with (patch('shutil.which', return_value='/usr/bin/nmap'),
                  patch('subprocess.check_output', return_value=b'[{"addr_info":[{"local":"192.0.2.9"}]}]'),
                  patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0, XML)) as nmap,
                  patch.object(scan_sni, 'ipv4_answers', return_value=answers),
                  patch.object(scan_sni, 'handshake', return_value=(True, b'')) as tls,
                  contextlib.redirect_stdout(output), contextlib.redirect_stderr(summary)):
                scan_sni.scan(network)
            self.assertEqual(nmap.call_args.kwargs['input'], IP.encode())
            self.assertIn(f'Confirmed candidates: {int(matches)}', summary.getvalue())
            if matches:
                tls.assert_called_once_with(NAME, IP)
                self.assertIn(f'{NAME}\t{IP}\t1.3\th2\t2', output.getvalue())
            else:
                tls.assert_not_called()
                self.assertNotIn(NAME, output.getvalue())

    def test_nmap_failure_is_an_error(self):
        with (patch('shutil.which', return_value='nmap'), patch('subprocess.check_output', return_value=b'[]'),
              patch('subprocess.run', side_effect=subprocess.CalledProcessError(1, 'nmap')),
              contextlib.redirect_stderr(io.StringIO()), self.assertRaises(subprocess.CalledProcessError)):
            scan_sni.scan(scan_sni.parse_cidr(IP))

    def test_confirmed_default_skips_public_ip_behind_nat(self):
        with (patch('shutil.which', return_value='nmap'), patch('sys.stdin') as stdin,
              patch.dict(os.environ, VPS_PUBLIC_IP='1.2.3.4'),
              patch('subprocess.check_output', return_value=b'[{"addr_info":[{"local":"10.0.0.2"}]}]'),
              patch('subprocess.run', return_value=subprocess.CompletedProcess([], 0, XML)) as nmap,
              contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO())):
            stdin.isatty.return_value = True
            stdin.readline.return_value = 'yes\n'
            scan_sni.scan(None)
        targets = set(nmap.call_args.kwargs['input'].splitlines())
        self.assertNotIn(b'1.2.3.4', targets)
        self.assertIn(b'1.2.3.5', targets)
        self.assertEqual(len(targets), 253)

    def test_default_requires_confirmation(self):
        with (patch('shutil.which', return_value='nmap'), patch('sys.stdin') as stdin,
              patch.object(scan_sni, 'public_ipv4', return_value=ipaddress.IPv4Address('1.2.3.4')) as detect,
              patch('subprocess.run') as run, contextlib.redirect_stderr(io.StringIO()) as prompt):
            stdin.isatty.return_value = False
            with self.assertRaisesRegex(ValueError, '--cidr'):
                scan_sni.scan(None)
            detect.assert_not_called()
            stdin.isatty.return_value = True
            stdin.readline.return_value = '\n'
            scan_sni.scan(None)
            self.assertIn('1.2.3.0/24', prompt.getvalue())
            run.assert_not_called()


class HandshakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.cert, cls.key = (Path(temp.name) / file for file in ('cert.pem', 'key.pem'))
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=' + NAME, '-addext', 'subjectAltName=DNS:' + NAME,
                        '-keyout', str(cls.key), '-out', str(cls.cert)], capture_output=True, check=True)

    def check_peer(self, version, alpn, name, trusted):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = version
        context.set_alpn_protocols([alpn])
        context.load_cert_chain(self.cert, self.key)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(5)

            def serve():
                client, _ = listener.accept()
                with client:
                    try:
                        with context.wrap_socket(client, server_side=True):
                            pass
                    except ssl.SSLError:
                        pass  # Clients deliberately reject several test handshakes.

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                trust = {'SSL_CERT_FILE': str(self.cert)} if trusted else {}
                with patch.dict(os.environ, trust):
                    return scan_sni.handshake(name, *listener.getsockname())[0]
            finally:
                thread.join(6)

    def test_tls13_h2_trust_and_name_must_all_match(self):
        for version, alpn, name, trusted, passed in [
                (ssl.TLSVersion.TLSv1_3, 'h2', NAME, True, True),
                (ssl.TLSVersion.TLSv1_2, 'h2', NAME, True, False),
                (ssl.TLSVersion.TLSv1_3, 'http/1.1', NAME, True, False),
                (ssl.TLSVersion.TLSv1_3, 'h2', 'other.example.test', True, False),
                (ssl.TLSVersion.TLSv1_3, 'h2', NAME, False, False)]:
            with self.subTest(version=version, alpn=alpn, name=name, trusted=trusted):
                self.assertEqual(self.check_peer(version, alpn, name, trusted), passed)
