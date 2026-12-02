"""Offline regression checks. Never install packages or change the host."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / 'install-proxy.sh'


def bash(code, *args, ok=True, stdin=None):
    proc = subprocess.run(
        ['bash', '-c', 'source "$1"; shift\n' + code, 'test', str(SCRIPT), *args],
        text=True, capture_output=True, input=stdin,
    )
    if ok and proc.returncode:
        raise AssertionError(proc.stdout + proc.stderr)
    return proc


class InstallerTests(unittest.TestCase):
    def test_syntax_and_help(self):
        subprocess.run(['bash', '-n', str(SCRIPT)], check=True)
        result = subprocess.run(['bash', str(SCRIPT), '--help'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn('--status', result.stdout)

    def test_domains_reject_shell_and_config_injection(self):
        for value in ['proxy.example.org', 'xn--e1afmkfd.xn--p1ai', 'a-b.example.com']:
            bash('valid_domain "$1"', value)
        for value in ['example', '-p.example.org', 'p-.example.org', 'p..org',
                      'example.org.', 'https://p.example.org', '127.0.0.1',
                      'a.example.org\nhttp_access allow all', '$(id).example.org',
                      'a' * 64 + '.org', '.org']:
            self.assertNotEqual(bash('valid_domain "$1"', value, ok=False).returncode, 0, value)

    def test_ports(self):
        for value in ['443', '8443', '65535', '1']:
            bash('valid_port "$1"', value)
        for value in ['0', '80', '65536', '0443', '-1', '443;id', '1\n2', '']:
            self.assertNotEqual(bash('valid_port "$1"', value, ok=False).returncode, 0, value)

    def test_ipv4_and_certificate_identifiers(self):
        for value in ['203.0.113.10', '255.0.1.2']:
            bash('valid_ipv4 "$1"', value)
        for value in ['256.1.1.1', '010.1.1.1', '203.0.113.10:443', '::1', 'https://203.0.113.10']:
            self.assertNotEqual(bash('valid_ipv4 "$1"', value, ok=False).returncode, 0, value)
        fixture = '''
fake_certbot() { printf '%s\\n' "$@"; }
CERTBOT=fake_certbot; CERT_MODE=$1; PROXY_HOST=$2; EMAIL=user@example.org
issue_certificate
'''
        ip_args = bash(fixture, 'ip', '203.0.113.10').stdout.splitlines()
        self.assertIn('--standalone', ip_args)
        self.assertIn('--ip-address', ip_args)
        self.assertIn('shortlived', ip_args)
        self.assertNotIn('--domain', ip_args)
        domain_args = bash(fixture, 'domain', 'proxy.example.org').stdout.splitlines()
        self.assertIn('--domain', domain_args)
        self.assertNotIn('--ip-address', domain_args)
        self.assertNotIn('shortlived', domain_args)

    def test_proxy_host_menu_defaults_to_server_ipv4_or_accepts_domain(self):
        fixture = '''
addresses=$1
SSH_CONNECTION=$2
ip() { printf '%s\\n' "$addresses"; }
choose_proxy_host
printf 'selected=%s %s\\n' "$CERT_MODE" "$PROXY_HOST"
'''
        public = '2: eth0 inet 8.8.8.8/24 scope global eth0'
        private = '3: eth1 inet 10.1.2.3/24 scope global eth1'
        other_public = '4: eth2 inet 1.1.1.1/24 scope global eth2'
        scenarios = [
            (public, '', '\n', 'ip 8.8.8.8'),
            (public, '', '2\nhttps://bad.example.org\nProxy.Example.ORG\n', 'domain proxy.example.org'),
            (public, '', '3\n1.1.1.1\n', 'ip 1.1.1.1'),
            (private, '', '\n1.1.1.1\n', 'ip 1.1.1.1'),
            (private, '', '2\nproxy.example.org\n', 'domain proxy.example.org'),
            (public + '\n' + other_public, '10.0.0.2 12345 1.1.1.1 22', '\n', 'ip 1.1.1.1'),
            (public + '\n' + other_public, '', '\n1.1.1.1\n', 'ip 1.1.1.1'),
        ]
        for addresses, ssh, inputs, selected in scenarios:
            with self.subTest(addresses=addresses, ssh=ssh, inputs=inputs):
                result = bash(fixture, addresses, ssh, stdin=inputs)
                self.assertEqual(result.stdout.splitlines()[-1], f'selected={selected}')

    def test_passwords_and_helper_escaping(self):
        password = 'Abcdef0123%3A+@!_./:,=-'
        for value in ['x' * 6, 'x' * 64, password]:
            bash('valid_password "$1"', value)
        for value in ['x' * 5, 'x' * 65, 'this password has spaces', 'Abcdef0123456789"',
                      'Abcdef0123456789\\', 'Abcdef0123456789\n', 'Пароль123456789012']:
            self.assertNotEqual(bash('valid_password "$1"', value, ok=False).returncode, 0)
        # All accepted characters survive the protocol used by Squid's auth helper.
        from urllib.parse import quote, unquote
        self.assertEqual(unquote(quote(password, safe='')), password)

    def test_busy_port_selection(self):
        result = bash('port_free() { [[ $1 != 443 && $1 != 8443 ]]; }; choose_port')
        self.assertEqual(result.stdout, '9443')
        result = bash('ss() { printf "LISTEN fixture\\n"; }; port_free 443', ok=False)
        self.assertNotEqual(result.returncode, 0)
        bash('ss() { :; }; port_free 443')

    def test_port_80_check_reports_listener_or_inspection_failure(self):
        free = bash('ss() { :; }; main --check-port-80')
        self.assertIn('TCP 80 свободен', free.stdout)
        occupied = bash('''
ss() { printf 'LISTEN 0 128 0.0.0.0:80 users:(("nginx",pid=123))\\n'; }
main --check-port-80
''', ok=False)
        self.assertNotEqual(occupied.returncode, 0)
        self.assertIn('TCP 80 занят', occupied.stderr)
        self.assertIn('nginx', occupied.stderr)
        failed = bash('ss() { return 1; }; main --check-port-80', ok=False)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn('Не удалось проверить TCP 80', failed.stderr)
        netlink_error = bash('ss() { printf "Cannot open netlink socket\\n" >&2; }; main --check-port-80', ok=False)
        self.assertNotEqual(netlink_error.returncode, 0)
        self.assertIn('Не удалось проверить TCP 80', netlink_error.stderr)
        self.assertNotIn('TCP 80 свободен', netlink_error.stdout)

    def test_rendered_configs_and_hook_syntax(self):
        with tempfile.TemporaryDirectory() as temp:
            bash('''
BASE="$1/base"; LIB="$1/lib"; SQUID_DIR="$1/squid"; TLS_DIR="$1/tls"; SYSTEMD_DIR="$1/units"
mkdir -p "$BASE" "$LIB" "$SQUID_DIR" "$TLS_DIR" "$SYSTEMD_DIR"
chown() { :; }  # Rendering test only; do not require privileged ownership changes.
INNER=32128; PORT=8443; AUTH_HELPER=/usr/lib/squid/basic_ncsa_auth; SERVER_IPS=203.0.113.1
CERTBOT=/usr/bin/certbot; CERT_MODE=domain; PROXY_HOST=proxy.example.org
write_configs
bash -n "$LIB/deploy-cert"
bash -n "$LIB/renew-cert"
''', temp)
            root = Path(temp)
            squid = (root / 'squid/foxyproxy-vps.conf').read_text()
            self.assertIn('http_port 127.0.0.1:32128', squid)
            self.assertNotIn('http_port 0.0.0.0', squid)
            self.assertLess(squid.index('http_access deny private_dst'),
                            squid.index('http_access allow authenticated'))
            self.assertLess(squid.index('http_access deny this_vps'),
                            squid.index('http_access allow authenticated'))
            self.assertIn('http_access deny all', squid)
            self.assertIn('169.254.0.0/16', squid)
            tls = (root / 'tls/stunnel.conf').read_text()
            self.assertIn('sslVersionMin = TLSv1.2', tls)
            self.assertIn('accept = 0.0.0.0:8443', tls)
            self.assertIn('connect = 127.0.0.1:32128', tls)
            self.assertIn('certificate.pem', tls)
            self.assertEqual(len(list((root / 'units').glob('*'))), 4)
            self.assertEqual(os.stat(root / 'lib/deploy-cert').st_mode & 0o777, 0o700)

    def test_ip_renewal_deploys_changed_bundle_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            lineage = root / 'base/acme/live/proxy'
            lineage.mkdir(parents=True)
            for name in ['certbot', 'openssl', 'chown', 'systemctl']:
                path = root / name
                commands = {
                    'certbot': 'printf "%s\\n" "$@"',
                    'openssl': 'case $1 in verify) [[ " $* " == *" -verify_ip 203.0.113.10 "* ]];; '
                               'x509) printf certkey;; pkey) printf "${TEST_KEY:-certkey}";; esac',
                    'chown': 'exit 0',
                    'systemctl': 'case $1 in restart) printf "%s\\n" "$*";; is-enabled) exit 1;; esac',
                }
                path.write_text('#!/bin/bash\n' + commands[name] + '\n')
                path.chmod(0o700)
            bash('''
BASE="$1/base"; LIB="$1/lib"; SQUID_DIR="$1/squid"; TLS_DIR="$1/tls"; SYSTEMD_DIR="$1/units"
mkdir -p "$LIB" "$SQUID_DIR" "$TLS_DIR" "$SYSTEMD_DIR"
chown() { :; }
INNER=32128; PORT=8443; AUTH_HELPER=/usr/lib/squid/basic_ncsa_auth; SERVER_IPS=203.0.113.10
CERTBOT="$1/certbot"; CERT_MODE=ip; PROXY_HOST=203.0.113.10
write_configs
''', temp)
            env = dict(os.environ, PATH=f'{root}:/usr/bin:/bin')
            renewal = subprocess.run([root / 'lib/renew-cert', '--dry-run'],
                                     env=env, text=True, capture_output=True, check=True)
            self.assertEqual(renewal.stdout.splitlines()[:6],
                             ['renew', '--non-interactive', '--cert-name', 'proxy', '--required-profile', 'shortlived'])
            self.assertIn('--dry-run', renewal.stdout.splitlines())

            def deploy(*flags, **kwargs):
                return subprocess.run([root / 'lib/deploy-cert', *flags],
                                      text=True, capture_output=True, env=kwargs.get('env', env))

            bundle = root / 'tls/certificate.pem'
            (lineage / 'fullchain.pem').write_text('first certificate\n')
            (lineage / 'privkey.pem').write_text('first key\n')
            first = deploy('--initial')
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout, '')
            self.assertEqual(bundle.read_text(), 'first certificate\nfirst key\n')
            (lineage / 'fullchain.pem').write_text('new certificate\n')
            mismatch = deploy(env=dict(env, TEST_KEY='wrong'))
            self.assertNotEqual(mismatch.returncode, 0)
            self.assertEqual(bundle.read_text(), 'first certificate\nfirst key\n')
            updated = deploy()
            self.assertEqual(updated.returncode, 0, updated.stderr)
            self.assertEqual(updated.stdout.strip(), 'restart foxyproxy-tls.service')
            self.assertEqual(bundle.read_text(), 'new certificate\nfirst key\n')
            unchanged = deploy()
            self.assertEqual(unchanged.returncode, 0, unchanged.stderr)
            self.assertEqual(unchanged.stdout, '')

    def test_selfcheck_rejects_anonymous_proxy(self):
        with tempfile.TemporaryDirectory() as temp:
            result = bash('''
WORK="$1"; PROXY_HOST=proxy.example.org; PORT=8443; LOGIN=user; PASSWORD=Abcdef0123456789
curl() {
    if [[ " $* " == *" --write-out "* ]]; then printf 200; fi
}
check_proxy
''', temp, ok=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('407', result.stderr)

    def test_selfcheck_success_and_secrets_not_in_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            bash('''
WORK="$1"; PROXY_HOST=203.0.113.10; PORT=8443; LOGIN=user; PASSWORD=Abcdef0123456789
curl() {
    [[ " $* " != *"$PASSWORD"* ]] || return 90
    [[ " $* " != *insecure* ]] || return 91
    [[ " $* " == *" --resolve 203.0.113.10:8443:127.0.0.1 "* ]] || return 92
    if [[ " $* " == *"http://169.254.169.254/"* ]]; then printf 403
    elif [[ " $* " == *" --write-out "* ]]; then printf 407
    fi
}
check_proxy
''', temp)
            self.assertEqual(os.stat(Path(temp) / 'curl.conf').st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main(verbosity=2)
