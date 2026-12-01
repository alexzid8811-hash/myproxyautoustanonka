"""Offline regression checks. Never install packages or change the host."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / 'install-proxy.sh'


def bash(code, *args, ok=True):
    proc = subprocess.run(
        ['bash', '-c', 'source "$1"; shift\n' + code, 'test', str(SCRIPT), *args],
        text=True, capture_output=True,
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

    def test_passwords_and_helper_escaping(self):
        password = 'Abcdef0123%3A+@!_./:,=-'
        bash('valid_password "$1"', password)
        for value in ['short', 'x' * 65, 'this password has spaces', 'Abcdef0123456789"',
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

    def test_rendered_configs_and_hook_syntax(self):
        with tempfile.TemporaryDirectory() as temp:
            bash('''
BASE="$1/base"; LIB="$1/lib"; SQUID_DIR="$1/squid"; TLS_DIR="$1/tls"; SYSTEMD_DIR="$1/units"
mkdir -p "$BASE" "$LIB" "$SQUID_DIR" "$TLS_DIR" "$SYSTEMD_DIR"
chown() { :; }  # Rendering test only; do not require privileged ownership changes.
INNER=32128; PORT=8443; AUTH_HELPER=/usr/lib/squid/basic_ncsa_auth; SERVER_IPS=203.0.113.1
write_configs
bash -n "$LIB/deploy-cert"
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
            self.assertEqual(len(list((root / 'units').glob('*'))), 4)
            self.assertEqual(os.stat(root / 'lib/deploy-cert').st_mode & 0o777, 0o700)

    def test_selfcheck_rejects_anonymous_proxy(self):
        with tempfile.TemporaryDirectory() as temp:
            result = bash('''
WORK="$1"; DOMAIN=proxy.example.org; PORT=8443; LOGIN=user; PASSWORD=Abcdef0123456789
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
WORK="$1"; DOMAIN=proxy.example.org; PORT=8443; LOGIN=user; PASSWORD=Abcdef0123456789
curl() {
    [[ " $* " != *"$PASSWORD"* ]] || return 90
    [[ " $* " != *insecure* ]] || return 91
    if [[ " $* " == *"http://169.254.169.254/"* ]]; then printf 403
    elif [[ " $* " == *" --write-out "* ]]; then printf 407
    fi
}
check_proxy
''', temp)
            self.assertEqual(os.stat(Path(temp) / 'curl.conf').st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main(verbosity=2)
