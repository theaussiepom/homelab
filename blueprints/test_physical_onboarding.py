"""First boot config is closed, tagged, reproducible and has no fleet private key."""
import copy
import unittest

import yaml

import physical_onboarding as onboarding
from component_errors import ComponentError


def settings():
    return {'schema': onboarding.SCHEMA, 'target': 'pi-router', 'hostname': 'pi-router',
        'board': 'raspberry-pi-4', 'architecture': 'aarch64', 'ethernet_mac': '02:00:00:00:00:07',
        'management': {'parent': 'eth0', 'interface': 'eth0.25', 'vlan': 25,
            'address': '198.18.25.7/24', 'gateway': '198.18.25.1', 'dns': ['198.18.40.2']},
        'user': 'homelab', 'timezone': 'Etc/UTC',
        'source': {'framework': '1' * 40, 'stack': '2' * 40, 'site': '3' * 40}}


def image():
    return {'name': 'Raspberry Pi OS Lite (64-bit)',
        'url': 'https://downloads.raspberrypi.com/raspios_lite_arm64/images/raspios_lite_arm64-2026-12-05/2026-12-05-raspios-trixie-arm64-lite.img.xz',
        'sha256': 'a' * 64, 'size': 1024, 'extract_sha256': 'b' * 64,
        'extract_size': 4096, 'release_date': '2026-12-05', 'init_format': 'cloudinit-rpi'}


def public_key(value=1):
    import base64
    return 'ssh-ed25519 ' + base64.b64encode(
        b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes([value]) * 32).decode()


class OnboardingConfiguration(unittest.TestCase):
    def test_configuration_is_detached_and_deterministic(self):
        value = settings()
        selected = onboarding.configuration(value)
        self.assertEqual(selected, value)
        selected['management']['dns'].append('198.18.40.4')
        self.assertNotEqual(selected, value)
        self.assertEqual(onboarding.digest(value), onboarding.digest(dict(reversed(list(value.items())))))

    def test_bad_host_and_source_inputs(self):
        for key, invalid in [('schema', 'other'), ('target', '../router'), ('hostname', 7),
                ('hostname', 'not a host'), ('board', 'arbitrary-board'), ('architecture', 'x86_64'),
                ('ethernet_mac', 'ff:00:00:00:00:00'), ('ethernet_mac', 'invalid'),
                ('user', 'root'), ('user', 'bad user'), ('source', {'framework': 'main'}),
                ('source', {'framework': 'main', 'stack': '2'*40, 'site': '3'*40})]:
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ComponentError):
                onboarding.configuration(dict(settings(), **{key: invalid}))
        with self.assertRaises(ComponentError):
            onboarding.configuration(dict(settings(), arbitrary_script='curl example.invalid | sh'))

    def test_network_has_no_untagged_fallback_or_implicit_dhcp(self):
        result = onboarding.network_config(settings())['network']
        parent = result['ethernets']['eth0']
        self.assertFalse(parent['dhcp4'])
        self.assertFalse(parent['dhcp6'])
        self.assertFalse(parent['accept-ra'])
        self.assertEqual(parent['link-local'], [])
        self.assertEqual(parent['networkmanager']['passthrough'],
            {'ipv4.method': 'disabled', 'ipv6.method': 'disabled'})
        self.assertEqual(parent['renderer'], 'NetworkManager')
        self.assertNotIn('addresses', parent)
        vlan = result['vlans']['eth0.25']
        self.assertEqual(vlan['id'], 25)
        self.assertEqual(vlan['networkmanager']['passthrough'], {'ipv6.method': 'disabled'})
        self.assertEqual(vlan['renderer'], 'NetworkManager')
        self.assertEqual(vlan['addresses'], ['198.18.25.7/24'])
        self.assertEqual(vlan['routes'], [{'to': '0.0.0.0/0', 'via': '198.18.25.1'}])

    def test_invalid_network(self):
        for key, invalid in [('parent', 'wlan0'), ('interface', 'eth0'), ('vlan', None),
                ('vlan', True), ('vlan', 0), ('vlan', 4095), ('address', 'not an IP'),
                ('address', '198.18.25.0/24'), ('address', '198.18.25.255/24'),
                ('address', '2001:db8::1/64'), ('gateway', '198.18.26.1'),
                ('gateway', '198.18.25.7'), ('gateway', '198.18.25.255'),
                ('dns', []), ('dns', ['198.18.40.2']*2), ('dns', ['invalid'])]:
            value = settings(); value['management'][key] = invalid
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ComponentError):
                onboarding.configuration(value)

    def test_private_seed_is_only_bootstrap_and_roundtrips(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from physical_flash import private as private_bytes, public
        host = Ed25519PrivateKey.generate()
        private = private_bytes(host).decode()
        original = settings()
        result = onboarding.render(original, public_key(), private, public(host), selected_image=image())
        self.assertEqual(set(result), {'user-data', 'network-config'})
        self.assertTrue(result['user-data'].startswith('#cloud-config\n'))
        user = yaml.safe_load(result['user-data'])
        self.assertFalse(user['ssh_pwauth'])
        self.assertTrue(user['users'][0]['lock_passwd'])
        self.assertEqual(user['users'][0]['ssh_authorized_keys'], [public_key()])
        self.assertEqual(user['ssh_keys']['ed25519_private'], private)
        self.assertEqual(user['packages'], ['python3', 'python3-apt', 'ca-certificates'])
        self.assertNotIn('runcmd', user)
        self.assertNotIn('bootcmd', user)
        self.assertEqual(original, settings())
        self.assertNotIn('docker', result['user-data'])
        self.assertNotIn('github.token', result['user-data'])
        self.assertEqual(yaml.safe_load(result['network-config']), onboarding.network_config(original))
        with self.assertRaises(ComponentError):
            onboarding.user_data(original, public_key(), 'not a key', public_key(2), selected_image=image())
        with self.assertRaises(ComponentError):
            onboarding.user_data(original, public_key(),
                '-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid\n-----END OPENSSH PRIVATE KEY-----\n',
                public_key(2), selected_image=image())


class OfficialImageSelection(unittest.TestCase):
    def catalogue(self):
        selected = image()
        return {'os_list': [{'name': 'Raspberry Pi OS', 'subitems': [
            {**selected, 'devices': ['pi4-64bit'], 'image_download_size': selected['size']}]}]}

    def test_official_nested_catalogue_and_sidecar_bind_both_hashes(self):
        result = onboarding.select_image(self.catalogue(), 'a'*64+'  '+image()['url'].rsplit('/',1)[-1]+'\n')
        self.assertEqual(result, image())
        self.assertEqual(onboarding.select_image(self.catalogue(), 'a'*64+' *'+image()['url'].rsplit('/',1)[-1]+'\n'), image())

    def test_image_refusals(self):
        for key, invalid in [('name', 'Desktop'), ('init_format', 'systemd'),
                ('url', 42), ('url', 'http://downloads.raspberrypi.com/image.img.xz'),
                ('url', 'https://example.invalid/image.img.xz'),
                ('url', image()['url']+'?token=x'), ('sha256', 'unknown'),
                ('size', True), ('extract_size', 100), ('release_date', '2026-13-40')]:
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ComponentError):
                onboarding.image(dict(image(), **{key: invalid}))

    def test_catalogue_refusals(self):
        for value in ({}, {'os_list': []}, {'os_list': ['invalid']}, {'os_list': [{}]*4097}):
            with self.subTest(value=str(value)[:50]), self.assertRaises(ComponentError):
                onboarding.catalogue_entry(value)
        duplicate = self.catalogue(); duplicate['os_list'] *= 2
        with self.assertRaises(ComponentError):
            onboarding.catalogue_entry(duplicate)
        unsupported = self.catalogue()
        unsupported['os_list'][0]['subitems'][0]['devices'] = ['pi5-64bit']
        with self.assertRaises(ComponentError):
            onboarding.catalogue_entry(unsupported)
        for checksum in (None, '', 'a'*64+'  different.img.xz', 'x'*4097):
            with self.subTest(checksum=str(checksum)[:50]), self.assertRaises(ComponentError):
                onboarding.select_image(self.catalogue(), checksum)


if __name__ == '__main__':
    unittest.main()
