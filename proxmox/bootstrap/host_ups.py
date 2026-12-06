"""Closed inputs for a secondary NUT client on an existing Proxmox host.

The packaged monitor owns power events. Ansible owns packages/configuration;
this renderer creates no service, timer, sudo rule or alternative guest manager.
"""
import ipaddress
import re

SCHEMA = 'homelab-host-ups-v1'
HELPER = '/usr/local/libexec/homelab-ups'
CONFIG = '/etc/nut/homelab-ups.json'


def require(ok, message='Use the complete declared host UPS configuration'):
    if not ok:
        raise ValueError(message)


def closed(value, fields):
    require(type(value) is dict and set(value) == set(fields))


def name(value):
    require(type(value) is str and re.fullmatch('[A-Za-z][A-Za-z0-9_.-]{0,62}', value))
    return value


def address(value):
    require(type(value) is str)
    parsed = ipaddress.IPv4Address(value)
    require(str(parsed) == value and not (parsed.is_multicast or parsed.is_loopback
            or parsed.is_link_local or parsed.is_unspecified or parsed.is_reserved))
    return value


def integer(value, low, high):
    require(type(value) is int and low <= value <= high)
    return value


def validate(value):
    """Reject commands, arbitrary paths, extra fields and ambiguous shutdown policy."""
    closed(value, ('schema', 'enabled', 'node', 'host_address', 'server',
                   'on_battery_seconds', 'cleanup_timeout_seconds', 'cleanup_failure', 'backup'))
    require(value['schema'] == SCHEMA and type(value['enabled']) is bool)
    name(value['node']); address(value['host_address'])
    server = value['server']
    closed(server, ('address', 'port', 'ups', 'username'))
    address(server['address']); integer(server['port'], 1, 65535)
    name(server['ups']); name(server['username'])
    require(server['address'] != value['host_address'])
    integer(value['on_battery_seconds'], 30, 1800)
    integer(value['cleanup_timeout_seconds'], 30, 300)
    require(value['cleanup_failure'] in ('continue-shutdown', 'hold-shutdown'))
    backup = value['backup']
    closed(backup, ('runner_vmid', 'runner_hostname', 'actor_uid', 'actor', 'group', 'members'))
    integer(backup['runner_vmid'], 100, 999999999)
    name(backup['runner_hostname']); name(backup['actor']); name(backup['group'])
    integer(backup['actor_uid'], 1, 65533)
    require(type(backup['members']) is list and 1 <= len(backup['members']) <= 64)
    for vmid in backup['members']:
        integer(vmid, 100, 999999999)
    require(len(set(backup['members'])) == len(backup['members'])
            and backup['runner_vmid'] not in backup['members'])
    return value


def ups(value):
    validate(value)
    row = value['server']
    return row['ups']+'@'+row['address']+':'+str(row['port'])


def render(value, password):
    """Keep the supplied monitor secret out of public settings and process argv."""
    validate(value)
    require(type(password) is str and 1 <= len(password) <= 256
            and all(32 <= ord(char) < 127 for char in password),
            'Supply one printable monitor password through private input')
    quoted = '"'+password.replace('\\', '\\\\').replace('"', '\\"')+'"'
    identity = ups(value)
    # A secondary's local FSD requests its own shutdown, not the NAS primary's.
    monitor = ('RUN_AS_USER nut\nMONITOR '+identity+' 1 '+value['server']['username']+' '+quoted+' secondary\n'
        'MINSUPPLIES 1\nPOLLFREQ 5\nPOLLFREQALERT 5\nDEADTIME 25\nFINALDELAY 5\n'
        'SHUTDOWNCMD "'+HELPER+' shutdown"\n'
        'POWERDOWNFLAG /run/nut/homelab-secondary-powerdown\n'
        'NOTIFYCMD /usr/sbin/upssched\n'
        'NOTIFYFLAG ONBATT SYSLOG+EXEC\nNOTIFYFLAG ONLINE SYSLOG+EXEC\n')
    scheduler = ('CMDSCRIPT '+HELPER+'\nPIPEFN /run/nut/homelab-upssched.pipe\n'
        'LOCKFN /run/nut/homelab-upssched.lock\n'
        'AT ONBATT '+identity+' START-TIMER on-battery '+str(value['on_battery_seconds'])+'\n'
        'AT ONLINE '+identity+' CANCEL-TIMER on-battery\n')
    return {'nut.conf': 'MODE='+('netclient' if value['enabled'] else 'none')+'\n',
            'upsmon.conf': monitor, 'upssched.conf': scheduler}
