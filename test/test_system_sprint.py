import tempfile
import os

from pytest import fixture
from pprint import pprint

from system_sprint import ITAutomator
from .generator import FakeSSHLogGenerator

@fixture
def tmp():
    """Create a temporary log for testing"""
    fd, path = tempfile.mkstemp(suffix='.log')
    os.close(fd)
    yield path
    os.unlink(path)

@fixture
def autoit():
    return ITAutomator()

@fixture
def generator(tmp):
    return FakeSSHLogGenerator(tmp)

def test_check_logins_single_fail_root_private(autoit: ITAutomator, generator: FakeSSHLogGenerator, tmp: str):

    username = 'root'
    hostname = '192.168.1.100'

    message = generator.failed_password(username, hostname)
    generator.write(message)
    content = generator.read()
    assert username in content
    assert hostname in content

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 0' in data['details']
    assert not data['suspicious_users']
    assert data['total_fails'] == 0
    assert len(data['users']['valid']['abusive']) == 0

def test_check_logins_single_fail_root_public(autoit: ITAutomator, generator: FakeSSHLogGenerator, tmp: str):

    username = 'root'
    hostname = '137.8.92.10'

    message = generator.failed_password(username, hostname)
    generator.write(message)
    content = generator.read()
    assert username in content
    assert hostname in content

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 1' in data['details']
    assert not data['suspicious_users']
    assert data['total_fails'] == 1
    assert len(data['users']['valid']['abusive']) == 1

def test_check_logins_multiple_fail_same_user(
        autoit: ITAutomator, 
        generator: FakeSSHLogGenerator, 
        tmp: str
    ):

    username = 'someone'
    message = ''
    for i in range(10,15):
        hostname = f'137.8.92.{i}'
        message += f'{generator.failed_password(username, hostname)}'

    generator.write(message)

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 5' in data['details']
    assert not data['suspicious_users']
    assert data['total_fails'] == 5
    assert len(data['users']['valid']) == 5 + 1    

def test_check_logins_multiple_fail_same_ip(
        autoit: ITAutomator, 
        generator: FakeSSHLogGenerator, 
        tmp: str
    ):

    hostname = '137.8.92.10'
    message = ''
    for i in range(10,20):
        username = f'user{i}'
        message += f'{generator.failed_password(username, hostname)}'

    generator.write(message)

    data = autoit.check_logins(
        logfile=tmp,
        threshold_invalid=10
    )

    assert 'Total failed login attempts: 10' in data['details']
    assert data['suspicious_ips'][hostname] == 10
    assert data['total_fails'] == 10
    assert len(data['users']['valid']) == 10 + 1   

def test_check_logins_invalid_user_attempts(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    hostname = '198.51.100.25'

    generator.write(
        generator.invalid_user('hackguy', hostname),
        generator.invalid_user('random', hostname)
    )

    data = autoit.check_logins(
        logfile=tmp,
        threshold_invalid=10
    )

    assert 'Total failed login attempts: 2' in data['details']
    assert data['suspicious_ips'][hostname] == 2
    assert data['total_fails'] == 2
    assert len(data['users']['invalid']) == 2 + 1   

def test_check_logins_mixed_success_and_failure(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    generator.write(
        generator.failed_password('user1', '10.60.1.13'),
        generator.failed_password('user1', '10.60.1.13'),
        generator.accepted_password('user1', '10.60.1.13'),
        generator.failed_password('user2', '10.60.1.23')
    )

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 3' in data['details']
    assert data['suspicious_ips']['10.60.1.13'] == 2
    assert data['suspicious_ips']['10.60.1.23'] == 1
    assert data['total_fails'] == 3
    assert len(data['users']['valid']) == 2 + 1  

def test_check_logins_suspicious_ip_threshold(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    threshold = 10
    suspicious_ip = '172.16.0.100'

    messages = []
    for i in range(threshold + 2):
        messages.append(generator.failed_password('root', suspicious_ip))

    generator.write(*messages)

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 12' in data['details']
    assert data['suspicious_ips'][suspicious_ip] == 12
    assert data['total_fails'] == 12
    assert data['users']['valid']['abusive'][f'root:{suspicious_ip}'] == 12

def test_check_logins_failed_publickey_attempts(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    threshold = 5
    suspicious_ip = '198.51.100.50'

    messages = []
    for i in range(threshold + 2):
        message = generator.failed_publickey(f'user{i}', suspicious_ip)
        messages.append(message)

    generator.write(*messages)

    data = autoit.check_logins(
        logfile=tmp,
        threshold_invalid=threshold
    )

    assert 'Total failed login attempts: 7' in data['details']
    assert data['suspicious_ips'][suspicious_ip] == 7
    assert data['ips']['abusive'][suspicious_ip] == 7
    assert not data['suspicious_users']
    assert data['total_fails'] == 7
    assert len(data['users']['valid']) == 1 + 7

def test_check_logins_max_authentication_exceeded(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):
    
    threshold = 6
    suspicious_ip = '10.0.0.50'

    messages = []
    for i in range(threshold + 2):
        messages.append(generator.failed_password('admin', suspicious_ip))
    for i in range(3):
        messages.append(generator.max_authentication_exceeded('admin', suspicious_ip))

    generator.write(*messages)

    data = autoit.check_logins(
        logfile=tmp,
        threshold_invalid=threshold
    )

    assert 'Total failed login attempts: 8' in data['details']
    assert data['suspicious_ips'][suspicious_ip] == 8
    assert data['ips']['abusive'][suspicious_ip] == 8
    assert not data['suspicious_users']
    assert data['total_fails'] == 8
    assert data['users']['valid']['abusive'][f'admin:{suspicious_ip}'] == 8

def test_check_logins_reverse_mapping(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str            
    ):

    suspicious_ip = '203.0.113.77'

    generator.write(
        generator.reverse_mapping_failed(suspicious_ip),
        generator.failed_password('root', suspicious_ip)
    )

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 1' in data['details']
    assert data['suspicious_ips'][suspicious_ip] == 1
    assert data['ips'][suspicious_ip] == 1
    assert not data['ips']['abusive']
    assert not data['suspicious_users']
    assert data['total_fails'] == 1
    assert data['users']['valid']['abusive'][f'root:{suspicious_ip}'] == 1

def test_check_logins_unallowed_user_policy(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    blocked_user = 'testuser'
    suspicious_ip = '10.20.30.40'

    generator.write(
        generator.user_not_allowed(blocked_user, suspicious_ip)
    )

    data = autoit.check_logins(
        logfile=tmp
    )

    pprint(data)

    assert 'Total failed login attempts: 1' in data['details']
    assert data['suspicious_ips'][suspicious_ip] == 1
    assert data['ips'][suspicious_ip] == 1
    assert not data['ips']['abusive']
    assert not data['suspicious_users']
    assert data['total_fails'] == 1
    assert data['users']['invalid'][f'{blocked_user}:{suspicious_ip}'] == 1

def test_check_logins_unallowed_user_policy_abusive(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    blocked_user = 'testuser'
    suspicious_ip = '10.20.30.40'

    messages = []
    for i in range(12):
        messages.append(generator.user_not_allowed(blocked_user, suspicious_ip))

    generator.write(*messages)

    data = autoit.check_logins(
        logfile=tmp
    )

    assert 'Total failed login attempts: 12' in data['details']
    assert data['suspicious_ips'][suspicious_ip] == 12
    assert data['ips']['abusive'][suspicious_ip] == 12
    assert not data['suspicious_users']
    assert data['total_fails'] == 12
    assert data['users']['invalid']['abusive'][f'{blocked_user}:{suspicious_ip}'] == 12

def test_check_logins_mixed_authentication_methods(
        autoit: ITAutomator,
        generator: FakeSSHLogGenerator,
        tmp: str
    ):

    suspicious_ip = '198.18.0.100'

    generator.write(
        generator.failed_password('testuser', suspicious_ip),
        generator.failed_publickey('testuser', suspicious_ip),
        generator.failed_keyboard_interactive('testuser', suspicious_ip),
        generator.authentication_failure('testuser', suspicious_ip)
    )

    print(generator.read())

    data = autoit.check_logins(
        logfile=tmp
    )

    pprint(data)