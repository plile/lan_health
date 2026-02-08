from datetime import datetime

class FakeSSHLogGenerator:
    """Generate fake SSH log entries for testing"""

    def __init__(self, logfile):
        self.logfile = logfile
    
    @staticmethod
    def failed_password(user, ip, timestamp=None):
        """Generate a failed password log entry"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12345]: Failed password for {user} from {ip} port 54321 ssh2\n"
    
    @staticmethod
    def invalid_user(user, ip, timestamp=None):
        """Generate an invalid user log entry"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12346]: Invalid user {user} from {ip} port 54322\n"
    
    @staticmethod
    def accepted_password(user, ip, timestamp=None):
        """Generate a successful login log entry"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12347]: Accepted password for {user} from {ip} port 54323 ssh2\n"
    
    @staticmethod
    def connection_closed(ip, timestamp=None):
        """Generate a connection closed log entry"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12348]: Connection closed by {ip} port 54324 [preauth]\n"
    
    @staticmethod
    def authentication_failure(user, ip, timestamp=None):
        """Generate a generic authentication failure"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12349]: error: PAM: Authentication failure for {user} from {ip}\n"
    
    @staticmethod
    def failed_publickey(user, ip, timestamp=None):
        """Generate a failed public key authentication"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12350]: Failed publickey for {user} from {ip} port 54325 ssh2\n"
    
    @staticmethod
    def failed_keyboard_interactive(user, ip, timestamp=None):
        """Generate a failed keyboard-interactive authentication"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12351]: Failed keyboard-interactive/pam for {user} from {ip} port 54326 ssh2\n"
    
    @staticmethod
    def invalid_user_publickey(user, ip, timestamp=None):
        """Generate invalid user with public key attempt"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12352]: Failed publickey for invalid user {user} from {ip} port 54327 ssh2\n"
    
    @staticmethod
    def user_not_allowed(user, ip, timestamp=None):
        """Generate a user not allowed by configuration"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12353]: User {user} from {ip} not allowed because not listed in AllowUsers\n"
    
    @staticmethod
    def max_authentication_exceeded(user, ip, timestamp=None):
        """Generate max authentication attempts exceeded"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12354]: Disconnecting: Too many authentication failures for {user} from {ip} port 54328\n"
    
    @staticmethod
    def refused_bad_user(user, ip, timestamp=None):
        """Generate connection refused for bad username"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12355]: Connection closed by authenticating user {user} {ip} port 54329 [preauth]\n"
    
    @staticmethod
    def reverse_mapping_failed(ip, timestamp=None):
        """Generate reverse mapping check failed"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12356]: reverse mapping checking getaddrinfo for {ip}.ptr.example.com [{ip}] failed - POSSIBLE BREAK-IN ATTEMPT!\n"
    
    @staticmethod
    def did_not_receive_identification(ip, timestamp=None):
        """Generate did not receive identification string"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12357]: Did not receive identification string from {ip} port 54330\n"
    
    @staticmethod
    def bad_protocol_version(ip, timestamp=None):
        """Generate bad protocol version identification"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12358]: Bad protocol version identification 'GET / HTTP/1.0' from {ip} port 54331\n"
    
    @staticmethod
    def postponed_publickey(user, ip, timestamp=None):
        """Generate postponed public key (often precedes failure)"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12359]: Postponed publickey for {user} from {ip} port 54332 ssh2\n"
    
    @staticmethod
    def root_login_refused(ip, timestamp=None):
        """Generate root login refused by configuration"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12360]: Failed password for root from {ip} port 54333 ssh2\n" + \
               f"{timestamp} hostname sshd[12360]: ROOT LOGIN REFUSED FROM {ip}\n"
    
    @staticmethod
    def connection_reset(ip, timestamp=None):
        """Generate connection reset by peer"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12361]: Connection reset by {ip} port 54334 [preauth]\n"
    
    @staticmethod
    def received_disconnect(ip, reason="11: Bye Bye", timestamp=None):
        """Generate received disconnect message"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12362]: Received disconnect from {ip} port 54335: {reason}\n"
    
    @staticmethod
    def fatal_timeout(ip, timestamp=None):
        """Generate fatal timeout before authentication"""
        if timestamp is None:
            timestamp = datetime.now().strftime("%b %d %H:%M:%S")
        return f"{timestamp} hostname sshd[12363]: fatal: Timeout before authentication for {ip} port 54336\n"
    
    def write(self, *messages):
        m = ''
        for message in messages:
            m += message

        with open(self.logfile, 'w') as f:
            f.write(m)

    def read(self):
        with open(self.logfile, 'r') as f:
            content = f.read()
        return content