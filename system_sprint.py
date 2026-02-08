import subprocess
import logging
from datetime import datetime
from pathlib import Path
import psutil

from regex import (
    SSHD_FORMAT_REGEX,
    SUCCESSFUL_ENTRY_REGEX,
    FAILED_ENTRY_REGEX
)
from utils import (
    sum_nested,
    is_valid_ip_address
)


class ITAutomator:
    """
    Automates common IT tasks and preventative maintenance checks for Linux Mint systems.
    """
    
    def __init__(self, log_dir="/home/plile/dev_logs"):
        """
        Initialize the IT automation class.
        
        Args:
            log_dir: Directory to store logs (default: /var/log/results)
        """

        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        log_file = self.log_dir / f"ITAutomator_{datetime.now().strftime('%Y%m%d')}.log"
        logging.basicConfig(
            level=logging.DEBUG,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler()
            ]
        )

        self.log = logging.getLogger(__name__)
        

    def run_script(self, path=None, *args):

        self.log.info('Running script ' + path)

        try:
            result = subprocess.run(
                [path] + list(args), 
                check=True,
                text=True,
                capture_output=True,
                timeout=30
            )
            return result.returncode, result.stdout, result.stderr
            
        except subprocess.CalledProcessError as e:
            self.log.error(
                f'Error: script {path} failed with return code {e.returncode}'
            )
            self.log.error(
                f'Error output: {e.stderr}'
            )
            raise 
        except subprocess.TimeoutExpired as e:
            self.log.error(
                f'Error: script {path} exceeded timeout of 30 seconds'
            )
            self.log.error(
                f'Error output: {e.stderr}'
            )
            raise 
    
    def check_disk_space(self, threshold=90):
        """
        Check disk space usage and warn if above threshold.
        
        Args:
            threshold: Warning threshold percentage (default: 90%)
            
        Returns:
            disk_info: Dictionary containing free, used space information for each mountpoint
            
        """

        self.log.info('Checking disk space...')
        disk_info = {}

        for partition in psutil.disk_partitions():
            usage = psutil.disk_usage(partition.mountpoint)
            percent = usage.percent

            disk_info[partition.mountpoint] = {
                'total': usage.total,
                'used': usage.used,
                'free': usage.free,
                'percent': percent
            }

            if percent > threshold:
                self.log.warning(
                    f'High disk usage on {partition.mountpoint}: {percent}%'
                )
            else:
                self.log.info(
                    f'{partition.mountpoint}: {percent}% used'
                )

        return disk_info

    def check_logins(self, logfile='/var/log/auth.log', threshold_invalid=10):

        # Want to check if a user is valid and whether that
        # user was able to login.

        suspicious_users = {}
        suspicious_ips = {}

        users = {
            'valid': {'abusive': {}},
            'invalid': {'abusive': {}},
        }
        ips = {'abusive': {}}

        try:
            with open(logfile) as f:
                lines = f.readlines()
        except Exception as e:
            self.log.error(f'Could not open log file: {logfile}')
            self.log.error(e)
            raise

        for line in lines:

            invalid = success = 0
            m = None

            # Check if line is related to sshd
            sshd_m = SSHD_FORMAT_REGEX.match(line)
            if sshd_m:
                message = sshd_m.group('message')

                # Did this line match any of the fail regexes?
                for regex in FAILED_ENTRY_REGEX:
                    m = regex.search(message)
                    if m:

                        print(m.re, ':', m.groups())
                        print('-'*64)
                        print(message)
                        print()
                        
                        # Was the user invalid?
                        try:
                            if m.group('invalid'):
                                invalid = 1
                            else:
                                invalid = 0
                        except Exception as e:
                            print(e)
                            invalid = 1

                        break
                # If not, was it successful?
                else:
                    m = SUCCESSFUL_ENTRY_REGEX.match(message)
                    if m:
                        success = 1

            if not m:
                # This line is unimportant
                continue

            try:
                user = m.group('user')
            except Exception:
                user = ''

            try:
                host = m.group('host')
            except Exception:
                self.log.error(f"Regex pattern ( {m.re.pattern} ) missing 'host' group")

            if is_valid_ip_address(host):
                self.log.debug(
                    f'user: {user} - host: {host} - success: {success} - invalid: {invalid}'
                )            

                key = f'{user}:{host}'

                if success and self._exceeds_threshold(
                        users['invalid']['abusive'],
                        key,                                      
                        threshold_invalid
                ):
                    self._increment(suspicious_users, key)

                elif not success:

                    self._increment(suspicious_ips, host)

                    if self._exceeds_threshold(
                            ips,
                            host,
                            threshold_invalid
                    ):
                        if host not in ips['abusive']:
                            ips['abusive'][host] = ips[host]
                        self._increment(ips['abusive'], host)
                        self._reset(ips, host)
                    else:
                        if key in ips['abusive']:
                            self._increment(ips['abusive'], host)
                        else:
                            self._increment(ips, host)

                    if invalid:
                        if self._exceeds_threshold(
                                users['invalid'],
                                key,
                                threshold_invalid
                        ):
                            users['invalid']['abusive'][key] = users['invalid'][key]
                            self._increment(users['invalid']['abusive'], key)
                            self._reset(users['invalid'], key)
                        else:
                            if key in users['invalid']['abusive']:
                                self._increment(users['invalid']['abusive'], key)
                            else:
                                self._increment(users['invalid'], key)
                    else:                        
                        if user == 'root':
                            self._increment(users['valid']['abusive'], key)
                        else:
                            if self._exceeds_threshold(
                                    users['valid'],
                                    key,
                                    threshold_invalid
                            ):
                                users['valid']['abusive'][key] = users['valid'][key]
                                self._increment(users['valid']['abusive'], key)
                                self._reset(users['valid'], key)
                            else:
                                if key in users['valid']['abusive']:
                                    self._increment(users['valid']['abusive'], key)
                                else:
                                    self._increment(users['valid'], key)
                        
            else:
                self.log.warning(f'Got invalid host {host}, ignoring')
                continue

        total_fails = sum_nested(users)
        
        details = f'Total failed login attempts: {total_fails}'
        if suspicious_users:
            details += f"\nSuspicious users: {', '.join(f'{k}({c})' for k, c in suspicious_users.items())}"
        
        self.log.info(details)

        return {
            'total_fails': total_fails,
            'suspicious_users': suspicious_users,
            'suspicious_ips': suspicious_ips,
            'users': users,
            'ips': ips,
            'details': details
        }

            



                
                        






    
    def check_memory(self, threshold=90):
        """
        Check memory usage.
        
        Args:
            threshold: Warning threshold percentage (default: 90%)
            
        Returns:
            
        """

        pass

    
    def check_cpu_usage(self, threshold=90, interval=5):
        """
        Check CPU usage over an interval.
        
        Args:
            threshold: Warning threshold percentage (default: 90%)
            interval: Measurement interval in seconds (default: 5)
            
        Returns:
            
        """

        pass


    def check_security_updates(self):
        """
        Check for available security updates.
        
        Returns:
            
        """

        pass
    
    def backup_files(self, backup_dir, files_to_backup):
        """
        Backup files to a specified directory.
        
        Args:
            backup_dir: Directory to store backups
            files_to_backup: List of files/directories to backup
            
        Returns:
            
        """

        pass
    
    def run_full_checkup(self):
        """
        Run a complete system checkup with all preventative checks.
        
        Returns:
            
        """

        pass

    def _increment(self, dict, key):
        try:
            dict[key] += 1
        except KeyError:
            dict[key] = 1    

    def _exceeds_threshold(self, dict, key, threshold):
        try:
            return dict[key] > threshold
        except KeyError:
            return False
        
    def _reset(self, dict, key):
        del dict[key]


# Example usage
if __name__ == "__main__":
    # Create automation instance
    it_automator = ITAutomator()
    it_automator.check_disk_space()
    exit(0)
    # Run full system checkup
    results = it_automator.run_full_checkup()
    
    # Optional: Run specific tasks
    # it_automation.update_system(auto_yes=True)
    # it_automation.clean_package_cache()
    # it_automation.backup_important_files('/backup', ['/etc', '/home/user/documents'])