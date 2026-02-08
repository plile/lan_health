import re

_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_IPV6 = r"[0-9A-Fa-f:]+(?:%[0-9A-Za-z_.-]+)?"
_HOST = rf"(?:{_IPV4}|{_IPV6})"

SSHD_FORMAT_REGEX = re.compile(r""".* (sshd.*?:|\[sshd\]) (?P<message>.*)""")

SUCCESSFUL_ENTRY_REGEX = re.compile(
    rf"""Accepted (?P<method>\S+) for (?P<user>.+?) from (::ffff:)?(?P<host>{_HOST})(?: port \d+)?(?: ssh2)?"""
    rf"""(?:: (?:DSA|RSA))?(?: (?:SHA256:\S{{43}}))?(?:\S[0-9a-f](?::\S[0-9a-f]){{15}})?$""",
    re.IGNORECASE
)

FAILED_ENTRY_REGEX = [
    re.compile(
        rf"""Failed (?P<method>\S*) for (?P<invalid>invalid user |illegal user )?(?P<user>.*) """
        rf"""from (?:(?:::ffff:)?)?(?P<host>{_HOST})(?: port \d+)?(?: ssh2)?$"""
    ),
    re.compile(
        rf"""(?P<invalid>(Illegal|Invalid)) user (?P<user>.*) from (::ffff:)?(?P<host>{_IPV4})([\sport\d]+)?$"""
    ),
    re.compile(
        rf"""Authentication failure for (?P<user>.+?) .*from (?P<host>{_HOST})"""
    ),
    re.compile(
        r"""Authentication failure for (?P<user>.*) .*from (?P<host>.*)"""
    ),
    re.compile(
        r"""authentication error for (?P<user>.*) .*from (?P<host>.*)"""
    ),    
    re.compile(
        r"""User (?P<user>.*) .*from (?P<host>.*) not allowed because none of user's groups are listed in AllowGroups$"""
    ),
    re.compile(
        rf"""User (?P<user>.*) .*from (::ffff:)?(?P<host>{_IPV4}) not allowed because not listed in AllowUsers"""        
    ),    
    re.compile(
        rf"""Did not receive identification string .*from (::ffff:)?(?P<host>{_IPV4})"""
    ),
    re.compile(
        rf"""Connection closed by (?P<host>{_HOST})(?: port \d+)? \[preauth\]"""        
    )
]