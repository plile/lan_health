from ipaddress import ip_address

def is_valid_ip_address(addr):

    # Could add ip.is_private

    ip = ip_address(addr)

    if ip is None or \
            ip.is_reserved or \
            ip.is_loopback or \
            ip.is_unspecified or \
            ip.is_multicast or \
            ip.is_link_local:
        return False
    return True

def sum_nested(data):
    total = 0

    if isinstance(data, list):
        for item in data:
            total += sum_nested(item)
    elif isinstance(data, dict):
        for value in data.values():
            total += sum_nested(value)
    elif isinstance(data, (int, float)):
        total += data
    return total