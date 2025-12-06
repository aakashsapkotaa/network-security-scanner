"""
Utility functions for Network Security Scanner
"""
import ipaddress
import socket
import re
from typing import List, Union

def validate_ip(ip: str) -> bool:
    """Validate IP address format"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def validate_cidr(cidr: str) -> bool:
    """Validate CIDR notation"""
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False

def expand_cidr(cidr: str) -> List[str]:
    """Expand CIDR notation to list of IP addresses"""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        return []

def expand_ip_range(ip_range: str) -> List[str]:
    """
    Expand IP range to list of IPs
    Supports formats: 192.168.1.1-10, 192.168.1.*, 192.168.1.0/24
    """
    ips = []
    
    # CIDR notation
    if '/' in ip_range:
        return expand_cidr(ip_range)
    
    # Wildcard notation (192.168.1.*)
    if '*' in ip_range:
        base = ip_range.rsplit('.', 1)[0]
        for i in range(1, 255):
            ips.append(f"{base}.{i}")
        return ips
    
    # Range notation (192.168.1.1-10)
    if '-' in ip_range:
        parts = ip_range.split('.')
        if '-' in parts[-1]:
            start, end = parts[-1].split('-')
            base = '.'.join(parts[:-1])
            for i in range(int(start), int(end) + 1):
                ips.append(f"{base}.{i}")
            return ips
    
    # Single IP
    if validate_ip(ip_range):
        return [ip_range]
    
    return []

def resolve_hostname(hostname: str) -> Union[str, None]:
    """Resolve hostname to IP address"""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None

def reverse_dns(ip: str) -> Union[str, None]:
    """Perform reverse DNS lookup"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None

def parse_port_range(port_range: str) -> List[int]:
    """
    Parse port range string to list of ports
    Supports: 80, 80-443, 80,443,8080
    """
    ports = []
    
    for part in port_range.split(','):
        part = part.strip()
        if '-' in part:
            start, end = part.split('-')
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    
    return sorted(set(ports))

def format_bytes(bytes_size: int) -> str:
    """Format bytes to human readable format"""
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_size < 1024.0:
            return f"{bytes_size:.2f} {unit}"
        bytes_size /= 1024.0
    return f"{bytes_size:.2f} TB"

def sanitize_filename(filename: str) -> str:
    """Sanitize filename for safe file system usage"""
    # Remove invalid characters
    filename = re.sub(r'[<>:"/\\|?*]', '_', filename)
    # Remove leading/trailing spaces and dots
    filename = filename.strip('. ')
    return filename

def is_port_valid(port: int) -> bool:
    """Check if port number is valid"""
    return 1 <= port <= 65535

def get_service_name(port: int) -> str:
    """Get common service name for port"""
    common_services = {
        20: 'FTP-DATA',
        21: 'FTP',
        22: 'SSH',
        23: 'Telnet',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        445: 'SMB',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        5900: 'VNC',
        6379: 'Redis',
        8080: 'HTTP-Proxy',
        27017: 'MongoDB'
    }
    return common_services.get(port, 'Unknown')
