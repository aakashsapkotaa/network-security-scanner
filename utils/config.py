"""
Configuration management for Network Security Scanner
"""
import os
from pathlib import Path

# Project Paths
BASE_DIR = Path(__file__).parent.parent
REPORTS_DIR = BASE_DIR / "reports" / "output"
CACHE_DIR = BASE_DIR / "cve_cache"
LOGS_DIR = BASE_DIR / "logs"

# Create directories if they don't exist
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

# Scan Configuration
DEFAULT_TIMEOUT = 2  # seconds
DEFAULT_THREADS = 100
MAX_THREADS = 500

# Port Ranges
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
WELL_KNOWN_PORTS = range(1, 1024)
ALL_PORTS = range(1, 65536)

# Scan Profiles
SCAN_PROFILES = {
    'quick': {
        'ports': COMMON_PORTS,
        'timeout': 1,
        'threads': 50,
        'vuln_check': False,
        'os_detect': False
    },
    'normal': {
        'ports': list(WELL_KNOWN_PORTS),
        'timeout': 2,
        'threads': 100,
        'vuln_check': True,
        'os_detect': True
    },
    'comprehensive': {
        'ports': list(ALL_PORTS),
        'timeout': 3,
        'threads': 200,
        'vuln_check': True,
        'os_detect': True
    }
}

# NVD API Configuration
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.getenv("NVD_API_KEY", "")  # Optional: Get from environment
CVE_CACHE_DAYS = 7  # Cache CVE data for 7 days

# Report Configuration
REPORT_TITLE = "Network Security Scan Report"
REPORT_AUTHOR = "Network Security Scanner"

# Service Signatures
SERVICE_BANNERS = {
    'ssh': [b'SSH-', b'OpenSSH'],
    'http': [b'HTTP/', b'Server:'],
    'ftp': [b'220', b'FTP'],
    'smtp': [b'220', b'SMTP'],
    'mysql': [b'mysql', b'\x00\x00\x00\x0a'],
    'postgresql': [b'PostgreSQL'],
    'redis': [b'REDIS'],
    'mongodb': [b'MongoDB'],
}

# CVSS Score Thresholds
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0
CVSS_MEDIUM = 4.0
CVSS_LOW = 0.1

def get_severity_color(score):
    """Get color code for CVSS score"""
    if score >= CVSS_CRITICAL:
        return 'red'
    elif score >= CVSS_HIGH:
        return 'orange'
    elif score >= CVSS_MEDIUM:
        return 'yellow'
    else:
        return 'green'

def get_severity_label(score):
    """Get severity label for CVSS score"""
    if score >= CVSS_CRITICAL:
        return 'CRITICAL'
    elif score >= CVSS_HIGH:
        return 'HIGH'
    elif score >= CVSS_MEDIUM:
        return 'MEDIUM'
    else:
        return 'LOW'
