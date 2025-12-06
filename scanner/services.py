"""
Service detection and enumeration module
"""
import nmap
import socket
import re
from typing import Dict, List, Optional
from utils.logger import logger
from utils.config import SERVICE_BANNERS

class ServiceDetector:
    """Service version detection and enumeration"""
    
    def __init__(self):
        self.nm = nmap.PortScanner()
        self.detected_services = []
    
    def detect_service_nmap(self, target: str, ports: List[int]) -> Dict:
        """
        Use Nmap for service detection
        Returns detailed service information
        """
        try:
            port_string = ','.join(map(str, ports))
            logger.info(f"Running Nmap service detection on {target}")
            
            # Run Nmap with service version detection
            self.nm.scan(target, port_string, arguments='-sV --version-intensity 5')
            
            services = {}
            
            if target in self.nm.all_hosts():
                for proto in self.nm[target].all_protocols():
                    ports_data = self.nm[target][proto]
                    
                    for port in ports_data:
                        service_info = {
                            'port': port,
                            'protocol': proto,
                            'state': ports_data[port]['state'],
                            'service': ports_data[port].get('name', 'unknown'),
                            'product': ports_data[port].get('product', ''),
                            'version': ports_data[port].get('version', ''),
                            'extrainfo': ports_data[port].get('extrainfo', ''),
                            'cpe': ports_data[port].get('cpe', '')
                        }
                        
                        services[port] = service_info
                        self.detected_services.append(service_info)
                        
                        logger.info(
                            f"Service detected: {port}/{proto} - "
                            f"{service_info['service']} {service_info['product']} {service_info['version']}"
                        )
            
            return services
        
        except Exception as e:
            logger.error(f"Nmap service detection failed: {str(e)}")
            return {}
    
    def detect_service_banner(self, target: str, port: int, banner: str) -> Dict:
        """
        Detect service from banner string
        Returns service information
        """
        service_info = {
            'port': port,
            'protocol': 'tcp',
            'service': 'unknown',
            'product': '',
            'version': '',
            'banner': banner
        }
        
        if not banner:
            return service_info
        
        banner_lower = banner.lower()
        banner_bytes = banner.encode()
        
        # Check against known service signatures
        for service, signatures in SERVICE_BANNERS.items():
            for sig in signatures:
                if sig in banner_bytes:
                    service_info['service'] = service
                    break
        
        # Extract version information using regex patterns
        patterns = {
            'ssh': r'SSH-[\d.]+-(\S+)',
            'http': r'Server:\s*(\S+)',
            'ftp': r'220[- ].*?(\S+)\s+FTP',
            'smtp': r'220[- ].*?(\S+)\s+SMTP',
        }
        
        for service, pattern in patterns.items():
            if service in banner_lower:
                match = re.search(pattern, banner, re.IGNORECASE)
                if match:
                    service_info['product'] = match.group(1)
                    service_info['service'] = service
        
        return service_info
    
    def enumerate_http(self, target: str, port: int) -> Dict:
        """
        Enumerate HTTP/HTTPS service
        Returns web server information
        """
        try:
            import requests
            from requests.packages.urllib3.exceptions import InsecureRequestWarning
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
            
            protocol = 'https' if port == 443 else 'http'
            url = f"{protocol}://{target}:{port}"
            
            response = requests.get(url, timeout=5, verify=False, allow_redirects=True)
            
            http_info = {
                'status_code': response.status_code,
                'server': response.headers.get('Server', 'Unknown'),
                'powered_by': response.headers.get('X-Powered-By', ''),
                'title': self._extract_title(response.text),
                'headers': dict(response.headers)
            }
            
            return http_info
        
        except Exception as e:
            logger.debug(f"HTTP enumeration failed for {target}:{port} - {str(e)}")
            return {}
    
    def enumerate_ssh(self, target: str, port: int) -> Dict:
        """
        Enumerate SSH service
        Returns SSH version and algorithms
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            ssh_info = {
                'version': banner,
                'protocol': banner.split('-')[0] if '-' in banner else 'Unknown'
            }
            
            return ssh_info
        
        except Exception as e:
            logger.debug(f"SSH enumeration failed for {target}:{port} - {str(e)}")
            return {}
    
    def enumerate_ftp(self, target: str, port: int) -> Dict:
        """
        Enumerate FTP service
        Check for anonymous login
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            
            # Try anonymous login
            sock.send(b'USER anonymous\r\n')
            response = sock.recv(1024).decode('utf-8', errors='ignore')
            
            anonymous_allowed = '230' in response or '331' in response
            
            sock.close()
            
            ftp_info = {
                'banner': banner,
                'anonymous_login': anonymous_allowed
            }
            
            return ftp_info
        
        except Exception as e:
            logger.debug(f"FTP enumeration failed for {target}:{port} - {str(e)}")
            return {}
    
    def _extract_title(self, html: str) -> str:
        """Extract title from HTML"""
        match = re.search(r'<title>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
        if match:
            return match.group(1).strip()
        return ''
    
    def get_service_summary(self) -> List[Dict]:
        """Get summary of all detected services"""
        return self.detected_services
