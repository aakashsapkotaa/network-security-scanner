"""
OS detection and fingerprinting module
"""
import nmap
from scapy.all import *
from typing import Dict, Optional
from utils.logger import logger

class OSDetector:
    """Operating System detection and fingerprinting"""
    
    def __init__(self):
        self.nm = nmap.PortScanner()
    
    def detect_os_nmap(self, target: str) -> Dict:
        """
        Use Nmap for OS detection
        Requires root/admin privileges
        """
        try:
            logger.info(f"Running Nmap OS detection on {target}")
            
            # Run Nmap with OS detection
            self.nm.scan(target, arguments='-O --osscan-guess')
            
            if target not in self.nm.all_hosts():
                return {'error': 'Host not found'}
            
            os_info = {
                'matches': [],
                'fingerprint': '',
                'accuracy': 0
            }
            
            # Extract OS matches
            if 'osmatch' in self.nm[target]:
                for match in self.nm[target]['osmatch']:
                    os_match = {
                        'name': match['name'],
                        'accuracy': int(match['accuracy']),
                        'line': match.get('line', ''),
                        'osclass': []
                    }
                    
                    # Extract OS class information
                    if 'osclass' in match:
                        for osclass in match['osclass']:
                            os_match['osclass'].append({
                                'type': osclass.get('type', ''),
                                'vendor': osclass.get('vendor', ''),
                                'osfamily': osclass.get('osfamily', ''),
                                'osgen': osclass.get('osgen', ''),
                                'accuracy': int(osclass.get('accuracy', 0))
                            })
                    
                    os_info['matches'].append(os_match)
                
                # Get best match
                if os_info['matches']:
                    os_info['accuracy'] = os_info['matches'][0]['accuracy']
            
            # Get OS fingerprint
            if 'fingerprint' in self.nm[target]:
                os_info['fingerprint'] = self.nm[target]['fingerprint']
            
            return os_info
        
        except Exception as e:
            logger.error(f"Nmap OS detection failed: {str(e)}")
            logger.info("OS detection requires root/admin privileges")
            return {'error': str(e)}
    
    def detect_os_ttl(self, target: str) -> Dict:
        """
        Simple OS detection based on TTL values
        Less accurate but doesn't require root
        """
        try:
            # Send ICMP echo request
            packet = IP(dst=target)/ICMP()
            response = sr1(packet, timeout=2, verbose=0)
            
            if response is None:
                return {'error': 'No response received'}
            
            ttl = response.ttl
            
            # Common TTL values for different OS
            os_guess = {
                (64, 64): 'Linux/Unix',
                (128, 128): 'Windows',
                (255, 255): 'Cisco/Network Device',
                (60, 64): 'Linux/Unix',
                (120, 128): 'Windows',
                (250, 255): 'Cisco/Network Device'
            }
            
            detected_os = 'Unknown'
            for (low, high), os_name in os_guess.items():
                if low <= ttl <= high:
                    detected_os = os_name
                    break
            
            return {
                'ttl': ttl,
                'os_guess': detected_os,
                'method': 'TTL-based',
                'accuracy': 50  # Low accuracy
            }
        
        except Exception as e:
            logger.debug(f"TTL-based OS detection failed: {str(e)}")
            return {'error': str(e)}
    
    def detect_os_tcp_fingerprint(self, target: str, port: int) -> Dict:
        """
        TCP/IP stack fingerprinting
        Analyzes TCP options and window size
        """
        try:
            # Send SYN packet
            syn = IP(dst=target)/TCP(dport=port, flags='S', options=[('MSS', 1460)])
            response = sr1(syn, timeout=2, verbose=0)
            
            if response is None or not response.haslayer(TCP):
                return {'error': 'No TCP response'}
            
            # Analyze response
            tcp_layer = response[TCP]
            
            fingerprint = {
                'window_size': tcp_layer.window,
                'ttl': response.ttl,
                'tcp_options': tcp_layer.options,
                'flags': tcp_layer.flags
            }
            
            # Simple heuristics
            os_guess = 'Unknown'
            
            if tcp_layer.window == 5840:
                os_guess = 'Linux 2.4/2.6'
            elif tcp_layer.window == 65535:
                os_guess = 'Windows (older)'
            elif tcp_layer.window == 8192:
                os_guess = 'Windows (newer)'
            elif tcp_layer.window == 16384:
                os_guess = 'OpenBSD/FreeBSD'
            
            fingerprint['os_guess'] = os_guess
            fingerprint['method'] = 'TCP fingerprint'
            fingerprint['accuracy'] = 40
            
            return fingerprint
        
        except Exception as e:
            logger.debug(f"TCP fingerprinting failed: {str(e)}")
            return {'error': str(e)}
    
    def detect_os(self, target: str, open_port: Optional[int] = None) -> Dict:
        """
        Comprehensive OS detection using multiple methods
        Falls back to simpler methods if Nmap fails
        """
        # Try Nmap first (most accurate)
        os_info = self.detect_os_nmap(target)
        
        if 'error' in os_info:
            logger.info("Falling back to alternative OS detection methods")
            
            # Try TTL-based detection
            ttl_info = self.detect_os_ttl(target)
            
            # Try TCP fingerprinting if we have an open port
            if open_port:
                tcp_info = self.detect_os_tcp_fingerprint(target, open_port)
                
                return {
                    'method': 'Fallback (TTL + TCP)',
                    'ttl_detection': ttl_info,
                    'tcp_fingerprint': tcp_info,
                    'confidence': 'Low'
                }
            
            return {
                'method': 'Fallback (TTL only)',
                'ttl_detection': ttl_info,
                'confidence': 'Very Low'
            }
        
        return {
            'method': 'Nmap',
            'os_detection': os_info,
            'confidence': 'High' if os_info.get('accuracy', 0) > 90 else 'Medium'
        }
