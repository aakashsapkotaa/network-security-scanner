"""
Port scanning module with TCP and UDP support
"""
import socket
import struct
from scapy.all import *
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Tuple
from utils.logger import logger
from utils.config import DEFAULT_TIMEOUT, DEFAULT_THREADS
from utils.utils import is_port_valid

class PortScanner:
    """Advanced port scanner with multiple scan types"""
    
    def __init__(self, timeout=DEFAULT_TIMEOUT, threads=DEFAULT_THREADS):
        self.timeout = timeout
        self.threads = threads
        self.open_ports = []
        
    def tcp_connect_scan(self, target: str, port: int) -> Dict:
        """
        TCP Connect scan - completes the 3-way handshake
        Most reliable but easily detected
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((target, port))
            sock.close()
            
            if result == 0:
                return {
                    'port': port,
                    'state': 'open',
                    'protocol': 'tcp',
                    'method': 'connect'
                }
            else:
                return {
                    'port': port,
                    'state': 'closed',
                    'protocol': 'tcp',
                    'method': 'connect'
                }
        except socket.timeout:
            return {
                'port': port,
                'state': 'filtered',
                'protocol': 'tcp',
                'method': 'connect'
            }
        except Exception as e:
            logger.debug(f"Error scanning port {port}: {str(e)}")
            return {
                'port': port,
                'state': 'error',
                'protocol': 'tcp',
                'method': 'connect'
            }
    
    def tcp_syn_scan(self, target: str, port: int) -> Dict:
        """
        TCP SYN scan - half-open scan (requires root/admin)
        Stealthier than connect scan
        """
        try:
            # Send SYN packet
            syn_packet = IP(dst=target)/TCP(dport=port, flags='S')
            response = sr1(syn_packet, timeout=self.timeout, verbose=0)
            
            if response is None:
                state = 'filtered'
            elif response.haslayer(TCP):
                if response[TCP].flags == 0x12:  # SYN-ACK
                    # Send RST to close connection
                    rst_packet = IP(dst=target)/TCP(dport=port, flags='R')
                    send(rst_packet, verbose=0)
                    state = 'open'
                elif response[TCP].flags == 0x14:  # RST-ACK
                    state = 'closed'
                else:
                    state = 'filtered'
            else:
                state = 'filtered'
            
            return {
                'port': port,
                'state': state,
                'protocol': 'tcp',
                'method': 'syn'
            }
        except Exception as e:
            logger.debug(f"SYN scan error on port {port}: {str(e)}")
            # Fallback to connect scan
            return self.tcp_connect_scan(target, port)
    
    def udp_scan(self, target: str, port: int) -> Dict:
        """
        UDP port scan
        UDP is connectionless, so detection is less reliable
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # Send empty UDP packet
            sock.sendto(b'', (target, port))
            
            try:
                data, addr = sock.recvfrom(1024)
                state = 'open'
            except socket.timeout:
                # No response could mean open or filtered
                state = 'open|filtered'
            except Exception:
                state = 'closed'
            
            sock.close()
            
            return {
                'port': port,
                'state': state,
                'protocol': 'udp',
                'method': 'udp'
            }
        except Exception as e:
            logger.debug(f"UDP scan error on port {port}: {str(e)}")
            return {
                'port': port,
                'state': 'error',
                'protocol': 'udp',
                'method': 'udp'
            }
    
    def scan_port(self, target: str, port: int, scan_type: str = 'connect') -> Dict:
        """Scan a single port with specified method"""
        if not is_port_valid(port):
            return None
        
        if scan_type == 'syn':
            return self.tcp_syn_scan(target, port)
        elif scan_type == 'udp':
            return self.udp_scan(target, port)
        else:
            return self.tcp_connect_scan(target, port)
    
    def scan_ports(self, target: str, ports: List[int], scan_type: str = 'connect') -> List[Dict]:
        """
        Scan multiple ports using threading
        Returns list of scan results
        """
        results = []
        
        logger.info(f"Scanning {len(ports)} ports on {target} using {scan_type} scan")
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self.scan_port, target, port, scan_type): port 
                for port in ports
            }
            
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result and result['state'] == 'open':
                        results.append(result)
                        logger.info(f"Found open port: {result['port']}/{result['protocol']}")
                except Exception as e:
                    logger.error(f"Error in port scan: {str(e)}")
        
        self.open_ports = results
        return results
    
    def banner_grab(self, target: str, port: int) -> str:
        """
        Attempt to grab service banner
        Returns banner string or None
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target, port))
            
            # Try to receive banner
            try:
                banner = sock.recv(1024)
                sock.close()
                return banner.decode('utf-8', errors='ignore').strip()
            except:
                # Some services need a request first
                sock.send(b'\r\n')
                banner = sock.recv(1024)
                sock.close()
                return banner.decode('utf-8', errors='ignore').strip()
        except Exception as e:
            logger.debug(f"Banner grab failed for {target}:{port} - {str(e)}")
            return None
    
    def get_results_summary(self) -> Dict:
        """Get summary of scan results"""
        tcp_open = len([p for p in self.open_ports if p['protocol'] == 'tcp'])
        udp_open = len([p for p in self.open_ports if p['protocol'] == 'udp'])
        
        return {
            'total_open': len(self.open_ports),
            'tcp_open': tcp_open,
            'udp_open': udp_open,
            'ports': self.open_ports
        }
