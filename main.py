#!/usr/bin/env python3
"""
Network Security Scanner - Main Application
A comprehensive network scanning and security assessment tool

Author: Aakash Sapkota
License: MIT
"""
import argparse
import sys
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.panel import Panel
from rich.text import Text
from rich import box

from scanner import PortScanner, ServiceDetector, OSDetector, VulnerabilityChecker
from reports import PDFReportGenerator, HTMLReportGenerator
from utils.logger import logger
from utils.config import SCAN_PROFILES, REPORTS_DIR, COMMON_PORTS
from utils.utils import validate_ip, validate_cidr, expand_ip_range, parse_port_range, resolve_hostname

console = Console()

class NetworkSecurityScanner:
    """Main scanner orchestrator"""
    
    def __init__(self, args):
        self.args = args
        self.target = args.target
        self.results = {
            'target': self.target,
            'scan_start': datetime.now(),
            'ports': [],
            'services': [],
            'os_info': {},
            'vulnerabilities': [],
            'summary': {}
        }
    
    def validate_target(self) -> bool:
        """Validate and resolve target"""
        console.print(f"\n[bold cyan]🎯 Target:[/bold cyan] {self.target}")
        
        # Check if it's an IP, CIDR, or hostname
        if validate_ip(self.target):
            console.print("[green]✓[/green] Valid IP address")
            return True
        elif validate_cidr(self.target):
            console.print("[green]✓[/green] Valid CIDR notation")
            console.print("[yellow]⚠[/yellow] Scanning multiple hosts - this may take a while")
            return True
        else:
            # Try to resolve as hostname
            console.print(f"[yellow]⚠[/yellow] Attempting to resolve hostname...")
            ip = resolve_hostname(self.target)
            if ip:
                console.print(f"[green]✓[/green] Resolved to {ip}")
                self.target = ip
                self.results['target'] = f"{self.args.target} ({ip})"
                return True
            else:
                console.print(f"[red]✗[/red] Invalid target: {self.target}")
                return False
    
    def get_ports_to_scan(self):
        """Determine which ports to scan"""
        if self.args.ports:
            # Custom port range
            return parse_port_range(self.args.ports)
        elif self.args.profile:
            # Use scan profile
            profile = SCAN_PROFILES.get(self.args.profile, SCAN_PROFILES['normal'])
            return profile['ports']
        else:
            # Default to common ports
            return COMMON_PORTS
    
    def run_port_scan(self):
        """Execute port scanning"""
        console.print("\n[bold cyan]🔍 Phase 1: Port Scanning[/bold cyan]")
        
        ports = self.get_ports_to_scan()
        scan_type = self.args.scan_type or 'connect'
        
        console.print(f"[dim]Scanning {len(ports)} ports using {scan_type} scan...[/dim]")
        
        scanner = PortScanner(
            timeout=self.args.timeout,
            threads=self.args.threads
        )
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Scanning ports...", total=100)
            
            open_ports = scanner.scan_ports(self.target, ports, scan_type)
            progress.update(task, completed=100)
        
        # Add banners to results
        for port_info in open_ports:
            banner = scanner.banner_grab(self.target, port_info['port'])
            if banner:
                port_info['banner'] = banner
        
        self.results['ports'] = open_ports
        
        # Display results
        if open_ports:
            table = Table(title="Open Ports", box=box.ROUNDED)
            table.add_column("Port", style="cyan", justify="center")
            table.add_column("Protocol", style="magenta")
            table.add_column("State", style="green")
            
            for port in open_ports:
                table.add_row(
                    str(port['port']),
                    port['protocol'].upper(),
                    port['state']
                )
            
            console.print(table)
            console.print(f"\n[green]✓[/green] Found {len(open_ports)} open ports")
        else:
            console.print("[yellow]No open ports found[/yellow]")
    
    def run_service_detection(self):
        """Execute service detection"""
        if not self.results['ports']:
            console.print("\n[yellow]Skipping service detection - no open ports[/yellow]")
            return
        
        console.print("\n[bold cyan]🔎 Phase 2: Service Detection[/bold cyan]")
        
        detector = ServiceDetector()
        open_ports = [p['port'] for p in self.results['ports']]
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Detecting services...", total=None)
            
            services = detector.detect_service_nmap(self.target, open_ports)
            progress.update(task, completed=100)
        
        # Update port results with service info
        for port_info in self.results['ports']:
            port = port_info['port']
            if port in services:
                port_info.update(services[port])
        
        self.results['services'] = list(services.values())
        
        # Display results
        if services:
            table = Table(title="Detected Services", box=box.ROUNDED)
            table.add_column("Port", style="cyan", justify="center")
            table.add_column("Service", style="green")
            table.add_column("Product", style="yellow")
            table.add_column("Version", style="magenta")
            
            for service in services.values():
                table.add_row(
                    str(service['port']),
                    service['service'],
                    service['product'],
                    service['version']
                )
            
            console.print(table)
            console.print(f"\n[green]✓[/green] Detected {len(services)} services")
    
    def run_os_detection(self):
        """Execute OS detection"""
        if not self.args.os_detect:
            return
        
        console.print("\n[bold cyan]💻 Phase 3: OS Detection[/bold cyan]")
        
        detector = OSDetector()
        
        # Get first open port for TCP fingerprinting
        open_port = self.results['ports'][0]['port'] if self.results['ports'] else None
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Detecting OS...", total=None)
            
            os_info = detector.detect_os(self.target, open_port)
            progress.update(task, completed=100)
        
        self.results['os_info'] = os_info
        
        # Display results
        console.print(f"\n[green]✓[/green] OS Detection Method: {os_info.get('method', 'Unknown')}")
        console.print(f"[dim]Confidence: {os_info.get('confidence', 'Unknown')}[/dim]")
    
    def run_vulnerability_check(self):
        """Execute vulnerability checking"""
        if not self.args.vuln_check or not self.results['services']:
            return
        
        console.print("\n[bold cyan]🔐 Phase 4: Vulnerability Assessment[/bold cyan]")
        console.print("[dim]Querying National Vulnerability Database...[/dim]")
        
        checker = VulnerabilityChecker()
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            task = progress.add_task("[cyan]Checking vulnerabilities...", total=None)
            
            vulnerabilities = checker.check_multiple_services(self.results['services'])
            progress.update(task, completed=100)
        
        self.results['vulnerabilities'] = vulnerabilities
        
        # Display results
        if vulnerabilities:
            table = Table(title="Vulnerabilities Found", box=box.ROUNDED)
            table.add_column("CVE ID", style="cyan")
            table.add_column("Severity", style="red")
            table.add_column("CVSS", justify="center")
            table.add_column("Affected Service", style="yellow")
            
            for vuln in vulnerabilities[:10]:  # Show top 10
                severity = vuln['severity']
                color = 'red' if severity == 'CRITICAL' else 'orange1' if severity == 'HIGH' else 'yellow' if severity == 'MEDIUM' else 'green'
                
                table.add_row(
                    vuln['cve_id'],
                    f"[{color}]{severity}[/{color}]",
                    str(vuln['cvss_score']),
                    f"{vuln['affected_service']['service']}:{vuln['affected_service']['port']}"
                )
            
            console.print(table)
            
            summary = checker.get_vulnerability_summary()
            console.print(f"\n[red]⚠[/red] Total Vulnerabilities: {summary['total']}")
            console.print(f"  [red]Critical:[/red] {summary['critical']} | [orange1]High:[/orange1] {summary['high']} | [yellow]Medium:[/yellow] {summary['medium']} | [green]Low:[/green] {summary['low']}")
        else:
            console.print("[green]✓[/green] No vulnerabilities found")
    
    def generate_summary(self):
        """Generate scan summary"""
        vuln_summary = {
            'total': len(self.results['vulnerabilities']),
            'critical': len([v for v in self.results['vulnerabilities'] if v['severity'] == 'CRITICAL']),
            'high': len([v for v in self.results['vulnerabilities'] if v['severity'] == 'HIGH']),
            'medium': len([v for v in self.results['vulnerabilities'] if v['severity'] == 'MEDIUM']),
            'low': len([v for v in self.results['vulnerabilities'] if v['severity'] == 'LOW'])
        }
        
        self.results['summary'] = {
            'open_ports': len(self.results['ports']),
            'services_detected': len(self.results['services']),
            'total_vulnerabilities': vuln_summary['total'],
            'critical_vulns': vuln_summary['critical'],
            'high_vulns': vuln_summary['high'],
            'medium_vulns': vuln_summary['medium'],
            'low_vulns': vuln_summary['low']
        }
        
        self.results['scan_end'] = datetime.now()
        duration = (self.results['scan_end'] - self.results['scan_start']).total_seconds()
        
        # Display summary
        console.print("\n" + "="*60)
        console.print(Panel.fit(
            f"[bold green]Scan Complete![/bold green]\n\n"
            f"[cyan]Duration:[/cyan] {duration:.2f} seconds\n"
            f"[cyan]Open Ports:[/cyan] {self.results['summary']['open_ports']}\n"
            f"[cyan]Services:[/cyan] {self.results['summary']['services_detected']}\n"
            f"[cyan]Vulnerabilities:[/cyan] {self.results['summary']['total_vulnerabilities']}",
            title="Summary",
            border_style="green"
        ))
    
    def generate_reports(self):
        """Generate scan reports"""
        if not self.args.report:
            return
        
        console.print("\n[bold cyan]📄 Generating Reports[/bold cyan]")
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target_safe = self.target.replace('/', '_').replace(':', '_')
        
        for report_type in self.args.report:
            try:
                if report_type == 'pdf':
                    output_file = REPORTS_DIR / f"scan_{target_safe}_{timestamp}.pdf"
                    generator = PDFReportGenerator(str(output_file))
                    generator.generate(self.results)
                    console.print(f"[green]✓[/green] PDF report: {output_file}")
                
                elif report_type == 'html':
                    output_file = REPORTS_DIR / f"scan_{target_safe}_{timestamp}.html"
                    generator = HTMLReportGenerator(str(output_file))
                    generator.generate(self.results)
                    console.print(f"[green]✓[/green] HTML report: {output_file}")
            
            except Exception as e:
                console.print(f"[red]✗[/red] Failed to generate {report_type} report: {str(e)}")
    
    def run(self):
        """Execute complete scan workflow"""
        # Banner
        console.print(Panel.fit(
            "[bold cyan]Network Security Scanner[/bold cyan]\n"
            "[dim]Comprehensive network scanning and security assessment[/dim]",
            border_style="cyan"
        ))
        
        # Validate target
        if not self.validate_target():
            return 1
        
        # Run scan phases
        try:
            self.run_port_scan()
            self.run_service_detection()
            self.run_os_detection()
            self.run_vulnerability_check()
            self.generate_summary()
            self.generate_reports()
            
            console.print("\n[bold green]✓ Scan completed successfully![/bold green]\n")
            return 0
        
        except KeyboardInterrupt:
            console.print("\n\n[yellow]Scan interrupted by user[/yellow]")
            return 1
        except Exception as e:
            console.print(f"\n[red]Error during scan: {str(e)}[/red]")
            logger.error(f"Scan error: {str(e)}", exc_info=True)
            return 1

def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(
        description="Network Security Scanner - Comprehensive network scanning and security assessment tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Quick scan of common ports
  python main.py --target 192.168.1.1 --profile quick
  
  # Full scan with vulnerability checking
  python main.py --target 192.168.1.0/24 --profile comprehensive --vuln-check
  
  # Custom port range with PDF report
  python main.py --target example.com --ports 1-1000 --report pdf
  
  # Complete scan with all features
  python main.py --target 192.168.1.100 --profile normal --os-detect --vuln-check --report pdf html

⚠️  ETHICAL USE ONLY: Only scan networks and systems you own or have permission to test.
        """
    )
    
    # Target
    parser.add_argument('--target', '-t', required=True,
                       help='Target IP, hostname, or CIDR range (e.g., 192.168.1.1, example.com, 192.168.1.0/24)')
    
    # Scan options
    parser.add_argument('--ports', '-p',
                       help='Port range to scan (e.g., 80, 1-1000, 80,443,8080)')
    parser.add_argument('--profile',
                       choices=['quick', 'normal', 'comprehensive'],
                       help='Scan profile (quick=common ports, normal=well-known, comprehensive=all)')
    parser.add_argument('--scan-type',
                       choices=['connect', 'syn', 'udp'],
                       default='connect',
                       help='Scan type (default: connect)')
    parser.add_argument('--timeout', type=int, default=2,
                       help='Timeout in seconds (default: 2)')
    parser.add_argument('--threads', type=int, default=100,
                       help='Number of threads (default: 100)')
    
    # Features
    parser.add_argument('--os-detect', action='store_true',
                       help='Enable OS detection (requires root/admin)')
    parser.add_argument('--vuln-check', action='store_true',
                       help='Check for vulnerabilities using CVE database')
    
    # Reporting
    parser.add_argument('--report', nargs='+', choices=['pdf', 'html'],
                       help='Generate reports (pdf, html, or both)')
    
    # Parse arguments
    args = parser.parse_args()
    
    # Create and run scanner
    scanner = NetworkSecurityScanner(args)
    sys.exit(scanner.run())

if __name__ == '__main__':
    main()
