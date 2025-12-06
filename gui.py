#!/usr/bin/env python3
"""
Network Security Scanner - GUI Application
Desktop application with graphical interface for network scanning

Author: Aakash Sapkota
License: MIT
"""
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
from datetime import datetime
from pathlib import Path
import sys

from scanner import PortScanner, ServiceDetector, OSDetector, VulnerabilityChecker
from reports import PDFReportGenerator, HTMLReportGenerator
from utils.logger import logger
from utils.config import SCAN_PROFILES, REPORTS_DIR, COMMON_PORTS
from utils.utils import validate_ip, validate_cidr, parse_port_range

class NetworkScannerGUI:
    """Main GUI Application"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Network Security Scanner - by Aakash Sapkota")
        self.root.geometry("1000x700")
        self.root.resizable(True, True)
        
        # Scan state
        self.scanning = False
        self.scan_results = {}
        
        # Setup UI
        self.setup_ui()
        
    def setup_ui(self):
        """Setup the user interface"""
        # Main container
        main_frame = ttk.Frame(self.root, padding="10")
        main_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Configure grid weights
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(2, weight=1)
        
        # Title
        title_label = ttk.Label(main_frame, text="🔒 Network Security Scanner", 
                               font=('Arial', 18, 'bold'))
        title_label.grid(row=0, column=0, pady=10)
        
        # Input Frame
        input_frame = ttk.LabelFrame(main_frame, text="Scan Configuration", padding="10")
        input_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=10)
        input_frame.columnconfigure(1, weight=1)
        
        # Target
        ttk.Label(input_frame, text="Target:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.target_entry = ttk.Entry(input_frame, width=40)
        self.target_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), pady=5, padx=5)
        self.target_entry.insert(0, "192.168.1.1")
        
        # Profile
        ttk.Label(input_frame, text="Scan Profile:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.profile_var = tk.StringVar(value="quick")
        profile_frame = ttk.Frame(input_frame)
        profile_frame.grid(row=1, column=1, sticky=tk.W, pady=5)
        ttk.Radiobutton(profile_frame, text="Quick (20 ports)", variable=self.profile_var, 
                       value="quick").pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(profile_frame, text="Normal (1-1024)", variable=self.profile_var, 
                       value="normal").pack(side=tk.LEFT, padx=5)
        ttk.Radiobutton(profile_frame, text="Comprehensive (All)", variable=self.profile_var, 
                       value="comprehensive").pack(side=tk.LEFT, padx=5)
        
        # Custom Ports
        ttk.Label(input_frame, text="Custom Ports:").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.ports_entry = ttk.Entry(input_frame, width=40)
        self.ports_entry.grid(row=2, column=1, sticky=(tk.W, tk.E), pady=5, padx=5)
        ttk.Label(input_frame, text="(e.g., 80,443 or 1-1000)", 
                 font=('Arial', 8)).grid(row=3, column=1, sticky=tk.W, padx=5)
        
        # Options
        options_frame = ttk.Frame(input_frame)
        options_frame.grid(row=4, column=0, columnspan=2, sticky=tk.W, pady=10)
        
        self.vuln_check_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options_frame, text="Vulnerability Check", 
                       variable=self.vuln_check_var).pack(side=tk.LEFT, padx=5)
        
        self.os_detect_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options_frame, text="OS Detection (requires root)", 
                       variable=self.os_detect_var).pack(side=tk.LEFT, padx=5)
        
        self.pdf_report_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options_frame, text="Generate PDF Report", 
                       variable=self.pdf_report_var).pack(side=tk.LEFT, padx=5)
        
        self.html_report_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options_frame, text="Generate HTML Report", 
                       variable=self.html_report_var).pack(side=tk.LEFT, padx=5)
        
        # Threads
        thread_frame = ttk.Frame(input_frame)
        thread_frame.grid(row=5, column=0, columnspan=2, sticky=tk.W, pady=5)
        ttk.Label(thread_frame, text="Threads:").pack(side=tk.LEFT, padx=5)
        self.threads_var = tk.StringVar(value="100")
        threads_spinbox = ttk.Spinbox(thread_frame, from_=10, to=500, increment=10, 
                                     textvariable=self.threads_var, width=10)
        threads_spinbox.pack(side=tk.LEFT, padx=5)
        
        # Buttons
        button_frame = ttk.Frame(input_frame)
        button_frame.grid(row=6, column=0, columnspan=2, pady=10)
        
        self.scan_button = ttk.Button(button_frame, text="🔍 Start Scan", 
                                     command=self.start_scan, style='Accent.TButton')
        self.scan_button.pack(side=tk.LEFT, padx=5)
        
        self.stop_button = ttk.Button(button_frame, text="⏹ Stop Scan", 
                                     command=self.stop_scan, state=tk.DISABLED)
        self.stop_button.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(button_frame, text="📁 Open Reports Folder", 
                  command=self.open_reports_folder).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(button_frame, text="🗑 Clear Output", 
                  command=self.clear_output).pack(side=tk.LEFT, padx=5)
        
        # Output Frame
        output_frame = ttk.LabelFrame(main_frame, text="Scan Output", padding="10")
        output_frame.grid(row=2, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=10)
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)
        
        # Output Text
        self.output_text = scrolledtext.ScrolledText(output_frame, wrap=tk.WORD, 
                                                     height=20, font=('Courier', 10))
        self.output_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        
        # Progress Bar
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(main_frame, variable=self.progress_var, 
                                           mode='indeterminate')
        self.progress_bar.grid(row=3, column=0, sticky=(tk.W, tk.E), pady=5)
        
        # Status Bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var, 
                              relief=tk.SUNKEN, anchor=tk.W)
        status_bar.grid(row=4, column=0, sticky=(tk.W, tk.E))
        
        # Warning Label
        warning_label = ttk.Label(main_frame, 
                                 text="⚠️  Only scan networks you own or have permission to test!",
                                 foreground="red", font=('Arial', 9, 'bold'))
        warning_label.grid(row=5, column=0, pady=5)
        
    def log(self, message, level="INFO"):
        """Log message to output"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted = f"[{timestamp}] {level}: {message}\n"
        self.output_text.insert(tk.END, formatted)
        self.output_text.see(tk.END)
        self.root.update()
        
    def update_status(self, message):
        """Update status bar"""
        self.status_var.set(message)
        self.root.update()
        
    def start_scan(self):
        """Start the scan in a separate thread"""
        # Validate target
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showerror("Error", "Please enter a target IP or hostname")
            return
        
        if not (validate_ip(target) or validate_cidr(target)):
            # Try as hostname
            from utils.utils import resolve_hostname
            ip = resolve_hostname(target)
            if not ip:
                messagebox.showerror("Error", f"Invalid target: {target}")
                return
        
        # Disable scan button
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.scanning = True
        
        # Start progress bar
        self.progress_bar.start()
        
        # Clear previous output
        self.output_text.delete(1.0, tk.END)
        
        # Start scan thread
        scan_thread = threading.Thread(target=self.run_scan, daemon=True)
        scan_thread.start()
        
    def stop_scan(self):
        """Stop the scan"""
        self.scanning = False
        self.log("Scan stopped by user", "WARNING")
        self.scan_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)
        self.progress_bar.stop()
        self.update_status("Scan stopped")
        
    def run_scan(self):
        """Execute the scan"""
        try:
            target = self.target_entry.get().strip()
            profile = self.profile_var.get()
            custom_ports = self.ports_entry.get().strip()
            threads = int(self.threads_var.get())
            
            self.log(f"Starting scan of {target}", "INFO")
            self.update_status(f"Scanning {target}...")
            
            # Determine ports to scan
            if custom_ports:
                ports = parse_port_range(custom_ports)
                self.log(f"Using custom ports: {len(ports)} ports", "INFO")
            else:
                ports = SCAN_PROFILES[profile]['ports']
                self.log(f"Using {profile} profile: {len(ports)} ports", "INFO")
            
            # Phase 1: Port Scanning
            self.log("Phase 1: Port Scanning", "INFO")
            scanner = PortScanner(timeout=2, threads=threads)
            open_ports = scanner.scan_ports(target, ports, 'connect')
            
            if not self.scanning:
                return
            
            self.log(f"Found {len(open_ports)} open ports", "SUCCESS")
            for port in open_ports:
                self.log(f"  Port {port['port']}/{port['protocol']} - {port['state']}", "INFO")
            
            # Phase 2: Service Detection
            if open_ports and self.scanning:
                self.log("Phase 2: Service Detection", "INFO")
                detector = ServiceDetector()
                port_list = [p['port'] for p in open_ports]
                services = detector.detect_service_nmap(target, port_list)
                
                for port, service in services.items():
                    self.log(f"  Port {port}: {service['service']} {service['product']} {service['version']}", "INFO")
            
            # Phase 3: OS Detection
            if self.os_detect_var.get() and open_ports and self.scanning:
                self.log("Phase 3: OS Detection", "INFO")
                os_detector = OSDetector()
                open_port = open_ports[0]['port'] if open_ports else None
                os_info = os_detector.detect_os(target, open_port)
                self.log(f"OS Detection: {os_info.get('method', 'Unknown')}", "INFO")
            
            # Phase 4: Vulnerability Check
            vulnerabilities = []
            if self.vuln_check_var.get() and services and self.scanning:
                self.log("Phase 4: Vulnerability Assessment", "INFO")
                vuln_checker = VulnerabilityChecker()
                vulnerabilities = vuln_checker.check_multiple_services(list(services.values()))
                
                if vulnerabilities:
                    self.log(f"Found {len(vulnerabilities)} vulnerabilities", "WARNING")
                    for vuln in vulnerabilities[:5]:  # Show top 5
                        self.log(f"  {vuln['cve_id']} - {vuln['severity']} (CVSS: {vuln['cvss_score']})", "WARNING")
                else:
                    self.log("No vulnerabilities found", "SUCCESS")
            
            # Generate Reports
            if (self.pdf_report_var.get() or self.html_report_var.get()) and self.scanning:
                self.log("Generating Reports", "INFO")
                
                scan_data = {
                    'target': target,
                    'ports': open_ports,
                    'services': list(services.values()) if 'services' in locals() else [],
                    'vulnerabilities': vulnerabilities,
                    'summary': {
                        'open_ports': len(open_ports),
                        'services_detected': len(services) if 'services' in locals() else 0,
                        'total_vulnerabilities': len(vulnerabilities),
                        'critical_vulns': len([v for v in vulnerabilities if v['severity'] == 'CRITICAL']),
                        'high_vulns': len([v for v in vulnerabilities if v['severity'] == 'HIGH']),
                        'medium_vulns': len([v for v in vulnerabilities if v['severity'] == 'MEDIUM']),
                        'low_vulns': len([v for v in vulnerabilities if v['severity'] == 'LOW'])
                    }
                }
                
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                target_safe = target.replace('/', '_').replace(':', '_')
                
                if self.pdf_report_var.get():
                    pdf_file = REPORTS_DIR / f"scan_{target_safe}_{timestamp}.pdf"
                    PDFReportGenerator(str(pdf_file)).generate(scan_data)
                    self.log(f"PDF Report: {pdf_file}", "SUCCESS")
                
                if self.html_report_var.get():
                    html_file = REPORTS_DIR / f"scan_{target_safe}_{timestamp}.html"
                    HTMLReportGenerator(str(html_file)).generate(scan_data)
                    self.log(f"HTML Report: {html_file}", "SUCCESS")
            
            self.log("Scan completed successfully!", "SUCCESS")
            self.update_status("Scan completed")
            messagebox.showinfo("Scan Complete", f"Scan of {target} completed successfully!")
            
        except Exception as e:
            self.log(f"Error during scan: {str(e)}", "ERROR")
            messagebox.showerror("Scan Error", f"An error occurred:\n{str(e)}")
            
        finally:
            self.scan_button.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
            self.progress_bar.stop()
            self.scanning = False
    
    def clear_output(self):
        """Clear the output text"""
        self.output_text.delete(1.0, tk.END)
        self.log("Output cleared", "INFO")
    
    def open_reports_folder(self):
        """Open the reports folder"""
        import subprocess
        import os
        
        reports_path = str(REPORTS_DIR)
        
        if sys.platform == 'linux':
            subprocess.Popen(['xdg-open', reports_path])
        elif sys.platform == 'darwin':
            subprocess.Popen(['open', reports_path])
        elif sys.platform == 'win32':
            os.startfile(reports_path)

def main():
    """Main entry point"""
    root = tk.Tk()
    
    # Set theme
    style = ttk.Style()
    style.theme_use('clam')
    
    # Create app
    app = NetworkScannerGUI(root)
    
    # Center window
    root.update_idletasks()
    width = root.winfo_width()
    height = root.winfo_height()
    x = (root.winfo_screenwidth() // 2) - (width // 2)
    y = (root.winfo_screenheight() // 2) - (height // 2)
    root.geometry(f'{width}x{height}+{x}+{y}')
    
    # Run
    root.mainloop()

if __name__ == '__main__':
    main()
