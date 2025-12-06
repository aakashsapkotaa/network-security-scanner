"""
HTML report generation module
"""
from jinja2 import Template
from datetime import datetime
from typing import Dict, List
from pathlib import Path
from utils.logger import logger
from utils.config import REPORT_TITLE, get_severity_color

class HTMLReportGenerator:
    """Generate interactive HTML security scan reports"""
    
    def __init__(self, output_file: str):
        self.output_file = output_file
        self.template_dir = Path(__file__).parent / 'templates'
    
    def get_template(self) -> str:
        """Get HTML template"""
        template_file = self.template_dir / 'report_template.html'
        
        if template_file.exists():
            with open(template_file, 'r') as f:
                return f.read()
        else:
            # Return embedded template if file doesn't exist
            return self.get_embedded_template()
    
    def get_embedded_template(self) -> str:
        """Embedded HTML template"""
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ title }}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            line-height: 1.6;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #2c3e50 0%, #34495e 100%);
            color: white;
            padding: 40px;
            text-align: center;
        }
        .header h1 { font-size: 2.5em; margin-bottom: 10px; }
        .header p { font-size: 1.1em; opacity: 0.9; }
        .content { padding: 40px; }
        .section {
            margin-bottom: 40px;
            padding: 20px;
            background: #f8f9fa;
            border-radius: 8px;
            border-left: 4px solid #667eea;
        }
        .section h2 {
            color: #2c3e50;
            margin-bottom: 20px;
            font-size: 1.8em;
        }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            text-align: center;
        }
        .stat-card h3 {
            color: #7f8c8d;
            font-size: 0.9em;
            margin-bottom: 10px;
            text-transform: uppercase;
        }
        .stat-card .value {
            font-size: 2.5em;
            font-weight: bold;
            color: #2c3e50;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            background: white;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        th {
            background: #34495e;
            color: white;
            padding: 15px;
            text-align: left;
            font-weight: 600;
        }
        td {
            padding: 12px 15px;
            border-bottom: 1px solid #ecf0f1;
        }
        tr:hover { background: #f8f9fa; }
        .severity {
            padding: 5px 12px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 0.85em;
            text-transform: uppercase;
        }
        .severity-critical { background: #e74c3c; color: white; }
        .severity-high { background: #e67e22; color: white; }
        .severity-medium { background: #f39c12; color: white; }
        .severity-low { background: #27ae60; color: white; }
        .vuln-card {
            background: white;
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            border-left: 4px solid #e74c3c;
        }
        .vuln-card h3 { color: #2c3e50; margin-bottom: 10px; }
        .vuln-card p { color: #7f8c8d; margin-bottom: 8px; }
        .vuln-card .cvss {
            display: inline-block;
            background: #e74c3c;
            color: white;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            margin-top: 10px;
        }
        .recommendations {
            background: #fff3cd;
            border-left: 4px solid #ffc107;
            padding: 20px;
            border-radius: 8px;
            margin-top: 20px;
        }
        .recommendations h3 { color: #856404; margin-bottom: 15px; }
        .recommendations ul { margin-left: 20px; }
        .recommendations li { margin-bottom: 10px; color: #856404; }
        .footer {
            background: #2c3e50;
            color: white;
            padding: 20px;
            text-align: center;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>{{ title }}</h1>
            <p>Target: {{ target }} | Generated: {{ timestamp }}</p>
        </div>
        
        <div class="content">
            <!-- Executive Summary -->
            <div class="section">
                <h2>Executive Summary</h2>
                <div class="stats">
                    <div class="stat-card">
                        <h3>Open Ports</h3>
                        <div class="value">{{ summary.open_ports }}</div>
                    </div>
                    <div class="stat-card">
                        <h3>Services</h3>
                        <div class="value">{{ summary.services_detected }}</div>
                    </div>
                    <div class="stat-card">
                        <h3>Vulnerabilities</h3>
                        <div class="value">{{ summary.total_vulnerabilities }}</div>
                    </div>
                    <div class="stat-card">
                        <h3>Critical</h3>
                        <div class="value" style="color: #e74c3c;">{{ summary.critical_vulns }}</div>
                    </div>
                </div>
            </div>
            
            <!-- Port Scan Results -->
            <div class="section">
                <h2>Port Scan Results</h2>
                {% if ports %}
                <table>
                    <thead>
                        <tr>
                            <th>Port</th>
                            <th>Protocol</th>
                            <th>State</th>
                            <th>Service</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for port in ports %}
                        <tr>
                            <td><strong>{{ port.port }}</strong></td>
                            <td>{{ port.protocol|upper }}</td>
                            <td>{{ port.state }}</td>
                            <td>{{ port.service|default('Unknown') }}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
                {% else %}
                <p>No open ports found.</p>
                {% endif %}
            </div>
            
            <!-- Vulnerabilities -->
            <div class="section">
                <h2>Vulnerability Details</h2>
                {% if vulnerabilities %}
                    {% for vuln in vulnerabilities %}
                    <div class="vuln-card">
                        <h3>{{ vuln.cve_id }}</h3>
                        <span class="severity severity-{{ vuln.severity|lower }}">{{ vuln.severity }}</span>
                        <span class="cvss">CVSS: {{ vuln.cvss_score }}</span>
                        <p><strong>Affected Service:</strong> {{ vuln.affected_service.service }} (Port {{ vuln.affected_service.port }})</p>
                        <p><strong>Description:</strong> {{ vuln.description[:300] }}...</p>
                    </div>
                    {% endfor %}
                {% else %}
                <p>No vulnerabilities detected.</p>
                {% endif %}
            </div>
            
            <!-- Recommendations -->
            <div class="recommendations">
                <h3>🔒 Security Recommendations</h3>
                <ul>
                    <li>Keep all software and services updated to the latest versions</li>
                    <li>Disable unnecessary services and close unused ports</li>
                    <li>Implement strong authentication mechanisms</li>
                    <li>Use encryption for sensitive data transmission</li>
                    <li>Regularly monitor logs for suspicious activity</li>
                    <li>Implement network segmentation and firewall rules</li>
                    <li>Conduct regular security assessments</li>
                </ul>
            </div>
        </div>
        
        <div class="footer">
            <p>Generated by Network Security Scanner | {{ timestamp }}</p>
        </div>
    </div>
</body>
</html>
        """
    
    def generate(self, scan_data: Dict) -> str:
        """Generate the complete HTML report"""
        try:
            logger.info(f"Generating HTML report: {self.output_file}")
            
            # Prepare template data
            template_data = {
                'title': REPORT_TITLE,
                'target': scan_data.get('target', 'N/A'),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'summary': scan_data.get('summary', {}),
                'ports': scan_data.get('ports', []),
                'vulnerabilities': scan_data.get('vulnerabilities', [])
            }
            
            # Render template
            template = Template(self.get_template())
            html_content = template.render(**template_data)
            
            # Write to file
            with open(self.output_file, 'w') as f:
                f.write(html_content)
            
            logger.info(f"HTML report generated successfully: {self.output_file}")
            return self.output_file
        
        except Exception as e:
            logger.error(f"Failed to generate HTML report: {str(e)}")
            raise
