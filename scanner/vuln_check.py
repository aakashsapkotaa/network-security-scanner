"""
Vulnerability detection and CVE checking module
"""
import requests
import json
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
from utils.logger import logger
from utils.config import NVD_API_BASE, NVD_API_KEY, CACHE_DIR, CVE_CACHE_DAYS
from utils.config import get_severity_label, get_severity_color

class VulnerabilityChecker:
    """CVE database integration and vulnerability matching"""
    
    def __init__(self, use_cache=True):
        self.use_cache = use_cache
        self.cache_file = CACHE_DIR / "cve_cache.json"
        self.vulnerabilities = []
        self.cache = self._load_cache()
    
    def _load_cache(self) -> Dict:
        """Load CVE cache from file"""
        if not self.use_cache or not self.cache_file.exists():
            return {}
        
        try:
            with open(self.cache_file, 'r') as f:
                cache = json.load(f)
                logger.info(f"Loaded CVE cache with {len(cache)} entries")
                return cache
        except Exception as e:
            logger.error(f"Failed to load CVE cache: {str(e)}")
            return {}
    
    def _save_cache(self):
        """Save CVE cache to file"""
        try:
            with open(self.cache_file, 'w') as f:
                json.dump(self.cache, f, indent=2)
            logger.debug("CVE cache saved")
        except Exception as e:
            logger.error(f"Failed to save CVE cache: {str(e)}")
    
    def _is_cache_valid(self, cache_entry: Dict) -> bool:
        """Check if cache entry is still valid"""
        if 'timestamp' not in cache_entry:
            return False
        
        cache_time = datetime.fromisoformat(cache_entry['timestamp'])
        age = datetime.now() - cache_time
        
        return age.days < CVE_CACHE_DAYS
    
    def search_cve_nvd(self, keyword: str, max_results: int = 10) -> List[Dict]:
        """
        Search NVD database for CVEs matching keyword
        Uses caching to reduce API calls
        """
        cache_key = f"search_{keyword}"
        
        # Check cache first
        if cache_key in self.cache and self._is_cache_valid(self.cache[cache_key]):
            logger.debug(f"Using cached CVE data for {keyword}")
            return self.cache[cache_key]['data']
        
        try:
            logger.info(f"Searching NVD for CVEs related to: {keyword}")
            
            # Build API request
            params = {
                'keywordSearch': keyword,
                'resultsPerPage': max_results
            }
            
            headers = {}
            if NVD_API_KEY:
                headers['apiKey'] = NVD_API_KEY
            
            response = requests.get(NVD_API_BASE, params=params, headers=headers, timeout=10)
            
            # Respect rate limits
            if response.status_code == 429:
                logger.warning("NVD API rate limit reached, waiting...")
                time.sleep(6)  # Wait 6 seconds for public API
                response = requests.get(NVD_API_BASE, params=params, headers=headers, timeout=10)
            
            if response.status_code != 200:
                logger.error(f"NVD API error: {response.status_code}")
                return []
            
            data = response.json()
            vulnerabilities = []
            
            if 'vulnerabilities' in data:
                for vuln in data['vulnerabilities']:
                    cve = vuln.get('cve', {})
                    
                    # Extract CVE information
                    cve_id = cve.get('id', 'Unknown')
                    
                    # Get description
                    descriptions = cve.get('descriptions', [])
                    description = descriptions[0].get('value', '') if descriptions else ''
                    
                    # Get CVSS score
                    metrics = cve.get('metrics', {})
                    cvss_score = 0.0
                    cvss_vector = ''
                    
                    # Try CVSS v3.1 first, then v3.0, then v2.0
                    for version in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
                        if version in metrics and metrics[version]:
                            cvss_data = metrics[version][0].get('cvssData', {})
                            cvss_score = cvss_data.get('baseScore', 0.0)
                            cvss_vector = cvss_data.get('vectorString', '')
                            break
                    
                    # Get published date
                    published = cve.get('published', '')
                    
                    # Get references
                    references = []
                    for ref in cve.get('references', [])[:3]:  # Limit to 3 references
                        references.append(ref.get('url', ''))
                    
                    vuln_info = {
                        'cve_id': cve_id,
                        'description': description,
                        'cvss_score': cvss_score,
                        'cvss_vector': cvss_vector,
                        'severity': get_severity_label(cvss_score),
                        'published': published,
                        'references': references
                    }
                    
                    vulnerabilities.append(vuln_info)
            
            # Cache the results
            self.cache[cache_key] = {
                'timestamp': datetime.now().isoformat(),
                'data': vulnerabilities
            }
            self._save_cache()
            
            logger.info(f"Found {len(vulnerabilities)} CVEs for {keyword}")
            return vulnerabilities
        
        except Exception as e:
            logger.error(f"CVE search failed for {keyword}: {str(e)}")
            return []
    
    def check_service_vulnerabilities(self, service: Dict) -> List[Dict]:
        """
        Check for vulnerabilities in a detected service
        Returns list of matching CVEs
        """
        service_name = service.get('service', '')
        product = service.get('product', '')
        version = service.get('version', '')
        
        if not service_name:
            return []
        
        # Build search query
        search_terms = []
        
        if product and version:
            search_terms.append(f"{product} {version}")
        elif product:
            search_terms.append(product)
        else:
            search_terms.append(service_name)
        
        all_vulns = []
        
        for term in search_terms:
            vulns = self.search_cve_nvd(term, max_results=5)
            
            for vuln in vulns:
                vuln['affected_service'] = {
                    'port': service.get('port'),
                    'service': service_name,
                    'product': product,
                    'version': version
                }
                all_vulns.append(vuln)
        
        self.vulnerabilities.extend(all_vulns)
        return all_vulns
    
    def check_multiple_services(self, services: List[Dict]) -> List[Dict]:
        """
        Check vulnerabilities for multiple services
        Returns consolidated list of vulnerabilities
        """
        logger.info(f"Checking vulnerabilities for {len(services)} services")
        
        all_vulnerabilities = []
        
        for service in services:
            vulns = self.check_service_vulnerabilities(service)
            all_vulnerabilities.extend(vulns)
            
            # Rate limiting - wait between requests
            if not NVD_API_KEY:
                time.sleep(0.6)  # Public API: max 5 requests per 30 seconds
        
        # Sort by CVSS score (highest first)
        all_vulnerabilities.sort(key=lambda x: x.get('cvss_score', 0), reverse=True)
        
        return all_vulnerabilities
    
    def get_vulnerability_summary(self) -> Dict:
        """Get summary statistics of found vulnerabilities"""
        if not self.vulnerabilities:
            return {
                'total': 0,
                'critical': 0,
                'high': 0,
                'medium': 0,
                'low': 0
            }
        
        summary = {
            'total': len(self.vulnerabilities),
            'critical': len([v for v in self.vulnerabilities if v['severity'] == 'CRITICAL']),
            'high': len([v for v in self.vulnerabilities if v['severity'] == 'HIGH']),
            'medium': len([v for v in self.vulnerabilities if v['severity'] == 'MEDIUM']),
            'low': len([v for v in self.vulnerabilities if v['severity'] == 'LOW'])
        }
        
        return summary
    
    def get_recommendations(self, vulnerability: Dict) -> List[str]:
        """
        Generate remediation recommendations for a vulnerability
        """
        recommendations = []
        
        severity = vulnerability.get('severity', 'UNKNOWN')
        service = vulnerability.get('affected_service', {})
        
        # General recommendations based on severity
        if severity == 'CRITICAL':
            recommendations.append("⚠️ URGENT: This is a critical vulnerability. Immediate action required.")
            recommendations.append("Consider taking the affected service offline until patched.")
        elif severity == 'HIGH':
            recommendations.append("⚠️ HIGH PRIORITY: Address this vulnerability as soon as possible.")
        
        # Service-specific recommendations
        service_name = service.get('service', '').lower()
        
        if 'ssh' in service_name:
            recommendations.append("Update SSH to the latest version")
            recommendations.append("Disable password authentication, use key-based auth only")
            recommendations.append("Change default SSH port if possible")
        elif 'http' in service_name or 'apache' in service_name or 'nginx' in service_name:
            recommendations.append("Update web server to the latest stable version")
            recommendations.append("Review and harden web server configuration")
            recommendations.append("Implement Web Application Firewall (WAF)")
        elif 'ftp' in service_name:
            recommendations.append("Consider replacing FTP with SFTP or FTPS")
            recommendations.append("Disable anonymous FTP access")
        elif 'mysql' in service_name or 'postgresql' in service_name:
            recommendations.append("Update database to the latest version")
            recommendations.append("Ensure database is not exposed to the internet")
            recommendations.append("Use strong authentication and encryption")
        
        # General recommendations
        recommendations.append("Apply security patches and updates")
        recommendations.append("Review service configuration for security best practices")
        recommendations.append("Monitor logs for suspicious activity")
        
        return recommendations
