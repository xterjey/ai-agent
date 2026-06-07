#!/usr/bin/env python3
"""
Web Asset Intelligence Agent
Passively inventories web applications, APIs, technology stacks, certificates,
and ownership for authorised domains.
No exploitation, no active scanning beyond safe HTTP requests.
"""

import json
import sys
import re
import ssl
import socket
from datetime import datetime
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Set, Optional, Any, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import whois
import dns.resolver
import dns.exception

# -----------------------------------------------------------------------------
# Helper functions
# -----------------------------------------------------------------------------

def normalize_url(url: str) -> str:
    """Ensure URL has scheme and ends without slash."""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url.rstrip('/')

def get_domain_from_url(url: str) -> str:
    """Extract domain name from URL."""
    parsed = urlparse(url)
    return parsed.netloc or parsed.path

def safe_request(url: str, timeout: int = 10) -> Optional[requests.Response]:
    """Make a safe GET request with timeout and user-agent."""
    headers = {
        'User-Agent': 'WebAssetIntelligence/1.0 (+https://example.com/bot)'
    }
    try:
        resp = requests.get(url, timeout=timeout, headers=headers, allow_redirects=True)
        return resp
    except Exception:
        return None

def get_certificate_info(hostname: str, port: int = 443) -> Dict[str, Any]:
    """Retrieve SSL certificate details from the host."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
        return {
            'subject': dict(x[0] for x in cert.get('subject', [])),
            'issuer': dict(x[0] for x in cert.get('issuer', [])),
            'expiry': cert.get('notAfter', ''),
            'san': cert.get('subjectAltName', [])
        }
    except Exception:
        return {}

def get_whois_org(domain: str) -> Optional[str]:
    """Retrieve organization name from WHOIS."""
    try:
        w = whois.whois(domain)
        return w.org or w.registrant or None
    except Exception:
        return None

def get_txt_owner(domain: str) -> Optional[str]:
    """Check TXT records for owner metadata (e.g., 'owner=...')."""
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for txt in answers:
            txt_str = str(txt).lower()
            if 'owner' in txt_str:
                # Extract value after 'owner='
                match = re.search(r'owner[=:]\s*([^;]+)', txt_str)
                if match:
                    return match.group(1).strip()
    except Exception:
        pass
    return None

def detect_technology(response: requests.Response, url: str) -> List[str]:
    """
    Identify technologies from headers, cookies, HTML meta, and URL patterns.
    Returns list of unique tech names.
    """
    tech = set()
    headers = response.headers
    server = headers.get('Server', '')
    x_powered = headers.get('X-Powered-By', '')
    content_type = headers.get('Content-Type', '')

    # Web servers
    if 'nginx' in server.lower():
        tech.add('nginx')
    elif 'apache' in server.lower():
        tech.add('Apache')
    elif 'iis' in server.lower():
        tech.add('IIS')
    elif 'cloudflare' in server.lower():
        tech.add('Cloudflare')
    elif 'gws' in server.lower() or 'Google' in server:
        tech.add('Google Web Server')
    elif 'sffe' in server.lower():
        tech.add('Google Front End')

    # Frameworks
    if 'express' in x_powered.lower():
        tech.add('Express.js')
    elif 'php' in x_powered.lower():
        tech.add('PHP')
    elif 'asp.net' in x_powered.lower() or 'asp.net' in server.lower():
        tech.add('ASP.NET')
    if 'rails' in x_powered.lower() or 'ruby' in server.lower():
        tech.add('Ruby on Rails')
    if 'django' in x_powered.lower():
        tech.add('Django')

    # Cookies
    cookies = response.cookies
    for cookie in cookies:
        cookie_name_lower = cookie.name.lower()
        if cookie_name_lower in ('laravel_session', 'laravel_sso'):
            tech.add('Laravel')
        elif cookie_name_lower == 'jsessionid':
            tech.add('Java/JSP')
        elif cookie_name_lower.startswith('wp-'):
            tech.add('WordPress')
        elif 'drupal' in cookie_name_lower:
            tech.add('Drupal')
        elif 'phpbb' in cookie_name_lower:
            tech.add('phpBB')
        elif cookie_name_lower.startswith('_ga') or '_gid' in cookie_name_lower:
            tech.add('Google Analytics')
        elif '_gat_' in cookie_name_lower:
            tech.add('Google Analytics')

    # HTML meta
    if response.text:
        text_lower = response.text.lower()
        if re.search(r'<meta name="generator" content="WordPress', text_lower):
            tech.add('WordPress')
        if re.search(r'<meta name="generator" content="Drupal', text_lower):
            tech.add('Drupal')
        if re.search(r'<meta name="generator" content="Joomla', text_lower):
            tech.add('Joomla')
        
        # JavaScript framework detection
        if 'react' in text_lower or 'data-react' in text_lower:
            tech.add('React')
        if 'angular' in text_lower:
            tech.add('Angular')
        if 'vue' in text_lower and 'vuejs' in text_lower:
            tech.add('Vue.js')
        if 'jquery' in text_lower:
            tech.add('jQuery')
        if 'next.js' in text_lower or 'nextjs' in text_lower:
            tech.add('Next.js')
        if '__nuxt' in text_lower:
            tech.add('Nuxt.js')
        if 'gatsby' in text_lower:
            tech.add('Gatsby')
        
        # Google-specific detection
        if 'google' in text_lower:
            # Check for Google APIs
            if 'gapi' in text_lower or 'googleapis.com' in text_lower:
                tech.add('Google APIs')
            if 'firebase' in text_lower:
                tech.add('Firebase')
            if 'recaptcha' in text_lower:
                tech.add('reCAPTCHA')
        
        # CSS frameworks
        if 'bootstrap' in text_lower:
            tech.add('Bootstrap')
        if 'tailwind' in text_lower:
            tech.add('Tailwind CSS')
        if 'materialize' in text_lower:
            tech.add('Materialize')
        if 'bulma' in text_lower:
            tech.add('Bulma')

    # CDN detection via headers
    if 'cf-ray' in headers:
        tech.add('Cloudflare CDN')
    if 'x-amz-cf-id' in headers:
        tech.add('AWS CloudFront')
    if 'x-akamai-request-id' in headers:
        tech.add('Akamai')
    
    # Google-specific headers
    if any(k.lower().startswith('x-google') or k.lower().startswith('x-goog') for k in headers.keys()):
        tech.add('Google Cloud')
    if 'x-page-speed' in headers:
        tech.add('Google PageSpeed')
    if 'x-tt-trace-tag' in headers:
        tech.add('Tencent CDN')
    if 'x-cdn' in headers:
        tech.add('CDN (generic)')

    # Security headers (not tech but useful context)
    if headers.get('Strict-Transport-Security'):
        tech.add('HSTS')
    if headers.get('Content-Security-Policy'):
        tech.add('CSP')

    return list(tech)

def extract_api_endpoints(response: requests.Response, base_url: str) -> Set[str]:
    """
    Extract potential API endpoints from HTML links, script sources, and patterns.
    Returns absolute URLs.
    """
    endpoints = set()
    if not response.text:
        return endpoints

    # Common API patterns in href/src
    patterns = [
        r'href=["\'](/api[^"\']*)',
        r'href=["\'](/v\d+[^"\']*)',
        r'href=["\'](/graphql[^"\']*)',
        r'href=["\'](/swagger[^"\']*)',
        r'href=["\'](/openapi[^"\']*)',
        r'src=["\'](/api[^"\']*)',
        r'action=["\'](/api[^"\']*)'
    ]
    for pattern in patterns:
        matches = re.findall(pattern, response.text, re.I)
        for match in matches:
            full_url = urljoin(base_url, match)
            endpoints.add(full_url)

    # Also check for JSON endpoints in script variables (basic)
    json_patterns = [
        r'endpoint["\']?\s*:\s*["\']([^"\']+)',
        r'apiUrl["\']?\s*:\s*["\']([^"\']+)'
    ]
    for pattern in json_patterns:
        matches = re.findall(pattern, response.text, re.I)
        for match in matches:
            full_url = urljoin(base_url, match)
            endpoints.add(full_url)

    return endpoints

def classify_application(url: str, response: Optional[requests.Response], tech: List[str]) -> Tuple[str, int]:
    """
    Determine application type (Marketing, Corporate, Authentication, etc.)
    and criticality tier (1=mission, 2=business, 3=operational, 4=informational).
    """
    url_lower = url.lower()
    classification = 'Informational'
    tier = 4

    keywords = {
        'login': ('Authentication', 1),
        'signin': ('Authentication', 1),
        'auth': ('Authentication', 1),
        'admin': ('Administrative', 1),
        'dashboard': ('Internal', 2),
        'portal': ('Customer-facing', 2),
        'api': ('API', 2),
        'graphql': ('API', 2),
        'swagger': ('API', 2),
        'docs': ('Documentation', 3),
        'marketing': ('Marketing', 3),
        'corporate': ('Corporate', 3),
        'blog': ('Marketing', 4),
        'status': ('Operational', 3)
    }

    for keyword, (cls, t) in keywords.items():
        if keyword in url_lower:
            classification = cls
            tier = t
            break

    # If response exists and title or meta gives more info
    if response and response.text:
        if '<title>' in response.text:
            title_match = re.search(r'<title>(.*?)</title>', response.text, re.I)
            if title_match:
                title = title_match.group(1).lower()
                for keyword, (cls, t) in keywords.items():
                    if keyword in title:
                        classification = cls
                        tier = t
                        break

    return classification, tier

def get_subdomains_from_crt(domain: str) -> Set[str]:
    """Retrieve subdomains from certificate transparency logs."""
    subdomains = set()
    url = "https://crt.sh/json"
    params = {"q": domain, "excluded": "expired", "deduplicate": "true"}
    try:
        resp = requests.get(url, params=params, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            for cert in data:
                name_value = cert.get('name_value', '')
                for name in name_value.split('\n'):
                    name = name.strip().lower()
                    if name.startswith('*.'):
                        name = name[2:]
                    if name.endswith(domain):
                        subdomains.add(name)
    except Exception:
        pass
    return subdomains

def extract_external_dependencies(response: requests.Response, base_domain: str) -> Set[str]:
    """
    Find third-party domains from script, link, img src attributes.
    """
    dependencies = set()
    if not response.text:
        return dependencies
    # Extract src/href attributes
    pattern = r'(?:src|href)=["\'](https?://[^"\']+)'
    matches = re.findall(pattern, response.text, re.I)
    for match in matches:
        parsed = urlparse(match)
        hostname = parsed.netloc
        if hostname and hostname != base_domain and not hostname.endswith('.' + base_domain):
            dependencies.add(hostname)
    return dependencies

# -----------------------------------------------------------------------------
# Main Web Asset Intelligence Agent
# -----------------------------------------------------------------------------

class WebAssetIntelligenceAgent:
    """
    Builds an inventory of web assets for an authorised organisation.
    Input: list of domains or URLs.
    """

    def __init__(self, target_domains: List[str], org_name: str = None):
        self.target_domains = [normalize_url(d) for d in target_domains]
        self.org_name = org_name or "Unknown Organization"
        self.applications = []      # list of dicts
        self.apis = []              # list of endpoint dicts
        self.owners = []            # list of owner dicts
        self.technology_stack = set()
        self.providers = set()
        self.dependencies = set()
        self.critical_assets = []
        self.risk_indicators = []

    def analyze_domain(self, domain_url: str) -> Dict[str, Any]:
        """Analyze a single domain/URL."""
        url = normalize_url(domain_url)
        domain = get_domain_from_url(url)
        print(f"[*] Analyzing {url}")

        # 1. HTTP request
        response = safe_request(url)
        if not response:
            # Try HTTP if HTTPS fails
            url_http = url.replace('https://', 'http://')
            response = safe_request(url_http)
            if not response:
                print(f"  [!] Failed to connect to {url}")
                return None

        final_url = response.url
        status = response.status_code
        tech_stack = detect_technology(response, final_url)
        self.technology_stack.update(tech_stack)

        # 2. Certificate info
        cert_info = get_certificate_info(domain)
        cert_expiry = cert_info.get('expiry', '')
        issuer = cert_info.get('issuer', {}).get('organizationName', '')

        # 3. Ownership (WHOIS + TXT)
        whois_org = get_whois_org(domain)
        txt_owner = get_txt_owner(domain)
        owner_name = whois_org or txt_owner or self.org_name
        owner_entry = {'name': owner_name, 'source': 'whois' if whois_org else 'txt' if txt_owner else 'default'}
        if owner_entry not in self.owners:
            self.owners.append(owner_entry)

        # 4. API endpoints from HTML
        api_endpoints = extract_api_endpoints(response, final_url)
        for endpoint in api_endpoints:
            self.apis.append({
                'endpoint': endpoint,
                'method': 'GET',  # assumption, could be refined
                'associated_application': final_url,
                'source': 'html_extraction'
            })

        # 5. External dependencies
        deps = extract_external_dependencies(response, domain)
        self.dependencies.update(deps)

        # 6. Classification & criticality
        classification, tier = classify_application(final_url, response, tech_stack)

        # 7. Providers detection (CDN, hosting from ASN or headers)
        providers_found = set()
        if 'Cloudflare' in tech_stack:
            providers_found.add('Cloudflare')
        if 'AWS CloudFront' in tech_stack:
            providers_found.add('AWS CloudFront')
        if 'Akamai' in tech_stack:
            providers_found.add('Akamai')
        # Simple hosting guess from response headers
        server = response.headers.get('Server', '')
        if 'amazon' in server.lower():
            providers_found.add('AWS')
        elif 'google' in server.lower():
            providers_found.add('Google')
        elif 'microsoft' in server.lower():
            providers_found.add('Microsoft')
        self.providers.update(providers_found)

        # 8. Lifecycle (legacy detection)
        lifecycle = 'Active'
        legacy_indicators = ['php/5', 'asp.net/2', 'iis/6', 'nginx/0.7', 'apache/2.2']
        for tech in tech_stack:
            tech_lower = tech.lower()
            for legacy in legacy_indicators:
                if legacy in tech_lower:
                    lifecycle = 'Legacy'
                    break

        # 9. Build application record
        app_record = {
            'name': domain,
            'url': final_url,
            'classification': classification,
            'tier': f'Tier {tier}',
            'lifecycle': lifecycle,
            'owner': owner_name,
            'technology_stack': tech_stack,
            'providers': list(providers_found),
            'certificate': {
                'issuer': issuer,
                'expiry': cert_expiry,
                'subject': cert_info.get('subject', {}).get('commonName', '')
            },
            'status_code': status
        }
        self.applications.append(app_record)

        # Track critical assets
        if tier <= 2:
            self.critical_assets.append(app_record)

        # 10. Risk indicators
        self.assess_risks_for_app(app_record, response, cert_info)

        return app_record

    def assess_risks_for_app(self, app: Dict, response: requests.Response, cert_info: Dict):
        """Generate risk findings per application."""
        # Expired certificate
        expiry_str = cert_info.get('expiry', '')
        if expiry_str:
            try:
                expiry_date = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
                if expiry_date < datetime.now():
                    self.risk_indicators.append({
                        'severity': 'High',
                        'description': f'Expired certificate for {app["url"]}',
                        'evidence': f'Certificate expired on {expiry_str}',
                        'recommended_action': 'Renew certificate immediately.'
                    })
            except:
                pass

        # Missing HTTPS (if URL is http)
        if app['url'].startswith('http://'):
            self.risk_indicators.append({
                'severity': 'High',
                'description': f'Application uses plain HTTP: {app["url"]}',
                'evidence': 'No HTTPS redirect detected',
                'recommended_action': 'Enable HTTPS and redirect all traffic to HTTPS.'
            })

        # Legacy technology
        if app['lifecycle'] == 'Legacy':
            self.risk_indicators.append({
                'severity': 'Medium',
                'description': f'Legacy technology detected on {app["url"]}',
                'evidence': f'Technologies: {app["technology_stack"]}',
                'recommended_action': 'Upgrade or replace legacy components.'
            })

        # Missing owner (if owner is default org name)
        if app['owner'] == self.org_name:
            self.risk_indicators.append({
                'severity': 'Low',
                'description': f'Orphaned or unowned application: {app["url"]}',
                'evidence': 'No specific owner found in WHOIS or TXT records.',
                'recommended_action': 'Assign a business and technical owner.'
            })

    def discover_subdomains(self) -> Set[str]:
        """Use crt.sh to find subdomains for each target domain."""
        all_subs = set()
        for url in self.target_domains:
            domain = get_domain_from_url(url)
            subs = get_subdomains_from_crt(domain)
            # Add full URLs
            for sub in subs:
                all_subs.add(f'https://{sub}')
        return all_subs

    def run(self) -> Dict[str, Any]:
        """Run full discovery on target domains and discovered subdomains."""
        print(f"[*] Web Asset Intelligence for {self.org_name}")
        print("[+] Enumerating subdomains from certificate logs...")
        all_targets = set(self.target_domains)
        all_targets.update(self.discover_subdomains())
        print(f"[+] Total web assets to analyze: {len(all_targets)}")

        # Analyze each with concurrency
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(self.analyze_domain, target): target for target in all_targets}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    print(f"  [!] Error analyzing {futures[future]}: {e}")

        # Deduplicate collected data
        unique_apps = []
        seen_urls = set()
        for app in self.applications:
            if app['url'] not in seen_urls:
                unique_apps.append(app)
                seen_urls.add(app['url'])
        self.applications = unique_apps

        unique_apis = []
        seen_endpoints = set()
        for api in self.apis:
            if api['endpoint'] not in seen_endpoints:
                unique_apis.append(api)
                seen_endpoints.add(api['endpoint'])
        self.apis = unique_apis

        # Prepare final output
        executive_summary = (
            f"Web Asset Intelligence for {self.org_name}. "
            f"Discovered {len(self.applications)} web applications, {len(self.apis)} API endpoints. "
            f"Technologies: {', '.join(list(self.technology_stack)[:5])}. "
            f"Risk indicators: {len(self.risk_indicators)}."
        )

        return {
            "applications": self.applications,
            "apis": self.apis,
            "owners": self.owners,
            "technology_stack": list(self.technology_stack),
            "providers": list(self.providers),
            "dependencies": list(self.dependencies),
            "critical_assets": self.critical_assets,
            "risk_indicators": self.risk_indicators,
            "executive_summary": executive_summary
        }

# -----------------------------------------------------------------------------
# Command-line entry point
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Web Asset Intelligence Agent")
    parser.add_argument("domains", nargs="+", help="Domain names or URLs to analyze")
    parser.add_argument("--org", help="Organization name (default: from WHOIS)")
    args = parser.parse_args()

    agent = WebAssetIntelligenceAgent(args.domains, args.org)
    try:
        result = agent.run()
        print("\n" + "="*80)
        print("WEB ASSET INTELLIGENCE REPORT (JSON)")
        print("="*80)
        print(json.dumps(result, indent=2, default=str))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)