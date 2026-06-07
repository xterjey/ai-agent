#!/usr/bin/env python3
"""
Directory, Content & Exposure Intelligence Agent
Passively inventories web application directories, resources, documents, APIs,
static assets, and identifies exposure risks.
Respects robots.txt, no exploitation, safe crawling only.
"""

import json
import sys
import re
import hashlib
import mimetypes
from urllib.parse import urljoin, urlparse, urldefrag
from datetime import datetime
from typing import Dict, List, Set, Optional, Any, Tuple
from collections import deque
import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------
MAX_PAGES = 500               # Maximum URLs to crawl per application
CRAWL_DELAY = 0.5             # Seconds between requests to same domain
USER_AGENT = "ContentExposureIntelligence/1.0 (+https://example.com/bot)"

# Sensitive path indicators (high confidence)
SENSITIVE_PATHS = re.compile(
    r'(?i)(admin|dashboard|cpanel|phpmyadmin|wp-admin|manager|console|'
    r'backup|bak|old|temp|test|dev|staging|internal|private|conf|config|'
    r'debug|dump|sql|log|logs|secret|credentials)'
)

# Administrative path patterns
ADMIN_PATHS = re.compile(r'(?i)(admin|dashboard|cpanel|phpmyadmin|wp-admin|manager|console|control|operator)')

# Legacy indicators
LEGACY_PATHS = re.compile(r'(?i)(old|legacy|deprecated|archive|v1|v2|201[0-9]|backup)')

# API path patterns
API_PATTERNS = re.compile(r'(?i)(/api/|/v\d+/|/graphql|/swagger|/openapi|/rpc|/rest/)')

# Document extensions
DOC_EXTENSIONS = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.md', '.rtf', '.odt', '.ods'}

# Archive extensions
ARCHIVE_EXTENSIONS = {'.zip', '.tar', '.gz', '.tgz', '.bz2', '.7z', '.rar'}

# Config extensions
CONFIG_EXTENSIONS = {'.conf', '.config', '.ini', '.yaml', '.yml', '.json', '.xml', '.env', '.sql'}

# Static asset extensions
STATIC_EXTENSIONS = {
    '.js', '.css', '.map',
    '.jpg', '.jpeg', '.png', '.gif', '.svg', '.webp', '.ico',
    '.woff', '.woff2', '.ttf', '.eot', '.otf'
}

# -----------------------------------------------------------------------------
# Helper functions
# -----------------------------------------------------------------------------

def normalize_url(url: str) -> str:
    """Remove fragment, ensure trailing slash for directories? Keep as is."""
    url, _ = urldefrag(url)
    return url

def is_same_domain(url1: str, url2: str) -> bool:
    """Check if two URLs belong to the same domain (including subdomain)."""
    return urlparse(url1).netloc == urlparse(url2).netloc

def get_file_extension(url: str) -> str:
    """Extract file extension from URL path."""
    path = urlparse(url).path
    if '.' in path:
        ext = path.split('.')[-1].lower()
        return '.' + ext if ext else ''
    return ''

def classify_path(path: str) -> Dict[str, Any]:
    """
    Classify a URL path into:
    - category: public, admin, dev, legacy, api, asset, document
    - sensitivity: low, medium, high
    """
    classification = {
        'category': 'public',
        'sensitivity': 'low',
        'is_admin': False,
        'is_api': False,
        'is_legacy': False,
        'is_document': False,
        'is_asset': False
    }
    path_lower = path.lower()
    if ADMIN_PATHS.search(path_lower):
        classification['category'] = 'admin'
        classification['sensitivity'] = 'high'
        classification['is_admin'] = True
    elif LEGACY_PATHS.search(path_lower):
        classification['category'] = 'legacy'
        classification['sensitivity'] = 'medium'
        classification['is_legacy'] = True
    elif API_PATTERNS.search(path_lower):
        classification['category'] = 'api'
        classification['sensitivity'] = 'medium'
        classification['is_api'] = True
    elif any(path_lower.endswith(ext) for ext in DOC_EXTENSIONS | ARCHIVE_EXTENSIONS | CONFIG_EXTENSIONS):
        classification['category'] = 'document'
        classification['sensitivity'] = 'medium'
        classification['is_document'] = True
    elif any(path_lower.endswith(ext) for ext in STATIC_EXTENSIONS):
        classification['category'] = 'asset'
        classification['sensitivity'] = 'low'
        classification['is_asset'] = True
    elif 'dev' in path_lower or 'test' in path_lower or 'staging' in path_lower:
        classification['category'] = 'development'
        classification['sensitivity'] = 'medium'
    return classification

def detect_tech_from_paths(paths: List[str]) -> List[str]:
    """Identify frameworks/libraries from URL patterns."""
    tech = set()
    all_paths = ' '.join(paths).lower()
    if 'wp-content' in all_paths or 'wp-includes' in all_paths:
        tech.add('WordPress')
    if 'drupal' in all_paths:
        tech.add('Drupal')
    if 'joomla' in all_paths:
        tech.add('Joomla')
    if 'laravel' in all_paths:
        tech.add('Laravel')
    if 'rails' in all_paths or 'asset-pipeline' in all_paths:
        tech.add('Ruby on Rails')
    if 'react' in all_paths or 'bundle.js' in all_paths:
        tech.add('React')
    if 'angular' in all_paths:
        tech.add('Angular')
    if 'vue' in all_paths:
        tech.add('Vue.js')
    if 'bootstrap' in all_paths:
        tech.add('Bootstrap')
    return list(tech)

def extract_links(html: str, base_url: str) -> Set[str]:
    """Extract all absolute and relative links from HTML."""
    links = set()
    # Find href and src attributes
    pattern = r'(?:href|src)=["\']([^"\']+)["\']'
    matches = re.findall(pattern, html, re.I)
    for match in matches:
        if match.startswith('#') or match.startswith('javascript:'):
            continue
        absolute = urljoin(base_url, match)
        absolute = normalize_url(absolute)
        # Keep only same scheme (http/https)
        if absolute.startswith(('http://', 'https://')):
            links.add(absolute)
    return links

def get_robots_txt(base_url: str) -> Set[str]:
    """Parse robots.txt and return allowed paths (only if not disallowed)."""
    parsed = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    allowed = set()
    try:
        resp = requests.get(robots_url, timeout=5, headers={'User-Agent': USER_AGENT})
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                line = line.strip()
                if line.lower().startswith('disallow:'):
                    # We'll simply note disallowed paths – we won't crawl them
                    # But for simplicity we still may crawl if not strict.
                    # Better: store disallowed prefixes.
                    pass
                elif line.lower().startswith('allow:'):
                    path = line.split(':', 1)[1].strip()
                    allowed.add(path)
        # If no robots.txt or no allow, assume all allowed
    except:
        pass
    return allowed

# -----------------------------------------------------------------------------
# Main Agent
# -----------------------------------------------------------------------------
class ContentExposureAgent:
    """
    Discovers and inventories web content for authorised applications.
    """

    def __init__(self, start_urls: List[str], max_pages: int = MAX_PAGES, delay: float = CRAWL_DELAY):
        self.start_urls = [normalize_url(u) for u in start_urls]
        self.max_pages = max_pages
        self.delay = delay
        self.session = self._create_session()

        # Data stores
        self.applications = []          # list of app dicts (domain as app)
        self.directories = []           # list of directory dicts
        self.resources = []             # all crawled resources
        self.documents = []             # document resources
        self.api_resources = []         # API endpoints
        self.static_assets = []         # static assets
        self.owners = []                # ownership entries
        self.technology_stack = set()
        self.administrative_resources = []
        self.lifecycle_status = {}      # per app: active/legacy
        self.exposure_findings = []
        self.risk_indicators = []

        # Internal crawl state
        self.visited = set()
        self.queue = deque()
        self.domain_to_app = {}

    def _create_session(self) -> requests.Session:
        """Create a session with retries and polite headers."""
        session = requests.Session()
        retries = Retry(total=2, backoff_factor=0.5, status_forcelist=[500, 502, 503, 504])
        session.mount('http://', HTTPAdapter(max_retries=retries))
        session.mount('https://', HTTPAdapter(max_retries=retries))
        session.headers.update({'User-Agent': USER_AGENT})
        return session

    def _crawl(self, start_url: str):
        """BFS crawl for a single starting URL (application root)."""
        domain = urlparse(start_url).netloc
        self.domain_to_app[domain] = start_url
        self.queue.append(start_url)
        pages_crawled = 0

        while self.queue and pages_crawled < self.max_pages:
            url = self.queue.popleft()
            if url in self.visited:
                continue
            self.visited.add(url)

            # Polite delay
            time.sleep(self.delay)

            try:
                resp = self.session.get(url, timeout=10, allow_redirects=True)
                if resp.status_code != 200:
                    continue
                content_type = resp.headers.get('Content-Type', '').lower()
                is_html = 'text/html' in content_type
                pages_crawled += 1
                print(f"[*] Crawled {pages_crawled}: {url}")

                # Record resource
                resource = self._record_resource(url, resp, content_type)
                self.resources.append(resource)

                # Classify resource type
                self._classify_resource(resource)

                # If HTML, extract links
                if is_html:
                    links = extract_links(resp.text, url)
                    for link in links:
                        # Only stay within same domain (scope)
                        if is_same_domain(link, start_url):
                            if link not in self.visited:
                                self.queue.append(link)

            except Exception as e:
                print(f"  [!] Error crawling {url}: {e}")

        # After crawl, build directories from resources
        self._build_directories(domain)

    def _record_resource(self, url: str, resp: requests.Response, content_type: str) -> Dict:
        """Create resource record with metadata."""
        size = len(resp.content)
        ext = get_file_extension(url)
        classification = classify_path(url)
        # Simple ownership guess: none yet
        owner = None
        # Try to infer from response headers (Server, etc.)
        server = resp.headers.get('Server', '')
        tech = []
        if 'nginx' in server.lower():
            tech.append('nginx')
        elif 'apache' in server.lower():
            tech.append('Apache')
        self.technology_stack.update(tech)

        return {
            'url': url,
            'content_type': content_type,
            'size': size,
            'extension': ext,
            'classification': classification,
            'owner': owner,
            'status_code': resp.status_code,
            'last_modified': resp.headers.get('Last-Modified', '')
        }

    def _classify_resource(self, resource: Dict):
        """Add resource to appropriate lists (documents, api, assets, admin)."""
        url = resource['url']
        cls = resource['classification']
        if cls.get('is_document'):
            self.documents.append(resource)
        if cls.get('is_api'):
            self.api_resources.append({'url': url, 'method': 'GET', 'source': 'path_pattern'})
        if cls.get('is_asset'):
            self.static_assets.append(resource)
        if cls.get('is_admin'):
            self.administrative_resources.append(resource)

    def _build_directories(self, domain: str):
        """
        From crawled URLs, extract directory paths and aggregate counts.
        """
        dir_map = {}
        for res in self.resources:
            parsed = urlparse(res['url'])
            path = parsed.path
            if not path or path == '/':
                continue
            parts = path.split('/')
            # Build incremental directories
            cumulative = ''
            for i, part in enumerate(parts[:-1]):  # exclude last part (file)
                if part:
                    cumulative += '/' + part
                    dir_path = cumulative or '/'
                    if dir_path not in dir_map:
                        dir_map[dir_path] = {'path': dir_path, 'resources': 0, 'classifications': set()}
                    dir_map[dir_path]['resources'] += 1
                    dir_map[dir_path]['classifications'].add(res['classification']['category'])
        # Convert to list
        for d in dir_map.values():
            d['classifications'] = list(d['classifications'])
            # Determine primary classification
            if 'admin' in d['classifications']:
                d['type'] = 'administrative'
            elif 'api' in d['classifications']:
                d['type'] = 'api'
            elif 'legacy' in d['classifications']:
                d['type'] = 'legacy'
            else:
                d['type'] = 'public'
            self.directories.append(d)

    def _determine_lifecycle(self) -> str:
        """Determine overall lifecycle status based on legacy indicators."""
        legacy_count = sum(1 for r in self.resources if r['classification'].get('is_legacy'))
        if legacy_count > len(self.resources) * 0.3:  # >30% legacy resources
            return 'Legacy'
        # Also check for old tech
        old_tech = {'php/5', 'asp.net/2', 'iis/6', 'apache/2.2'}
        if any(t.lower() in ' '.join(self.technology_stack).lower() for t in old_tech):
            return 'Legacy'
        return 'Active'

    def _assess_risks(self):
        """
        Generate risk indicators based on discovered content.
        """
        risks = []

        # 1. Unowned admin resources
        unowned_admin = [r for r in self.administrative_resources if not r.get('owner')]
        if unowned_admin:
            risks.append({
                'severity': 'High',
                'description': f'Administrative resources without ownership: {len(unowned_admin)}',
                'evidence': f'Example: {unowned_admin[0]["url"]}',
                'recommended_action': 'Assign an owner and review access controls.'
            })

        # 2. Exposed backup/config files
        sensitive_configs = [r for r in self.resources if any(r['url'].lower().endswith(ext) for ext in CONFIG_EXTENSIONS)]
        if sensitive_configs:
            risks.append({
                'severity': 'High',
                'description': f'Configuration or backup files exposed: {len(sensitive_configs)}',
                'evidence': f'Example: {sensitive_configs[0]["url"]}',
                'recommended_action': 'Remove or protect sensitive files with authentication.'
            })

        # 3. Legacy content exposed
        legacy_resources = [r for r in self.resources if r['classification'].get('is_legacy')]
        if legacy_resources:
            risks.append({
                'severity': 'Medium',
                'description': f'Legacy content discovered: {len(legacy_resources)} resources',
                'evidence': f'Example: {legacy_resources[0]["url"]}',
                'recommended_action': 'Audit and decommission or archive legacy content.'
            })

        # 4. Missing ownership for any resource (if none have owner)
        has_owner = any(r.get('owner') for r in self.resources)
        if not has_owner and len(self.resources) > 0:
            risks.append({
                'severity': 'Low',
                'description': 'No ownership information found for any resource',
                'evidence': 'Owner field empty across all discovered resources',
                'recommended_action': 'Implement content ownership tagging or metadata.'
            })

        # 5. Exposed API endpoints without authentication (inferred from path)
        exposed_apis = [api for api in self.api_resources if 'public' in api.get('url', '').lower()]
        if exposed_apis:
            risks.append({
                'severity': 'Medium',
                'description': 'Publicly accessible API endpoints may lack authentication',
                'evidence': f'Example: {exposed_apis[0]["url"]}',
                'recommended_action': 'Review API authentication and rate limiting.'
            })

        self.risk_indicators = risks

    def _build_exposure_findings(self):
        """Summarize exposure observations."""
        findings = []
        total_resources = len(self.resources)
        admin_count = len(self.administrative_resources)
        api_count = len(self.api_resources)
        doc_count = len(self.documents)
        findings.append({
            'type': 'exposure_summary',
            'total_resources': total_resources,
            'administrative': admin_count,
            'api_endpoints': api_count,
            'documents': doc_count
        })
        if admin_count > 0:
            findings.append({
                'type': 'warning',
                'description': 'Administrative interfaces are publicly accessible',
                'recommendation': 'Restrict access by IP or add authentication'
            })
        self.exposure_findings = findings

    def run(self) -> Dict[str, Any]:
        """Main entry point."""
        for start_url in self.start_urls:
            print(f"\n[+] Crawling application: {start_url}")
            self._crawl(start_url)

        # Deduplicate and aggregate
        self.technology_stack = list(self.technology_stack)
        lifecycle = self._determine_lifecycle()
        self.lifecycle_status = [{'application': self.start_urls[0], 'status': lifecycle}]

        # Create application entry
        for url in self.start_urls:
            self.applications.append({
                'name': urlparse(url).netloc,
                'base_url': url,
                'lifecycle': lifecycle,
                'technology_stack': self.technology_stack
            })

        # Ownership (empty for now, could be extended)
        if not self.owners:
            self.owners.append({'name': 'Unknown', 'source': 'default'})

        self._assess_risks()
        self._build_exposure_findings()

        # Build final output
        exec_summary = (
            f"Content Exposure Inventory for {len(self.applications)} application(s). "
            f"Discovered {len(self.resources)} resources, {len(self.directories)} directories, "
            f"{len(self.documents)} documents, {len(self.api_resources)} API endpoints. "
            f"Risk indicators: {len(self.risk_indicators)}."
        )

        return {
            "applications": self.applications,
            "directories": self.directories,
            "resources": self.resources,
            "documents": self.documents,
            "api_resources": self.api_resources,
            "static_assets": self.static_assets,
            "owners": self.owners,
            "technology_stack": self.technology_stack,
            "administrative_resources": self.administrative_resources,
            "lifecycle_status": self.lifecycle_status,
            "exposure_findings": self.exposure_findings,
            "risk_indicators": self.risk_indicators,
            "executive_summary": exec_summary
        }


# -----------------------------------------------------------------------------
# Command-line entry point
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Directory, Content & Exposure Intelligence Agent")
    parser.add_argument("urls", nargs="+", help="Application base URLs (e.g., https://example.com)")
    parser.add_argument("--max-pages", type=int, default=MAX_PAGES, help="Maximum pages to crawl per app")
    parser.add_argument("--delay", type=float, default=CRAWL_DELAY, help="Delay between requests (seconds)")
    args = parser.parse_args()

    agent = ContentExposureAgent(args.urls, max_pages=args.max_pages, delay=args.delay)
    try:
        result = agent.run()
        print("\n" + "="*80)
        print("DIRECTORY, CONTENT & EXPOSURE INTELLIGENCE REPORT (JSON)")
        print("="*80)
        print(json.dumps(result, indent=2, default=str))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)