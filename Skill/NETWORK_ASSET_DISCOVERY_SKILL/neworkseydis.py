#!/usr/bin/env python3
"""
Network Asset Discovery Agent
Passively inventories authorised network assets: IPs, ASNs, CIDRs, hosts, services,
providers, cloud footprint, and risk indicators. Uses RDAP, DNS, reverse DNS,
and optional Shodan API for enriched service data.
"""

import json
import sys
import re
import ipaddress
import socket
from typing import Dict, List, Set, Optional, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

# Required libraries: pip install requests ipwhois dnspython
import requests
import ipwhois
import dns.resolver
import dns.exception

# -----------------------------------------------------------------------------
# Helper functions
# -----------------------------------------------------------------------------

def is_private_ip(ip_str: str) -> bool:
    """Check if IP address is private (RFC 1918, loopback, link-local, etc.)."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except ValueError:
        return False

def normalize_ip(ip_str: str) -> str:
    """Return normalized IP string (no compression change, just strip)."""
    return ip_str.strip()

def get_rdap_asn_info(asn: str) -> Dict[str, Any]:
    """
    Fetch ASN information from RDAP (via ipwhois library).
    Returns dict with asn_name, description, country, and prefixes (CIDRs).
    """
    try:
        obj = ipwhois.IPWhois(asn)  # ipwhois accepts ASN string like 'AS15169'
        results = obj.lookup_rdap(asn_methods=['whois', 'dns', 'http'])
        asn_name = results.get('asn_description', '')
        description = results.get('description', '')
        country = results.get('asn_country_code', '')
        # Prefixes are in 'network' -> 'cidr' or list of prefixes in 'prefixes'?
        prefixes = []
        # ipwhois returns 'network' dict with 'cidr' for the primary prefix.
        # For multiple prefixes, we need to query the ASN via bulk whois? Simpler:
        # Use ipwhois's get_asn_cidrs() method.
        try:
            cidrs = obj.get_asn_cidrs(asn)
            prefixes = [cidr['cidr'] for cidr in cidrs]
        except Exception:
            # fallback: try to get from results
            if 'network' in results and 'cidr' in results['network']:
                prefixes = [results['network']['cidr']]
        return {
            'asn': asn,
            'asn_name': asn_name,
            'description': description,
            'country': country,
            'cidrs': prefixes
        }
    except Exception as e:
        return {'asn': asn, 'error': str(e), 'cidrs': []}

def reverse_dns(ip: str) -> Optional[str]:
    """Perform PTR lookup, return hostname or None."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return None

def forward_dns(hostname: str) -> List[str]:
    """Resolve hostname to A/AAAA records."""
    ips = []
    for qtype in ['A', 'AAAA']:
        try:
            answers = dns.resolver.resolve(hostname, qtype)
            ips.extend([str(r) for r in answers])
        except dns.exception.DNSException:
            continue
    return ips

def guess_service_from_hostname(hostname: str) -> List[str]:
    """Infer likely services from hostname patterns."""
    services = []
    hn = hostname.lower()
    if re.search(r'mail|smtp|imap|pop', hn):
        services.append('mail')
    if re.search(r'dns|ns\d', hn):
        services.append('dns')
    if re.search(r'web|www|http|https', hn):
        services.append('web')
    if re.search(r'api|rest', hn):
        services.append('api')
    if re.search(r'db|mysql|postgres|redis', hn):
        services.append('database')
    if re.search(r'vpn|openvpn|pptp|ipsec', hn):
        services.append('vpn')
    if re.search(r'monitor|grafana|prometheus', hn):
        services.append('monitoring')
    if re.search(r'storage|backup|nas', hn):
        services.append('storage')
    if not services:
        services.append('unknown')
    return services

def identify_provider_from_asn(asn_name: str, asn_num: str) -> str:
    """Map ASN description to known cloud/hosting provider."""
    asn_name_lower = (asn_name or '').lower()
    asn_str = str(asn_num).lower()
    if 'amazon' in asn_name_lower or 'amazon' in asn_str:
        return 'AWS'
    if 'google' in asn_name_lower:
        return 'Google Cloud'
    if 'microsoft' in asn_name_lower:
        return 'Azure'
    if 'cloudflare' in asn_name_lower:
        return 'Cloudflare'
    if 'digitalocean' in asn_name_lower:
        return 'DigitalOcean'
    if 'akamai' in asn_name_lower:
        return 'Akamai'
    if 'fastly' in asn_name_lower:
        return 'Fastly'
    if 'linode' in asn_name_lower:
        return 'Linode'
    if 'ovh' in asn_name_lower:
        return 'OVH'
    return 'Unknown / Other'

def is_cdn_provider(provider: str) -> bool:
    """Return True if provider is primarily a CDN."""
    cdns = {'Cloudflare', 'Akamai', 'Fastly', 'Amazon CloudFront', 'Google Cloud CDN', 'Azure CDN'}
    return provider in cdns

def get_geolocation(ip: str) -> Dict[str, str]:
    """
    Get country and region for an IP using ipinfo.io (free, no key).
    Returns dict with 'country', 'region', 'city'.
    """
    try:
        resp = requests.get(f'https://ipinfo.io/{ip}/json', timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            return {
                'country': data.get('country', ''),
                'region': data.get('region', ''),
                'city': data.get('city', '')
            }
    except Exception:
        pass
    return {'country': '', 'region': '', 'city': ''}

# -----------------------------------------------------------------------------
# Main Network Asset Discovery Agent
# -----------------------------------------------------------------------------

class NetworkAssetDiscoveryAgent:
    """
    Builds a passive inventory of network assets for an authorised organisation.
    Input can be an organisation name, list of ASNs, CIDR ranges, or IP addresses.
    """

    def __init__(self, organization: str = None, asns: List[str] = None,
                 cidrs: List[str] = None, ips: List[str] = None,
                 shodan_api_key: str = None):
        self.organization = organization or "Unknown Organization"
        self.asns_input = asns or []
        self.cidrs_input = cidrs or []
        self.ips_input = ips or []
        self.shodan_api_key = shodan_api_key

        # Data stores
        self.asn_details = {}          # asn -> {name, desc, country, cidrs}
        self.cidr_ranges = set()       # all CIDRs from ASNs + user input
        self.ip_addresses = set()      # all unique IPs
        self.hosts = []                # list of dicts {ip, hostname, services, classification}
        self.services = []             # list of dicts {ip, port? no port scanning, service_type, source}
        self.providers = {'hosting': set(), 'cdn': set(), 'dns': set(), 'mail': set()}
        self.cloud_providers = set()
        self.cdn_providers = set()
        self.geographic_distribution = []
        self.critical_assets = []
        self.dependencies = []
        self.risk_indicators = []

        # Internal maps
        self.ip_to_hostname = {}       # ip -> primary hostname
        self.ip_to_asn = {}            # ip -> asn number
        self.ip_to_provider = {}       # ip -> provider name
        self.ip_to_geo = {}            # ip -> geo dict

    def expand_cidrs(self) -> None:
        """
        Expand CIDR ranges to individual IPs (only for small prefixes to avoid overload).
        Only expands /24 or smaller (<=256 IPs). Larger CIDRs are stored as ranges
        but not enumerated.
        """
        all_cidrs = set(self.cidrs_input)
        for asn, details in self.asn_details.items():
            all_cidrs.update(details.get('cidrs', []))
        self.cidr_ranges = all_cidrs

        for cidr_str in self.cidr_ranges:
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                # Only expand small prefixes (<= /24)
                if net.prefixlen >= 24 and net.num_addresses <= 256:
                    for ip in net.hosts():
                        self.ip_addresses.add(str(ip))
                else:
                    # For large CIDRs, we cannot enumerate; we'll rely on user-provided IPs or reverse DNS discovery
                    pass
            except ValueError:
                continue

        # Add user-provided IPs
        for ip in self.ips_input:
            self.ip_addresses.add(normalize_ip(ip))

    def fetch_asn_details(self) -> None:
        """For each ASN, fetch RDAP info and store CIDRs."""
        for asn in self.asns_input:
            # Ensure ASN format with 'AS' prefix
            asn_str = asn if asn.upper().startswith('AS') else f'AS{asn}'
            details = get_rdap_asn_info(asn_str)
            self.asn_details[asn_str] = details

    def resolve_hostnames(self) -> None:
        """Perform reverse DNS for all IPs in the inventory."""
        def process_ip(ip):
            hostname = reverse_dns(ip)
            if hostname:
                self.ip_to_hostname[ip] = hostname
                # Also forward resolve hostname to get additional IPs
                extra_ips = forward_dns(hostname)
                for extra_ip in extra_ips:
                    if extra_ip not in self.ip_addresses:
                        self.ip_addresses.add(extra_ip)
                        # Recursively resolve that new IP? Not now to avoid loops.
            return ip, hostname

        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(process_ip, ip): ip for ip in list(self.ip_addresses)}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    pass

    def enrich_ip_metadata(self) -> None:
        """
        For each IP, determine ASN, provider, geolocation.
        Uses ipwhois (RDAP) for ASN and provider mapping.
        """
        for ip in self.ip_addresses:
            try:
                whois = ipwhois.IPWhois(ip)
                results = whois.lookup_rdap()
                asn = results.get('asn', '')
                asn_name = results.get('asn_description', '')
                provider = identify_provider_from_asn(asn_name, asn)
                self.ip_to_asn[ip] = asn
                self.ip_to_provider[ip] = provider
                self.providers['hosting'].add(provider)
                # Cloud detection
                if provider in {'AWS', 'Google Cloud', 'Azure', 'DigitalOcean'}:
                    self.cloud_providers.add(provider)
                if is_cdn_provider(provider):
                    self.cdn_providers.add(provider)
                # Geolocation
                geo = get_geolocation(ip)
                self.ip_to_geo[ip] = geo
                self.geographic_distribution.append({
                    'ip': ip,
                    'country': geo.get('country'),
                    'region': geo.get('region'),
                    'city': geo.get('city'),
                    'provider': provider
                })
            except Exception:
                continue

    def infer_services(self) -> None:
        """
        Build service inventory from DNS records (MX, NS, SRV) and hostname patterns.
        No active port scanning.
        """
        # For each IP with a hostname, guess services from hostname
        for ip, hostname in self.ip_to_hostname.items():
            services = guess_service_from_hostname(hostname)
            for svc in services:
                self.services.append({
                    'ip': ip,
                    'hostname': hostname,
                    'service_type': svc,
                    'source': 'hostname_pattern'
                })
            # Additional DNS-based inference
            try:
                # Check MX record domain
                mx_domain = '.'.join(hostname.split('.')[-2:])  # crude domain extraction
                mx_records = []
                try:
                    answers = dns.resolver.resolve(mx_domain, 'MX')
                    mx_records = [str(r.exchange) for r in answers]
                except:
                    pass
                if mx_records:
                    self.services.append({
                        'ip': ip,
                        'hostname': hostname,
                        'service_type': 'mail',
                        'source': 'mx_record'
                    })
                    self.providers['mail'].add('mail_server')
            except:
                pass

        # If Shodan key provided, fetch service banners (no port scan, just API lookup)
        if self.shodan_api_key:
            try:
                import shodan
                api = shodan.Shodan(self.shodan_api_key)
                for ip in self.ip_addresses:
                    try:
                        host_info = api.host(ip)
                        for service in host_info.get('data', []):
                            port = service.get('port')
                            product = service.get('product')
                            service_name = service.get('_shodan', {}).get('service', 'unknown')
                            self.services.append({
                                'ip': ip,
                                'port': port,
                                'service_type': product or service_name,
                                'source': 'shodan'
                            })
                    except shodan.APIError:
                        continue
            except ImportError:
                pass  # shodan library not installed

    def classify_assets(self) -> None:
        """
        Identify critical assets: DNS servers, mail servers, core applications.
        """
        critical_services = {'dns', 'mail', 'identity', 'vpn', 'monitoring'}
        for svc in self.services:
            if svc['service_type'] in critical_services:
                asset = {
                    'ip': svc['ip'],
                    'hostname': svc.get('hostname', ''),
                    'service': svc['service_type'],
                    'tier': 'Tier 1' if svc['service_type'] in ('dns', 'identity') else 'Tier 2'
                }
                if asset not in self.critical_assets:
                    self.critical_assets.append(asset)

        # Also add any IP without hostname but with important service detected via Shodan
        # (already captured above)

    def analyze_exposure(self) -> None:
        """
        Identify internet-facing assets (all IPs not private) and generate dependencies.
        """
        internet_facing = [ip for ip in self.ip_addresses if not is_private_ip(ip)]
        self.dependencies.append({
            'type': 'internet_exposure',
            'count': len(internet_facing),
            'assets': internet_facing[:20]  # limit for readability
        })

        # Provider concentration as dependency
        provider_counts = {}
        for prov in self.providers['hosting']:
            if prov != 'Unknown / Other':
                provider_counts[prov] = provider_counts.get(prov, 0) + 1
        self.dependencies.append({
            'type': 'provider_concentration',
            'providers': provider_counts
        })

    def assess_risks(self) -> None:
        """
        Generate risk indicators based on asset inventory.
        """
        risks = []

        # High: critical assets without apparent redundancy (simple heuristic: only one IP per service type)
        service_ips = {}
        for svc in self.services:
            stype = svc['service_type']
            ip = svc['ip']
            if stype not in service_ips:
                service_ips[stype] = set()
            service_ips[stype].add(ip)

        for svc_type, ips in service_ips.items():
            if len(ips) == 1 and svc_type in ('dns', 'mail', 'identity'):
                risks.append({
                    'severity': 'High',
                    'description': f'Critical service {svc_type} has single IP ({list(ips)[0]}) - potential SPOF',
                    'evidence': f'Only one IP address found for {svc_type}',
                    'recommended_action': 'Implement redundancy for this critical service.'
                })

        # Medium: excessive provider concentration
        if len(self.providers['hosting']) == 1 and 'Unknown' not in self.providers['hosting']:
            single_provider = list(self.providers['hosting'])[0]
            risks.append({
                'severity': 'Medium',
                'description': f'All assets hosted by a single provider ({single_provider})',
                'evidence': f'{single_provider} hosts {len(self.ip_addresses)} IPs',
                'recommended_action': 'Consider multi-cloud or multi-provider strategy to reduce dependency.'
            })

        # Low: missing geolocation diversity
        countries = {geo.get('country') for geo in self.geographic_distribution if geo.get('country')}
        if len(countries) <= 1:
            risks.append({
                'severity': 'Low',
                'description': 'Low geographic diversity',
                'evidence': f'Assets located in {countries if countries else "unknown"} only',
                'recommended_action': 'Review if regional redundancy is required.'
            })

        self.risk_indicators = risks

    def build_output(self) -> Dict[str, Any]:
        """
        Assemble final JSON following the required output schema.
        """
        # Deduplicate and sort
        unique_asns = list(self.asn_details.keys())
        unique_cidrs = list(self.cidr_ranges)
        unique_ips = list(self.ip_addresses)
        unique_hosts = []
        seen_hosts = set()
        for ip, hostname in self.ip_to_hostname.items():
            if hostname not in seen_hosts:
                unique_hosts.append({'ip': ip, 'hostname': hostname})
                seen_hosts.add(hostname)

        # Services deduplication
        unique_services = []
        seen_services = set()
        for svc in self.services:
            key = (svc['ip'], svc['service_type'])
            if key not in seen_services:
                unique_services.append(svc)
                seen_services.add(key)

        # Providers as dict of lists
        providers_out = {
            'hosting': list(self.providers['hosting']),
            'cdn': list(self.cdn_providers),
            'dns': list(self.providers['dns']),
            'mail': list(self.providers['mail'])
        }

        executive_summary = (
            f"Network Asset Discovery for {self.organization}. "
            f"Identified {len(unique_asns)} ASNs, {len(unique_cidrs)} CIDR ranges, "
            f"{len(unique_ips)} IP addresses, {len(unique_hosts)} hosts, "
            f"{len(unique_services)} service instances. "
            f"Cloud providers: {list(self.cloud_providers)}. "
            f"Risk indicators: {len(self.risk_indicators)}."
        )

        return {
            "organization": self.organization,
            "asn": unique_asns,
            "cidr_ranges": unique_cidrs,
            "ip_addresses": unique_ips,
            "hosts": unique_hosts,
            "services": unique_services,
            "providers": providers_out,
            "cloud_providers": list(self.cloud_providers),
            "cdn_providers": list(self.cdn_providers),
            "geographic_distribution": self.geographic_distribution,
            "critical_assets": self.critical_assets,
            "dependencies": self.dependencies,
            "risk_indicators": self.risk_indicators,
            "executive_summary": executive_summary
        }

    def run(self) -> Dict[str, Any]:
        """Execute all discovery steps."""
        print(f"[*] Starting Network Asset Discovery for {self.organization}")
        if self.asns_input:
            print("[+] Fetching ASN details from RDAP...")
            self.fetch_asn_details()
        print("[+] Expanding CIDR ranges and IPs...")
        self.expand_cidrs()
        print(f"[+] Discovered {len(self.ip_addresses)} unique IP addresses.")
        print("[+] Resolving hostnames (reverse DNS)...")
        self.resolve_hostnames()
        print("[+] Enriching IP metadata (ASN, provider, geolocation)...")
        self.enrich_ip_metadata()
        print("[+] Inferring services from hostnames and DNS...")
        self.infer_services()
        print("[+] Classifying critical assets...")
        self.classify_assets()
        print("[+] Analyzing exposure and dependencies...")
        self.analyze_exposure()
        print("[+] Assessing risks...")
        self.assess_risks()
        print("[✓] Discovery complete.")
        return self.build_output()


# -----------------------------------------------------------------------------
# Command-line entry point
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Network Asset Discovery Agent")
    parser.add_argument("--org", help="Organization name")
    parser.add_argument("--asns", nargs="+", help="ASN numbers (e.g., 15169 16509)")
    parser.add_argument("--cidrs", nargs="+", help="CIDR ranges (e.g., 192.0.2.0/24)")
    parser.add_argument("--ips", nargs="+", help="Individual IP addresses")
    parser.add_argument("--shodan-key", help="Shodan API key for service enrichment")
    args = parser.parse_args()

    if not (args.asns or args.cidrs or args.ips):
        print("Error: Must provide at least one of --asns, --cidrs, or --ips")
        sys.exit(1)

    agent = NetworkAssetDiscoveryAgent(
        organization=args.org or "User Provided Scope",
        asns=args.asns,
        cidrs=args.cidrs,
        ips=args.ips,
        shodan_api_key=args.shodan_key
    )
    try:
        result = agent.run()
        print("\n" + "="*80)
        print("NETWORK ASSET INVENTORY (JSON)")
        print("="*80)
        print(json.dumps(result, indent=2, default=str))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)