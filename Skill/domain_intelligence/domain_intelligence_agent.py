#!/usr/bin/env python3
"""
Domain Intelligence Agent - Passive collector and analyst for authorised domains.
Collects WHOIS, DNS, subdomains, certificates, ASN, and provider information.
Outputs structured JSON profile with risk indicators.
"""

import json
import socket
import sys
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple, Any

# External libraries (install with: pip install python-whois dnspython ipwhois requests)
import whois
import dns.resolver
import dns.exception
import ipwhois
import requests

# -----------------------------------------------------------------------------
# Helper functions
# -----------------------------------------------------------------------------

def normalize_domain(domain: str) -> str:
    """Normalise domain name to lowercase and remove trailing dots."""
    return domain.strip().rstrip('.').lower()

def is_valid_domain(domain: str) -> bool:
    """Basic domain validation (does not resolve, only format)."""
    pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
    return bool(re.match(pattern, domain))

def safe_dns_query(record_type: str, domain: str, nameserver: Optional[str] = None) -> List[str]:
    """
    Perform DNS query safely, return list of answer strings or empty list on failure.
    """
    resolver = dns.resolver.Resolver()
    if nameserver:
        resolver.nameservers = [nameserver]
    try:
        answers = resolver.resolve(domain, record_type)
        return [str(rdata) for rdata in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.LifetimeTimeout,
            dns.exception.DNSException):
        return []

def get_certificate_subdomains(domain: str) -> Set[str]:
    """
    Query crt.sh for certificates matching the domain. Returns set of unique subdomains
    (including the root domain) found in Common Name and Subject Alternative Names.
    """
    subdomains = set()
    url = "https://crt.sh/json"
    params = {"q": domain, "excluded": "expired", "deduplicate": "true"}
    try:
        resp = requests.get(url, params=params, timeout=15)
        if resp.status_code != 200:
            return subdomains
        data = resp.json()
        for cert in data:
            # Parse name_value (commonName or SAN)
            name_value = cert.get('name_value', '')
            if name_value:
                # crt.sh often has multiple entries separated by newlines
                for name in name_value.split('\n'):
                    name = name.strip().lower()
                    if name and (name == domain or name.endswith('.' + domain)):
                        # Remove wildcard prefix if present
                        if name.startswith('*.'):
                            name = name[2:]
                        subdomains.add(name)
    except Exception:
        pass
    return subdomains

def get_certificates(domain: str) -> List[Dict[str, Any]]:
    """
    Retrieve certificate details from crt.sh, return list of dicts with
    common_name, san, issuer, expiration, added_date.
    """
    certs = []
    url = "https://crt.sh/json"
    params = {"q": domain, "deduplicate": "true"}
    try:
        resp = requests.get(url, params=params, timeout=15)
        if resp.status_code != 200:
            return certs
        data = resp.json()
        for cert in data:
            common_name = cert.get('common_name', '').strip().lower()
            if common_name.startswith('*.'):
                common_name = common_name[2:]
            name_value = cert.get('name_value', '')
            sans = []
            if name_value:
                for name in name_value.split('\n'):
                    name = name.strip().lower()
                    if name.startswith('*.'):
                        name = name[2:]
                    if name and name not in sans:
                        sans.append(name)
            issuer = cert.get('issuer_name', '')
            not_after = cert.get('not_after', '')
            added = cert.get('entry_timestamp', '')
            certs.append({
                'common_name': common_name,
                'san_entries': sans,
                'issuer': issuer,
                'expiration': not_after,
                'added_date': added
            })
    except Exception:
        pass
    return certs

def get_whois_info(domain: str) -> Dict[str, Any]:
    """Query WHOIS information for the domain."""
    info = {}
    try:
        w = whois.whois(domain)
        info['registrar'] = w.registrar
        info['organization'] = w.org
        info['registration_date'] = str(w.creation_date[0]) if isinstance(w.creation_date, list) else str(w.creation_date)
        info['expiration_date'] = str(w.expiration_date[0]) if isinstance(w.expiration_date, list) else str(w.expiration_date)
        info['updated_date'] = str(w.updated_date[0]) if isinstance(w.updated_date, list) else str(w.updated_date)
        info['abuse_contact'] = w.abuse_contact if hasattr(w, 'abuse_contact') else None
        info['status'] = w.status
    except Exception:
        pass
    return info

def get_asn_info(ip: str) -> Dict[str, Any]:
    """Query ASN information for a given IP address using ipwhois."""
    try:
        obj = ipwhois.IPWhois(ip)
        results = obj.lookup_rdap(asn_methods=['whois', 'dns', 'http'])
        asn = results.get('asn')
        asn_name = results.get('asn_description', '')
        asn_cidr = results.get('network', {}).get('cidr', '')
        return {
            'asn': asn,
            'asn_name': asn_name,
            'asn_cidr': asn_cidr,
            'ip': ip
        }
    except Exception:
        return {}

def identify_provider_from_asn(asn_name: str, asn: str) -> str:
    """Map ASN description to known cloud/hosting provider."""
    asn_name_lower = (asn_name or '').lower()
    asn_str = str(asn or '')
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
    if 'linode' in asn_name_lower:
        return 'Linode'
    if 'ovh' in asn_name_lower:
        return 'OVH'
    return 'Unknown / Other'

def identify_dns_provider(ns_servers: List[str]) -> str:
    """Guess DNS provider from nameserver names."""
    for ns in ns_servers:
        ns_lower = ns.lower()
        if 'cloudflare' in ns_lower:
            return 'Cloudflare DNS'
        if 'awsdns' in ns_lower or 'amazon' in ns_lower:
            return 'Route53'
        if 'google' in ns_lower:
            return 'Google Cloud DNS'
        if 'azure' in ns_lower:
            return 'Azure DNS'
        if 'ns1.com' in ns_lower:
            return 'NS1'
        if 'dnsimple' in ns_lower:
            return 'DNSimple'
    return 'Unknown'

def identify_mail_provider(mx_records: List[str]) -> str:
    """Guess email provider from MX records."""
    for mx in mx_records:
        mx_lower = mx.lower()
        if 'google' in mx_lower or 'googlemail' in mx_lower:
            return 'Google Workspace'
        if 'outlook' in mx_lower or 'microsoft' in mx_lower or 'office365' in mx_lower:
            return 'Microsoft 365'
        if 'amazon' in mx_lower or 'aws' in mx_lower:
            return 'Amazon SES'
        if 'sendgrid' in mx_lower:
            return 'SendGrid'
        if 'mailgun' in mx_lower:
            return 'Mailgun'
    return 'Unknown'

def parse_email_security(txt_records: List[str]) -> Dict[str, Any]:
    """
    Parse TXT records to extract SPF, DKIM, DMARC policies.
    """
    spf = None
    dkim = []
    dmarc = None
    for record in txt_records:
        record_lower = record.lower()
        if 'v=spf1' in record_lower:
            spf = record
        if 'v=dkim1' in record_lower:
            dkim.append(record)
        if 'v=dmarc1' in record_lower:
            dmarc = record
    # DMARC is usually published at _dmarc.<domain>
    return {'spf': spf, 'dkim': dkim, 'dmarc': dmarc}

# -----------------------------------------------------------------------------
# Main Domain Intelligence Agent
# -----------------------------------------------------------------------------

class DomainIntelligenceAgent:
    """
    Collects, normalizes, correlates, and reports intelligence for an authorised domain.
    """

    def __init__(self, root_domain: str):
        self.root_domain = normalize_domain(root_domain)
        if not is_valid_domain(self.root_domain):
            raise ValueError(f"Invalid domain format: {root_domain}")

        # Data stores
        self.whois = {}
        self.dns_records = {}
        self.nameservers = []
        self.subdomains = set()
        self.resolved_subdomains = set()
        self.ip_addresses = set()
        self.asn_mapping = {}          # ip -> asn info
        self.cidr_ranges = set()
        self.certificates = []
        self.providers = {'hosting': [], 'dns': None, 'mail': None}
        self.cloud_services = set()
        self.email_security = {}
        self.historical_assets = {'subdomains': [], 'certificates': []}
        self.risk_indicators = []

    def collect_whois(self) -> None:
        """Gather WHOIS intelligence."""
        info = get_whois_info(self.root_domain)
        self.whois = info

    def collect_dns(self) -> None:
        """Collect all relevant DNS records (A, AAAA, MX, TXT, NS, SOA, CNAME, SRV)."""
        record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'CNAME', 'SRV']
        for rtype in record_types:
            answers = safe_dns_query(rtype, self.root_domain)
            if answers:
                self.dns_records[rtype] = answers

        # Extra: explicitly collect SPF/DKIM/DMARC from TXT (already covered)
        txt_records = self.dns_records.get('TXT', [])
        self.email_security = parse_email_security(txt_records)

        # Nameservers from NS records
        self.nameservers = self.dns_records.get('NS', [])

    def collect_subdomains_and_certs(self) -> None:
        """Passive subdomain discovery via certificate transparency logs."""
        cert_subdomains = get_certificate_subdomains(self.root_domain)
        self.subdomains.update(cert_subdomains)

        # Also include the root domain itself if not already present
        if self.root_domain not in self.subdomains:
            self.subdomains.add(self.root_domain)

        # Obtain full certificate details
        self.certificates = get_certificates(self.root_domain)

        # Historical assets: store all subdomains found (no limit)
        self.historical_assets['subdomains'] = list(self.subdomains)

        # Historical certificates: each cert has added_date
        for cert in self.certificates:
            hist_cert = {
                'common_name': cert.get('common_name'),
                'san_entries': cert.get('san_entries'),
                'issuer': cert.get('issuer'),
                'expiration': cert.get('expiration'),
                'first_seen': cert.get('added_date')
            }
            self.historical_assets['certificates'].append(hist_cert)

    def resolve_subdomains(self) -> None:
        """
        Resolve subdomains to IP addresses (A and AAAA records).
        Populates resolved_subdomains, ip_addresses, and builds asn_mapping.
        """
        for sub in self.subdomains:
            ips = set()
            for qtype in ['A', 'AAAA']:
                answers = safe_dns_query(qtype, sub)
                for ans in answers:
                    ips.add(ans)
                    self.ip_addresses.add(ans)
            if ips:
                self.resolved_subdomains.add(sub)
                # Correlate subdomain -> IPs will be stored in dns_records for each sub?
                # We'll keep separate attribute for full resolution later.
                # For now, store resolution in a temporary dict for correlation.
                # We'll extend dns_records structure with per-subdomain records? Simpler: create
                # a separate dict subdomain_ips.
                if not hasattr(self, 'subdomain_ips'):
                    self.subdomain_ips = {}
                self.subdomain_ips[sub] = list(ips)

    def collect_asn_info(self) -> None:
        """For each unique IP, retrieve ASN and CIDR information."""
        for ip in self.ip_addresses:
            if ip not in self.asn_mapping:
                asn_info = get_asn_info(ip)
                if asn_info:
                    self.asn_mapping[ip] = asn_info
                    cidr = asn_info.get('asn_cidr')
                    if cidr:
                        self.cidr_ranges.add(cidr)

    def analyze_providers(self) -> None:
        """Determine hosting, DNS, and mail providers from collected data."""
        # Hosting providers from ASN names
        hosting_providers = set()
        for ip, info in self.asn_mapping.items():
            provider = identify_provider_from_asn(info.get('asn_name', ''), info.get('asn', ''))
            if provider != 'Unknown / Other':
                hosting_providers.add(provider)
        self.providers['hosting'] = list(hosting_providers)

        # DNS provider from nameservers (convert to list for consistency)
        if self.nameservers:
            dns_provider = identify_dns_provider(self.nameservers)
            self.providers['dns'] = [dns_provider] if dns_provider != 'Unknown' else []

        # Mail provider from MX records (convert to list for consistency)
        mx_list = self.dns_records.get('MX', [])
        if mx_list:
            mail_provider = identify_mail_provider(mx_list)
            self.providers['mail'] = [mail_provider] if mail_provider != 'Unknown' else []
        else:
            self.providers['mail'] = []

        # Cloud footprint: all providers that are cloud platforms
        cloud_platforms = {'AWS', 'Google Cloud', 'Azure', 'Cloudflare', 'DigitalOcean', 'Akamai'}
        for prov in hosting_providers:
            if prov in cloud_platforms:
                self.cloud_services.add(prov)
        # Check dns provider (now a list)
        for dns_p in self.providers.get('dns', []):
            if dns_p in cloud_platforms:
                self.cloud_services.add(dns_p)
        self.cloud_services = list(self.cloud_services)

    def assess_risks(self) -> None:
        """
        Generate risk indicators based on collected data.
        High priority: expired certs, dangling DNS (partial), misconfigured email.
        Medium priority: missing DMARC/SPF, legacy infrastructure.
        Low priority: informational.
        """
        risks = []

        # 1. Certificate expiration
        now = datetime.now(timezone.utc)
        for cert in self.certificates:
            expiry_str = cert.get('expiration', '')
            if expiry_str:
                try:
                    # Handle date formats: 'YYYY-MM-DDTHH:MM:SS' or 'YYYY-MM-DD'
                    if 'T' in expiry_str:
                        expiry_date = datetime.fromisoformat(expiry_str.replace('Z', '+00:00'))
                    else:
                        expiry_date = datetime.strptime(expiry_str, '%Y-%m-%d')
                        expiry_date = expiry_date.replace(tzinfo=timezone.utc)
                    if expiry_date < now:
                        risks.append({
                            'severity': 'High',
                            'description': f"Expired certificate for {cert.get('common_name')}",
                            'evidence': f"Expired on {expiry_str}",
                            'recommended_action': 'Renew or replace the certificate immediately.'
                        })
                except Exception:
                    pass

        # 2. Email security posture
        email = self.email_security
        if not email.get('spf'):
            risks.append({
                'severity': 'Medium',
                'description': 'Missing SPF record',
                'evidence': 'No v=spf1 TXT record found.',
                'recommended_action': 'Publish an SPF record to define authorised sending sources.'
            })
        if not email.get('dmarc'):
            risks.append({
                'severity': 'Medium',
                'description': 'Missing DMARC policy',
                'evidence': 'No _dmarc TXT record published.',
                'recommended_action': 'Implement DMARC to protect against domain spoofing.'
            })
        # Additional: check SPF -softfail etc? Not critical for basic assessment.

        # 3. Dangling DNS (CNAME pointing to non-existent domain) – partial implementation
        # For simplicity, check first few CNAME records of resolved subdomains
        if hasattr(self, 'subdomain_ips'):
            for sub, ips in self.subdomain_ips.items():
                # For each subdomain, try to get CNAME (if any)
                cname_ans = safe_dns_query('CNAME', sub)
                for cname in cname_ans:
                    cname_target = cname.rstrip('.')
                    try:
                        # If target does not resolve to any A/AAAA, flag as dangling
                        target_ips = safe_dns_query('A', cname_target) + safe_dns_query('AAAA', cname_target)
                        if not target_ips:
                            risks.append({
                                'severity': 'High',
                                'description': f'Potential dangling CNAME: {sub} -> {cname_target}',
                                'evidence': f'{cname_target} does not resolve to an IP address.',
                                'recommended_action': 'Remove or update the CNAME record pointing to a non-existent host.'
                            })
                    except Exception:
                        pass

        # 4. Informational: registration expiration risk
        exp_date_str = self.whois.get('expiration_date')
        if exp_date_str:
            try:
                exp_date = datetime.strptime(exp_date_str.split(' ')[0], '%Y-%m-%d')
                exp_date = exp_date.replace(tzinfo=timezone.utc)
                days_left = (exp_date - now).days
                if days_left < 30 and days_left >= 0:
                    risks.append({
                        'severity': 'Medium',
                        'description': 'Domain expiration approaching',
                        'evidence': f'Expires on {exp_date_str} ({days_left} days left)',
                        'recommended_action': 'Renew domain registration to avoid service interruption.'
                    })
            except Exception:
                pass

        self.risk_indicators = risks

    def build_correlation(self) -> Dict[str, Any]:
        """
        Assemble final output matching the required schema.
        """
        # Build ASN list (unique)
        asn_list = list({info['asn'] for info in self.asn_mapping.values() if info.get('asn')})

        # Build CIDR ranges list
        cidr_list = list(self.cidr_ranges)

        # Build subdomains list (all discovered)
        subdomains_list = list(self.subdomains)

        # Build IP addresses list
        ip_list = list(self.ip_addresses)

        # DNS records already a dict
        dns_records_final = self.dns_records

        # Certificates list (simplify for output)
        certs_out = []
        for c in self.certificates:
            certs_out.append({
                'common_name': c.get('common_name'),
                'san_entries': c.get('san_entries'),
                'issuer': c.get('issuer'),
                'expiration': c.get('expiration')
            })

        # Historical assets (deduplicate subdomains and certificates)
        historical_out = {
            'subdomains': list(set(self.historical_assets['subdomains'])),
            'certificates': self.historical_assets['certificates']
        }

        # Executive summary
        exec_summary = (
            f"Domain Intelligence Profile for {self.root_domain}. "
            f"Discovered {len(subdomains_list)} subdomains, {len(ip_list)} IP addresses, "
            f"{len(certs_out)} certificates. ASNs: {asn_list}. Providers: {self.providers}. "
            f"Risk indicators: {len(self.risk_indicators)}."
        )

        # Final schema
        return {
            "root_domain": self.root_domain,
            "organization": self.whois.get('organization', ''),
            "registrar": self.whois.get('registrar', ''),
            "registration_date": self.whois.get('registration_date', ''),
            "expiration_date": self.whois.get('expiration_date', ''),
            "asn": asn_list,
            "cidr_ranges": cidr_list,
            "subdomains": subdomains_list,
            "resolved_subdomains": list(self.resolved_subdomains),
            "ip_addresses": ip_list,
            "dns_records": dns_records_final,
            "certificates": certs_out,
            "nameservers": self.nameservers,
            "providers": self.providers,
            "cloud_services": self.cloud_services,
            "email_security": self.email_security,
            "historical_assets": historical_out,
            "risk_indicators": self.risk_indicators,
            "executive_summary": exec_summary
        }

    def run(self) -> Dict[str, Any]:
        """Execute all intelligence gathering steps in logical order."""
        print(f"[*] Starting Domain Intelligence for {self.root_domain}")
        self.collect_whois()
        print("[+] WHOIS collected")
        self.collect_dns()
        print("[+] DNS records collected")
        self.collect_subdomains_and_certs()
        print("[+] Subdomains & certificates (via crt.sh)")
        self.resolve_subdomains()
        print("[+] Subdomains resolved to IPs")
        self.collect_asn_info()
        print("[+] ASN information retrieved")
        self.analyze_providers()
        print("[+] Provider & cloud footprint analyzed")
        self.assess_risks()
        print("[+] Risk indicators generated")
        return self.build_correlation()

# -----------------------------------------------------------------------------
# Command-line entry point
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python domain_intelligence_agent.py <domain>")
        sys.exit(1)
    target_domain = sys.argv[1]
    try:
        agent = DomainIntelligenceAgent(target_domain)
        profile = agent.run()
        print("\n" + "="*80)
        print("DOMAIN INTELLIGENCE PROFILE (JSON)")
        print("="*80)
        print(json.dumps(profile, indent=2, default=str))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)