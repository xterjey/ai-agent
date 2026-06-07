{
  "organization": "Google",
  "asn": ["AS15169"],
  "cidr_ranges": ["8.8.8.0/24", "2001:4860:4860::/32"],
  "ip_addresses": ["8.8.8.8", "8.8.4.4"],
  "hosts": [
    {"ip": "8.8.8.8", "hostname": "dns.google"},
    {"ip": "8.8.4.4", "hostname": "dns.google"}
  ],
  "services": [
    {"ip": "8.8.8.8", "hostname": "dns.google", "service_type": "dns", "source": "hostname_pattern"}
  ],
  "providers": {
    "hosting": ["Google Cloud"],
    "cdn": [],
    "dns": [],
    "mail": []
  },
  "cloud_providers": ["Google Cloud"],
  "cdn_providers": [],
  "geographic_distribution": [
    {"ip": "8.8.8.8", "country": "US", "region": "California", "city": "Mountain View", "provider": "Google Cloud"}
  ],
  "critical_assets": [
    {"ip": "8.8.8.8", "hostname": "dns.google", "service": "dns", "tier": "Tier 1"}
  ],
  "dependencies": [
    {"type": "internet_exposure", "count": 2, "assets": ["8.8.8.8", "8.8.4.4"]},
    {"type": "provider_concentration", "providers": {"Google Cloud": 2}}
  ],
  "risk_indicators": [
    {
      "severity": "High",
      "description": "Critical service dns has single IP (8.8.8.8) - potential SPOF",
      "evidence": "Only one IP address found for dns",
      "recommended_action": "Implement redundancy for this critical service."
    }
  ],
  "executive_summary": "Network Asset Discovery for Google. Identified 1 ASNs, 2 CIDR ranges, 2 IP addresses, 2 hosts, 1 service instances. Cloud providers: ['Google Cloud']. Risk indicators: 1."
}