{
  "applications": [
    {
      "name": "example.com",
      "url": "https://example.com",
      "classification": "Marketing",
      "tier": "Tier 3",
      "lifecycle": "Active",
      "owner": "Example Organization",
      "technology_stack": ["nginx", "PHP", "WordPress"],
      "providers": ["AWS"],
      "certificate": {
        "issuer": "Let's Encrypt",
        "expiry": "Oct 10 23:59:59 2025 GMT",
        "subject": "example.com"
      },
      "status_code": 200
    }
  ],
  "apis": [
    {
      "endpoint": "https://example.com/api/users",
      "method": "GET",
      "associated_application": "https://example.com",
      "source": "html_extraction"
    }
  ],
  "owners": [
    {"name": "Example Organization", "source": "whois"}
  ],
  "technology_stack": ["nginx", "PHP", "WordPress"],
  "providers": ["AWS"],
  "dependencies": ["fonts.googleapis.com", "ajax.googleapis.com"],
  "critical_assets": [],
  "risk_indicators": [],
  "executive_summary": "Web Asset Intelligence for Example Inc. Discovered 1 web applications, 1 API endpoints. Technologies: nginx, PHP, WordPress. Risk indicators: 0."
}