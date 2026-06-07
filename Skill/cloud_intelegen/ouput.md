{
  "providers": ["AWS"],
  "accounts": [
    {"id": "123456789012", "name": "Current Account", "email": "", "status": "active"}
  ],
  "environments": ["production", "staging"],
  "resources": [ ... ],
  "compute": [ ... ],
  "storage": [ ... ],
  "networking": [ ... ],
  "owners": ["security@example.com", "devops@example.com"],
  "dependencies": [
    {"type": "account_to_resources", "account_count": 1, "resource_count": 42},
    {"type": "environment_breakdown", "environments": ["production", "staging"]}
  ],
  "governance_findings": [
    {"category": "Tagging coverage", "total_resources": 42, "tagged_resources": 30, "coverage_percent": 71.43}
  ],
  "risk_indicators": [
    {
      "severity": "High",
      "description": "Security groups with inbound 0.0.0.0/0: 2",
      "evidence": "Groups: sg-abc123, sg-def456",
      "recommended_action": "Restrict inbound rules to specific IP ranges."
    }
  ],
  "executive_summary": "Cloud Asset Intelligence completed. Providers: ['AWS']. Total accounts: 1. Resources: 42 (Compute: 15, Storage: 12, Networking: 15). Risk indicators: 3."
}