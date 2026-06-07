{
  "asset_graph": {
    "nodes": [
      {"id": "Domain:example.com", "type": "Domain", "name": "example.com", ...},
      {"id": "subdomain:api.example.com", "type": "Subdomain", ...},
      {"id": "ip:192.0.2.1", "type": "IP", ...}
    ],
    "relationships": [
      {"source": "Domain:example.com", "target": "subdomain:api.example.com", "type": "HAS_SUBDOMAIN", ...}
    ]
  },
  "critical_assets": [
    {"asset_id": "app:login.example.com", "tier": 1},
    {"asset_id": "api:https://api.example.com/v1/payments", "tier": 2}
  ],
  "ownership_map": [
    {"owner": "security@example.com", "assets": ["app:login.example.com", "ip:192.0.2.1"]}
  ],
  "dependencies": [ ... ],
  "single_points_of_failure": [
    {"asset_id": "asn:AS12345", "asset_type": "ASN", "dependent_count": 45, "impact": "..."}
  ],
  "risk_scores": [
    {"asset_id": "app:old-portal.example.com", "exposure_score": 25, "criticality_score": 18, "...", "total_score": 78, "classification": "High"}
  ],
  "risk_indicators": [...],
  "governance_findings": [
    {"category": "Ownership coverage", "total_assets": 342, "owned_assets": 89, "coverage_percent": 26.02},
    {"category": "Legacy assets", "count": 23, "assets": ["app:v1.example.com", ...]}
  ],
  "top_risks": [...],
  "recommendations": [
    "Eliminate single points of failure by adding redundancy to critical infrastructure.",
    "Improve ownership coverage: assign business and technical owners to all assets, starting with Tier 1 and Tier 2.",
    "Plan migration or decommissioning of 23 legacy assets."
  ],
  "executive_summary": "Asset Correlation & Risk Intelligence completed. Graph contains 342 assets and 891 relationships. Identified 2 critical-risk and 15 high-risk assets. 3 single points of failure found. Recommendations: 4."
}