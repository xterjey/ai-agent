{
  "applications": [
    {
      "name": "example.com",
      "base_url": "https://example.com",
      "lifecycle": "Active",
      "technology_stack": ["nginx", "WordPress"]
    }
  ],
  "directories": [
    {
      "path": "/wp-admin",
      "resources": 12,
      "classifications": ["admin"],
      "type": "administrative"
    },
    {
      "path": "/api/v1",
      "resources": 5,
      "classifications": ["api"],
      "type": "api"
    }
  ],
  "resources": [ ... ],
  "documents": [
    {
      "url": "https://example.com/docs/manual.pdf",
      "content_type": "application/pdf",
      "size": 245760,
      "extension": ".pdf",
      "classification": {"category": "document", "sensitivity": "medium", "is_document": true},
      "owner": null,
      "status_code": 200,
      "last_modified": "Wed, 01 Jan 2025 12:00:00 GMT"
    }
  ],
  "api_resources": [
    {"url": "https://example.com/api/users", "method": "GET", "source": "path_pattern"}
  ],
  "static_assets": [ ... ],
  "owners": [{"name": "Unknown", "source": "default"}],
  "technology_stack": ["nginx", "WordPress"],
  "administrative_resources": [ ... ],
  "lifecycle_status": [{"application": "https://example.com", "status": "Active"}],
  "exposure_findings": [
    {"type": "exposure_summary", "total_resources": 342, "administrative": 15, "api_endpoints": 23, "documents": 8},
    {"type": "warning", "description": "Administrative interfaces are publicly accessible", "recommendation": "Restrict access by IP or add authentication"}
  ],
  "risk_indicators": [
    {
      "severity": "High",
      "description": "Administrative resources without ownership: 15",
      "evidence": "Example: https://example.com/wp-admin/admin-ajax.php",
      "recommended_action": "Assign an owner and review access controls."
    },
    {
      "severity": "Medium",
      "description": "Legacy content discovered: 42 resources",
      "evidence": "Example: https://example.com/old/archive.zip",
      "recommended_action": "Audit and decommission or archive legacy content."
    }
  ],
  "executive_summary": "Content Exposure Inventory for 1 application(s). Discovered 342 resources, 28 directories, 8 documents, 23 API endpoints. Risk indicators: 2."
}