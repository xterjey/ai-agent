#!/usr/bin/env python3
"""
Asset Correlation & Risk Intelligence Agent
Consumes outputs from Domain, Network, Web, Cloud, and Content agents.
Correlates assets, builds dependency graph, calculates risk scores,
identifies single points of failure, and produces actionable intelligence.
"""

import json
import sys
from collections import defaultdict, Counter
from typing import Dict, List, Set, Any, Optional, Tuple
from dataclasses import dataclass, field, asdict

# -----------------------------------------------------------------------------
# Data structures for correlation
# -----------------------------------------------------------------------------
class AssetGraph:
    """Stores nodes and relationships for all asset types."""
    def __init__(self):
        self.nodes = {}       # node_id -> node_dict
        self.relationships = []  # list of {source, target, type, properties}

    def add_node(self, node_id: str, node_type: str, properties: Dict):
        if node_id not in self.nodes:
            self.nodes[node_id] = {'id': node_id, 'type': node_type, **properties}
        else:
            # Merge properties (non‑destructive)
            self.nodes[node_id].update(properties)

    def add_relationship(self, source: str, target: str, rel_type: str, properties: Dict = None):
        self.relationships.append({
            'source': source,
            'target': target,
            'type': rel_type,
            'properties': properties or {}
        })

    def to_dict(self) -> Dict:
        return {
            'nodes': list(self.nodes.values()),
            'relationships': self.relationships
        }


@dataclass
class RiskScore:
    asset_id: str
    exposure_score: int
    criticality_score: int
    dependency_score: int
    ownership_score: int
    lifecycle_score: int
    governance_score: int
    total_score: int
    classification: str  # Critical, High, Medium, Low


@dataclass
class RiskIndicator:
    severity: str       # Critical, High, Medium, Low
    asset_id: str
    description: str
    evidence: str
    impact: str
    recommendation: str


# -----------------------------------------------------------------------------
# Main Correlation Engine
# -----------------------------------------------------------------------------
class CorrelationEngine:
    def __init__(self, domain_data: Dict, network_data: Dict, web_data: Dict,
                 cloud_data: Dict, content_data: Dict):
        self.domain_data = domain_data
        self.network_data = network_data
        self.web_data = web_data
        self.cloud_data = cloud_data
        self.content_data = content_data

        self.graph = AssetGraph()
        self.asset_criticality = {}      # asset_id -> tier (1-4)
        self.asset_owners = {}           # asset_id -> owner name
        self.asset_environment = {}      # asset_id -> env (prod/staging/dev)
        self.asset_lifecycle = {}        # asset_id -> Active/Legacy/Deprecated
        self.asset_technologies = defaultdict(set)

        # Dependency tracking
        self.dependencies = []            # list of {from, to, type}
        self.spofs = []                  # single points of failure

        # Risk data
        self.risk_scores = []
        self.risk_indicators = []
        self.governance_findings = []
        self.top_risks = []
        self.recommendations = []

    # -------------------------------------------------------------------------
    # Correlation methods
    # -------------------------------------------------------------------------
    def correlate_all(self):
        """Run all correlation steps in order."""
        self._correlate_domain_assets()
        self._correlate_network_assets()
        self._correlate_web_assets()
        self._correlate_cloud_assets()
        self._correlate_content_assets()
        self._build_ownership_map()
        self._build_dependencies()
        self._identify_spofs()
        self._calculate_criticality()
        self._calculate_risk_scores()
        self._generate_risk_indicators()
        self._generate_governance_findings()
        self._generate_top_risks()
        self._generate_recommendations()

    def _correlate_domain_assets(self):
        """Add domains, subdomains, certificates, DNS records to graph."""
        root_domain = self.domain_data.get('root_domain', 'unknown')
        # Node: root domain
        self.graph.add_node(root_domain, 'Domain', {
            'name': root_domain,
            'organization': self.domain_data.get('organization', ''),
            'registrar': self.domain_data.get('registrar', '')
        })
        # Subdomains
        for sub in self.domain_data.get('subdomains', []):
            sub_id = f"subdomain:{sub}"
            self.graph.add_node(sub_id, 'Subdomain', {'name': sub, 'root': root_domain})
            self.graph.add_relationship(root_domain, sub_id, 'HAS_SUBDOMAIN')
            # Link subdomain to IPs if resolved
            for ip in self.domain_data.get('ip_addresses', []):
                ip_id = f"ip:{ip}"
                self.graph.add_node(ip_id, 'IP', {'address': ip})
                self.graph.add_relationship(sub_id, ip_id, 'RESOLVES_TO')
        # Certificates
        for cert in self.domain_data.get('certificates', []):
            cn = cert.get('common_name', '')
            if cn:
                cert_id = f"cert:{cn}"
                self.graph.add_node(cert_id, 'Certificate', {
                    'common_name': cn,
                    'issuer': cert.get('issuer', ''),
                    'expiration': cert.get('expiration', '')
                })
                # Link to domain/subdomain
                for sub in self.domain_data.get('subdomains', []):
                    if cn == sub or cn.endswith('.' + sub):
                        self.graph.add_relationship(cert_id, f"subdomain:{sub}", 'COVERS')
        # ASN
        for asn in self.domain_data.get('asn', []):
            asn_id = f"asn:{asn}"
            self.graph.add_node(asn_id, 'ASN', {'number': asn})
            # Link to IPs (need correlation)
            # We'll link through CIDR later

    def _correlate_network_assets(self):
        """Add IPs, hosts, services, ASN, CIDRs from network data."""
        for ip in self.network_data.get('ip_addresses', []):
            ip_id = f"ip:{ip}"
            self.graph.add_node(ip_id, 'IP', {'address': ip})
        for host in self.network_data.get('hosts', []):
            host_id = f"host:{host['hostname']}"
            self.graph.add_node(host_id, 'Host', {'hostname': host['hostname']})
            ip_id = f"ip:{host['ip']}"
            self.graph.add_relationship(host_id, ip_id, 'HAS_IP')
        for svc in self.network_data.get('services', []):
            svc_id = f"service:{svc['ip']}_{svc.get('port', 'unknown')}_{svc['service_type']}"
            self.graph.add_node(svc_id, 'Service', {
                'type': svc['service_type'],
                'port': svc.get('port'),
                'source': svc.get('source')
            })
            ip_id = f"ip:{svc['ip']}"
            self.graph.add_relationship(ip_id, svc_id, 'RUNS_SERVICE')
        # ASN and CIDR
        for asn in self.network_data.get('asn', []):
            asn_id = f"asn:{asn}"
            self.graph.add_node(asn_id, 'ASN', {'number': asn})
            for cidr in self.network_data.get('cidr_ranges', []):
                cidr_id = f"cidr:{cidr}"
                self.graph.add_node(cidr_id, 'CIDR', {'range': cidr})
                self.graph.add_relationship(asn_id, cidr_id, 'ANNOUNCES')
                # Link CIDR to IPs (simple prefix match)
                for ip in self.network_data.get('ip_addresses', []):
                    if self._ip_in_cidr(ip, cidr):
                        ip_id = f"ip:{ip}"
                        self.graph.add_relationship(cidr_id, ip_id, 'CONTAINS')

    def _correlate_web_assets(self):
        """Add applications, APIs, owners, technology stack."""
        for app in self.web_data.get('applications', []):
            app_id = f"app:{app.get('name', app.get('url'))}"
            self.graph.add_node(app_id, 'Application', {
                'name': app.get('name'),
                'url': app.get('url'),
                'classification': app.get('classification'),
                'tier': app.get('tier'),
                'lifecycle': app.get('lifecycle')
            })
            # Link to domain
            domain = app.get('name', '').replace('www.', '')
            domain_id = f"Domain:{domain}"  # simplified; real ID might be consistent
            self.graph.add_relationship(domain_id, app_id, 'HOSTS_APPLICATION')
            # Record lifecycle and owner
            if app.get('lifecycle'):
                self.asset_lifecycle[app_id] = app['lifecycle']
            if app.get('owner'):
                self.asset_owners[app_id] = app['owner']
            # Technology stack
            for tech in app.get('technology_stack', []):
                self.asset_technologies[app_id].add(tech)
        for api in self.web_data.get('apis', []):
            api_id = f"api:{api['endpoint']}"
            self.graph.add_node(api_id, 'API', {
                'endpoint': api['endpoint'],
                'method': api.get('method', 'GET'),
                'associated_application': api.get('associated_application')
            })
            # Link to application if possible
            app_id = f"app:{api.get('associated_application', '')}"
            if self.graph.nodes.get(app_id):
                self.graph.add_relationship(app_id, api_id, 'EXPOSES_API')

    def _correlate_cloud_assets(self):
        """Add cloud accounts, resources, environments."""
        for provider in self.cloud_data.get('providers', []):
            prov_id = f"cloud_provider:{provider}"
            self.graph.add_node(prov_id, 'CloudProvider', {'name': provider})
            for account in self.cloud_data.get('accounts', []):
                acc_id = f"cloud_account:{account.get('id', account.get('name'))}"
                self.graph.add_node(acc_id, 'CloudAccount', account)
                self.graph.add_relationship(prov_id, acc_id, 'OWNS_ACCOUNT')
                # Resources
                for res in self.cloud_data.get('resources', []):
                    res_id = f"cloud_resource:{res.get('id', res.get('name', 'unknown'))}"
                    self.graph.add_node(res_id, 'CloudResource', res)
                    self.graph.add_relationship(acc_id, res_id, 'CONTAINS_RESOURCE')
                    # Environment
                    env = res.get('tags', {}).get('Environment') or res.get('environment')
                    if env:
                        self.asset_environment[res_id] = env
                    # Owner
                    owner = res.get('tags', {}).get('Owner')
                    if owner:
                        self.asset_owners[res_id] = owner
                    # Lifecycle (cloud resources often active)
                    self.asset_lifecycle[res_id] = 'Active'

    def _correlate_content_assets(self):
        """Add directories, documents, static assets, content ownership."""
        for directory in self.content_data.get('directories', []):
            dir_id = f"directory:{directory['path']}"
            self.graph.add_node(dir_id, 'Directory', {
                'path': directory['path'],
                'type': directory.get('type', 'public'),
                'resource_count': directory.get('resources', 0)
            })
            # Link to application (need base URL)
            for app in self.content_data.get('applications', []):
                app_id = f"app:{app.get('name')}"
                if self.graph.nodes.get(app_id):
                    self.graph.add_relationship(app_id, dir_id, 'HAS_DIRECTORY')
        for doc in self.content_data.get('documents', []):
            doc_id = f"document:{doc['url']}"
            self.graph.add_node(doc_id, 'Document', {
                'url': doc['url'],
                'size': doc.get('size'),
                'content_type': doc.get('content_type')
            })
            # Link to directory (extract path)
            parsed = doc['url'].split('/')
            if len(parsed) > 3:
                dir_path = '/' + '/'.join(parsed[3:-1]) if len(parsed) > 4 else '/'
                dir_id = f"directory:{dir_path}"
                if self.graph.nodes.get(dir_id):
                    self.graph.add_relationship(dir_id, doc_id, 'CONTAINS_DOCUMENT')
            # Owner from content (if any)
            if doc.get('owner'):
                self.asset_owners[doc_id] = doc['owner']

    def _build_ownership_map(self):
        """Aggregate ownership from all sources into a map."""
        # Also add owners as nodes
        for asset_id, owner in self.asset_owners.items():
            owner_id = f"owner:{owner}"
            self.graph.add_node(owner_id, 'Owner', {'name': owner})
            self.graph.add_relationship(asset_id, owner_id, 'OWNED_BY')

    def _build_dependencies(self):
        """
        Build dependency list from graph relationships.
        Dependencies are directional: A depends on B if B is critical for A.
        We'll infer from several relationship types.
        """
        deps = []
        # For each relationship, create a dependency record
        for rel in self.graph.relationships:
            # If it's a hosting, resolves, runs_service, contains_resource, etc.
            dep_type = 'INFRASTRUCTURE'
            if rel['type'] in ('RESOLVES_TO', 'HAS_IP', 'RUNS_SERVICE'):
                dep_type = 'INFRASTRUCTURE'
            elif rel['type'] in ('EXPOSES_API', 'HAS_DIRECTORY', 'CONTAINS_DOCUMENT'):
                dep_type = 'APPLICATION'
            elif rel['type'] in ('CONTAINS_RESOURCE', 'OWNS_ACCOUNT'):
                dep_type = 'CLOUD'
            deps.append({
                'from': rel['source'],
                'to': rel['target'],
                'type': dep_type,
                'relationship': rel['type']
            })
        self.dependencies = deps

    def _identify_spofs(self):
        """Find single points of failure: nodes that have high out‑degree and no redundancy."""
        # Count how many nodes depend on a given target
        target_counter = Counter()
        for dep in self.dependencies:
            target_counter[dep['to']] += 1
        # Also consider nodes that are the only path between groups (simplified)
        # For this example, we flag any node that is depended upon by >10 assets
        spofs = []
        for target, count in target_counter.items():
            if count > 10:  # arbitrary threshold
                node = self.graph.nodes.get(target)
                if node:
                    spofs.append({
                        'asset_id': target,
                        'asset_type': node.get('type', 'Unknown'),
                        'dependent_count': count,
                        'impact': f'Failure of {target} would affect {count} assets'
                    })
        self.spofs = spofs

    def _calculate_criticality(self):
        """
        Assign criticality tier (1-4) to each asset based on:
        - Business function (from web_data classification)
        - Whether it's internet-facing
        - If it's a SPOF
        - If it's production environment
        """
        for node_id, node in self.graph.nodes.items():
            tier = 4  # default informational
            # Determine from web_data classification
            if node['type'] == 'Application':
                tier_str = node.get('tier', 'Tier 4')
                if 'Tier 1' in tier_str:
                    tier = 1
                elif 'Tier 2' in tier_str:
                    tier = 2
                elif 'Tier 3' in tier_str:
                    tier = 3
                else:
                    tier = 4
            elif node['type'] == 'API':
                tier = 2  # APIs often business critical
            elif node['type'] == 'IP' and not self._is_private_ip(node.get('address', '')):
                # Public IP – increase criticality
                tier = min(tier, 2)
            elif node['type'] == 'CloudResource':
                env = self.asset_environment.get(node_id, '')
                if env.lower() == 'production':
                    tier = 2
                elif env.lower() in ('staging', 'development'):
                    tier = 3
            # SPOF adjustment
            if any(spof['asset_id'] == node_id for spof in self.spofs):
                tier = max(1, tier - 1)  # increase criticality
            self.asset_criticality[node_id] = tier

    def _calculate_risk_scores(self):
        """
        Calculate risk score for each asset using multi‑factor model.
        Score range 0-100, higher = more risk.
        """
        for node_id, node in self.graph.nodes.items():
            # Exposure score (0-25)
            exposure = 0
            if node['type'] == 'IP':
                ip = node.get('address', '')
                if not self._is_private_ip(ip):
                    exposure = 25
                else:
                    exposure = 5
            elif node['type'] == 'Application':
                url = node.get('url', '')
                if url.startswith('https://'):
                    exposure = 15
                elif url.startswith('http://'):
                    exposure = 25  # missing HTTPS is risky
                else:
                    exposure = 20
            elif node['type'] == 'API':
                exposure = 25
            elif node['type'] == 'Document':
                exposure = 10
            else:
                exposure = 5

            # Criticality score (0-25)
            tier = self.asset_criticality.get(node_id, 4)
            criticality = {1: 25, 2: 18, 3: 10, 4: 5}[tier]

            # Dependency score (0-25)
            # Number of assets that depend on this one
            dep_count = sum(1 for d in self.dependencies if d['to'] == node_id)
            dependency = min(25, dep_count * 2)

            # Ownership score (0-10)
            if node_id in self.asset_owners and self.asset_owners[node_id]:
                ownership = 0
            else:
                ownership = 10  # missing owner is risky

            # Lifecycle score (0-5)
            lifecycle = self.asset_lifecycle.get(node_id, 'Active')
            if lifecycle == 'Legacy':
                lifecycle_score = 5
            elif lifecycle == 'Deprecated':
                lifecycle_score = 5
            else:
                lifecycle_score = 0

            # Governance score (0-10)
            governance = 0
            if node['type'] == 'CloudResource' and not node.get('tags'):
                governance += 5
            if node_id not in self.asset_owners or not self.asset_owners[node_id]:
                governance += 5

            total = exposure + criticality + dependency + ownership + lifecycle_score + governance
            total = min(100, total)
            if total >= 90:
                classification = 'Critical'
            elif total >= 70:
                classification = 'High'
            elif total >= 40:
                classification = 'Medium'
            else:
                classification = 'Low'

            self.risk_scores.append(RiskScore(
                asset_id=node_id,
                exposure_score=exposure,
                criticality_score=criticality,
                dependency_score=dependency,
                ownership_score=ownership,
                lifecycle_score=lifecycle_score,
                governance_score=governance,
                total_score=total,
                classification=classification
            ))

    def _generate_risk_indicators(self):
        """Create risk indicators from high‑risk assets and missing data."""
        indicators = []
        for score in self.risk_scores:
            if score.classification in ('Critical', 'High'):
                node = self.graph.nodes.get(score.asset_id, {})
                indicators.append(RiskIndicator(
                    severity=score.classification,
                    asset_id=score.asset_id,
                    description=f"High‑risk asset: {score.asset_id} ({node.get('type', 'unknown')}) with risk score {score.total_score}",
                    evidence=f"Exposure={score.exposure_score}, Criticality={score.criticality_score}, Dependency={score.dependency_score}, No owner={score.ownership_score>0}",
                    impact=f"Potential compromise or failure could affect {score.dependency_score//2} downstream assets",
                    recommendation=f"Apply security controls, assign owner, and review dependencies."
                ))
        # Additional indicators for missing ownership
        no_owner_assets = [aid for aid, owner in self.asset_owners.items() if not owner]
        if no_owner_assets:
            indicators.append(RiskIndicator(
                severity='High',
                asset_id='multiple',
                description=f'{len(no_owner_assets)} assets have no assigned owner',
                evidence=f'Example: {no_owner_assets[0]}',
                impact='Unknown ownership leads to ungoverned risk and delayed incident response',
                recommendation='Assign owners to all assets, starting with critical ones.'
            ))
        # SPOF indicators
        for spof in self.spofs:
            indicators.append(RiskIndicator(
                severity='Critical',
                asset_id=spof['asset_id'],
                description=f'Single point of failure: {spof["asset_id"]}',
                evidence=f'Depended upon by {spof["dependent_count"]} assets',
                impact=spof['impact'],
                recommendation='Introduce redundancy or failover mechanisms.'
            ))
        self.risk_indicators = [asdict(i) for i in indicators]

    def _generate_governance_findings(self):
        """Summarize governance gaps: missing owners, untagged resources, legacy assets."""
        findings = []
        # Ownership coverage
        total_assets = len(self.graph.nodes)
        owned_assets = len([aid for aid, owner in self.asset_owners.items() if owner])
        coverage = (owned_assets / total_assets * 100) if total_assets else 0
        findings.append({
            'category': 'Ownership coverage',
            'total_assets': total_assets,
            'owned_assets': owned_assets,
            'coverage_percent': round(coverage, 2)
        })
        # Legacy assets
        legacy_assets = [aid for aid, lc in self.asset_lifecycle.items() if lc in ('Legacy', 'Deprecated')]
        findings.append({
            'category': 'Legacy assets',
            'count': len(legacy_assets),
            'assets': legacy_assets[:10]  # sample
        })
        # Untagged cloud resources
        untagged = 0
        for node_id, node in self.graph.nodes.items():
            if node['type'] == 'CloudResource' and not node.get('tags'):
                untagged += 1
        findings.append({
            'category': 'Untagged cloud resources',
            'count': untagged
        })
        self.governance_findings = findings

    def _generate_top_risks(self):
        """Return top 5 risks by score."""
        sorted_scores = sorted(self.risk_scores, key=lambda x: x.total_score, reverse=True)[:5]
        self.top_risks = [asdict(score) for score in sorted_scores]

    def _generate_recommendations(self):
        """Produce actionable recommendations based on findings."""
        recs = []
        # If any SPOF
        if self.spofs:
            recs.append("Eliminate single points of failure by adding redundancy to critical infrastructure.")
        # If low ownership coverage
        total = len(self.graph.nodes)
        owned = len([a for a, o in self.asset_owners.items() if o])
        if owned / total < 0.5:
            recs.append("Improve ownership coverage: assign business and technical owners to all assets, starting with Tier 1 and Tier 2.")
        # If legacy assets exist
        legacy_count = len([a for a, lc in self.asset_lifecycle.items() if lc == 'Legacy'])
        if legacy_count > 0:
            recs.append(f"Plan migration or decommissioning of {legacy_count} legacy assets.")
        # If missing HTTPS
        http_apps = [node for node_id, node in self.graph.nodes.items()
                     if node['type'] == 'Application' and node.get('url', '').startswith('http://')]
        if http_apps:
            recs.append("Enforce HTTPS on all web applications to prevent man‑in‑the‑middle attacks.")
        # If high‑risk assets
        high_risk_count = len([s for s in self.risk_scores if s.classification in ('Critical', 'High')])
        if high_risk_count > 0:
            recs.append(f"Remediate {high_risk_count} high‑risk assets according to their individual recommendations.")
        self.recommendations = recs

    # -------------------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------------------
    @staticmethod
    def _ip_in_cidr(ip: str, cidr: str) -> bool:
        """Simple prefix match (no heavy ipaddress module for speed)."""
        try:
            import ipaddress
            return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
        except:
            return False

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        try:
            import ipaddress
            return ipaddress.ip_address(ip).is_private
        except:
            return False

    # -------------------------------------------------------------------------
    # Final output assembly
    # -------------------------------------------------------------------------
    def get_output(self) -> Dict:
        """Return complete output schema."""
        # Build ownership map: business unit -> team -> owner -> assets
        # Simplified: just list owners with their assets
        owner_to_assets = defaultdict(list)
        for asset_id, owner in self.asset_owners.items():
            if owner:
                owner_to_assets[owner].append(asset_id)
        ownership_map = [{'owner': owner, 'assets': assets} for owner, assets in owner_to_assets.items()]

        return {
            "asset_graph": self.graph.to_dict(),
            "critical_assets": [
                {'asset_id': aid, 'tier': tier}
                for aid, tier in self.asset_criticality.items() if tier <= 2
            ],
            "ownership_map": ownership_map,
            "dependencies": self.dependencies,
            "single_points_of_failure": self.spofs,
            "risk_scores": [asdict(score) for score in self.risk_scores],
            "risk_indicators": self.risk_indicators,
            "governance_findings": self.governance_findings,
            "top_risks": self.top_risks,
            "recommendations": self.recommendations,
            "executive_summary": self._generate_executive_summary()
        }

    def _generate_executive_summary(self) -> str:
        total_nodes = len(self.graph.nodes)
        total_rels = len(self.graph.relationships)
        critical_count = len([s for s in self.risk_scores if s.classification == 'Critical'])
        high_count = len([s for s in self.risk_scores if s.classification == 'High'])
        spof_count = len(self.spofs)
        return (f"Asset Correlation & Risk Intelligence completed. "
                f"Graph contains {total_nodes} assets and {total_rels} relationships. "
                f"Identified {critical_count} critical-risk and {high_count} high-risk assets. "
                f"{spof_count} single points of failure found. "
                f"Recommendations: {len(self.recommendations)}.")


# -----------------------------------------------------------------------------
# Main execution
# -----------------------------------------------------------------------------
def load_json_file(path: str) -> Dict:
    """Load JSON from file or stdin placeholder."""
    if path == '-':
        return json.load(sys.stdin)
    with open(path, 'r') as f:
        return json.load(f)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Asset Correlation & Risk Intelligence Agent")
    parser.add_argument("--domain", required=True, help="Domain intelligence JSON file")
    parser.add_argument("--network", required=True, help="Network asset JSON file")
    parser.add_argument("--web", required=True, help="Web asset JSON file")
    parser.add_argument("--cloud", required=True, help="Cloud asset JSON file")
    parser.add_argument("--content", required=True, help="Content exposure JSON file")
    parser.add_argument("--output", default="-", help="Output JSON file (default: stdout)")
    args = parser.parse_args()

    # Load all inputs
    domain_data = load_json_file(args.domain)
    network_data = load_json_file(args.network)
    web_data = load_json_file(args.web)
    cloud_data = load_json_file(args.cloud)
    content_data = load_json_file(args.content)

    engine = CorrelationEngine(domain_data, network_data, web_data, cloud_data, content_data)
    engine.correlate_all()
    result = engine.get_output()

    # Output
    if args.output == '-':
        print(json.dumps(result, indent=2, default=str))
    else:
        with open(args.output, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        print(f"[+] Output written to {args.output}")