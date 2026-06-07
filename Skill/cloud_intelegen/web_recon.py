#!/usr/bin/env python3
"""
Cloud Asset Intelligence Agent
Authorised, read‑only inventory of cloud resources across AWS, Azure, and GCP.
Uses SDKs with valid credentials – no exploitation, no modifications.
"""

import json
import sys
import os
from datetime import datetime, timezone
from typing import Dict, List, Set, Optional, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

# AWS
try:
    import boto3
    from botocore.exceptions import ClientError, NoCredentialsError
    AWS_AVAILABLE = True
except ImportError:
    AWS_AVAILABLE = False

# Azure (optional - placeholder)
try:
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.resource import ResourceManagementClient
    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False

# GCP (optional - placeholder)
try:
    from google.cloud import resource_manager
    GCP_AVAILABLE = True
except ImportError:
    GCP_AVAILABLE = False


# -----------------------------------------------------------------------------
# Base Provider Class
# -----------------------------------------------------------------------------
class CloudProvider:
    """Abstract base for cloud providers."""
    def __init__(self, name: str):
        self.name = name
        self.accounts = []
        self.resources = []
        self.compute = []
        self.storage = []
        self.networking = []
        self.owners = set()
        self.environments = set()

    def discover(self) -> Dict[str, Any]:
        """To be implemented by subclasses."""
        raise NotImplementedError


# -----------------------------------------------------------------------------
# AWS Provider (fully implemented)
# -----------------------------------------------------------------------------
class AWSProvider(CloudProvider):
    def __init__(self, profiles: List[str] = None, regions: List[str] = None):
        super().__init__("AWS")
        self.profiles = profiles or ['default']
        self.regions = regions or self._get_all_regions()
        self.session = None
        self.account_id = None

    @staticmethod
    def _get_all_regions() -> List[str]:
        """Return list of all AWS regions (EC2 supported)."""
        try:
            session = boto3.Session()
            return session.get_available_regions('ec2')
        except:
            return ['us-east-1', 'us-west-2', 'eu-west-1', 'ap-southeast-1']

    def _get_account_id(self) -> str:
        """Retrieve current AWS account ID from STS."""
        try:
            sts = self.session.client('sts')
            return sts.get_caller_identity()['Account']
        except:
            return "unknown"

    def _get_organizational_accounts(self) -> List[Dict]:
        """
        If AWS Organizations is enabled and caller has access, list all member accounts.
        Otherwise return only current account.
        """
        accounts = []
        try:
            org = self.session.client('organizations')
            paginator = org.get_paginator('list_accounts')
            for page in paginator.paginate():
                for acc in page['Accounts']:
                    accounts.append({
                        'id': acc['Id'],
                        'name': acc['Name'],
                        'email': acc['Email'],
                        'status': acc['Status']
                    })
        except (ClientError, NoCredentialsError):
            # Fallback: current account only
            accounts.append({
                'id': self.account_id,
                'name': 'Current Account',
                'email': '',
                'status': 'active'
            })
        return accounts

    def _get_ec2_instances(self, region: str) -> List[Dict]:
        """List EC2 instances with tags."""
        instances = []
        try:
            ec2 = self.session.client('ec2', region_name=region)
            paginator = ec2.get_paginator('describe_instances')
            for page in paginator.paginate():
                for reservation in page['Reservations']:
                    for instance in reservation['Instances']:
                        tags = {t['Key']: t['Value'] for t in instance.get('Tags', [])}
                        instances.append({
                            'id': instance['InstanceId'],
                            'type': instance['InstanceType'],
                            'state': instance['State']['Name'],
                            'private_ip': instance.get('PrivateIpAddress'),
                            'public_ip': instance.get('PublicIpAddress'),
                            'vpc_id': instance.get('VpcId'),
                            'subnet_id': instance.get('SubnetId'),
                            'launch_time': str(instance['LaunchTime']),
                            'tags': tags,
                            'region': region,
                            'account_id': self.account_id
                        })
        except Exception as e:
            print(f"  [!] EC2 describe error in {region}: {e}")
        return instances

    def _get_lambda_functions(self, region: str) -> List[Dict]:
        """List Lambda functions."""
        functions = []
        try:
            lamb = self.session.client('lambda', region_name=region)
            paginator = lamb.get_paginator('list_functions')
            for page in paginator.paginate():
                for func in page['Functions']:
                    tags = {}
                    try:
                        tags_resp = lamb.list_tags(Resource=func['FunctionArn'])
                        tags = tags_resp.get('Tags', {})
                    except:
                        pass
                    functions.append({
                        'name': func['FunctionName'],
                        'runtime': func['Runtime'],
                        'memory': func['MemorySize'],
                        'timeout': func['Timeout'],
                        'arn': func['FunctionArn'],
                        'region': region,
                        'account_id': self.account_id,
                        'tags': tags
                    })
        except Exception as e:
            print(f"  [!] Lambda error in {region}: {e}")
        return functions

    def _get_s3_buckets(self) -> List[Dict]:
        """List S3 buckets (global)."""
        buckets = []
        try:
            s3 = self.session.client('s3')
            response = s3.list_buckets()
            for bucket in response['Buckets']:
                # Get bucket region
                try:
                    location = s3.get_bucket_location(Bucket=bucket['Name'])
                    region = location['LocationConstraint'] or 'us-east-1'
                except:
                    region = 'unknown'
                # Check if public
                public = False
                try:
                    acl = s3.get_bucket_acl(Bucket=bucket['Name'])
                    for grant in acl['Grants']:
                        if 'URI' in grant['Grantee'] and 'AllUsers' in grant['Grantee']['URI']:
                            public = True
                except:
                    pass
                buckets.append({
                    'name': bucket['Name'],
                    'creation_date': str(bucket['CreationDate']),
                    'region': region,
                    'public': public,
                    'account_id': self.account_id,
                    'tags': {}  # S3 tagging not covered for brevity
                })
        except Exception as e:
            print(f"  [!] S3 error: {e}")
        return buckets

    def _get_ebs_volumes(self, region: str) -> List[Dict]:
        """List EBS volumes."""
        volumes = []
        try:
            ec2 = self.session.client('ec2', region_name=region)
            paginator = ec2.get_paginator('describe_volumes')
            for page in paginator.paginate():
                for vol in page['Volumes']:
                    tags = {t['Key']: t['Value'] for t in vol.get('Tags', [])}
                    volumes.append({
                        'id': vol['VolumeId'],
                        'size_gb': vol['Size'],
                        'state': vol['State'],
                        'type': vol['VolumeType'],
                        'region': region,
                        'account_id': self.account_id,
                        'tags': tags
                    })
        except Exception as e:
            print(f"  [!] EBS error in {region}: {e}")
        return volumes

    def _get_rds_instances(self, region: str) -> List[Dict]:
        """List RDS DB instances."""
        dbs = []
        try:
            rds = self.session.client('rds', region_name=region)
            paginator = rds.get_paginator('describe_db_instances')
            for page in paginator.paginate():
                for db in page['DBInstances']:
                    tags = {}
                    try:
                        tags_resp = rds.list_tags_for_resource(ResourceName=db['DBInstanceArn'])
                        tags = {t['Key']: t['Value'] for t in tags_resp['TagList']}
                    except:
                        pass
                    dbs.append({
                        'id': db['DBInstanceIdentifier'],
                        'engine': db['Engine'],
                        'engine_version': db['EngineVersion'],
                        'class': db['DBInstanceClass'],
                        'status': db['DBInstanceStatus'],
                        'publicly_accessible': db.get('PubliclyAccessible', False),
                        'region': region,
                        'account_id': self.account_id,
                        'tags': tags
                    })
        except Exception as e:
            print(f"  [!] RDS error in {region}: {e}")
        return dbs

    def _get_vpcs(self, region: str) -> List[Dict]:
        """List VPCs and associated subnets, security groups."""
        vpcs = []
        try:
            ec2 = self.session.client('ec2', region_name=region)
            # VPCs
            vpc_resp = ec2.describe_vpcs()
            for vpc in vpc_resp['Vpcs']:
                tags = {t['Key']: t['Value'] for t in vpc.get('Tags', [])}
                vpc_id = vpc['VpcId']
                # Subnets
                subnets = []
                subnet_resp = ec2.describe_subnets(Filters=[{'Name': 'vpc-id', 'Values': [vpc_id]}])
                for subnet in subnet_resp['Subnets']:
                    subnets.append({
                        'id': subnet['SubnetId'],
                        'cidr': subnet['CidrBlock'],
                        'az': subnet['AvailabilityZone']
                    })
                # Security groups
                sg_resp = ec2.describe_security_groups(Filters=[{'Name': 'vpc-id', 'Values': [vpc_id]}])
                security_groups = []
                for sg in sg_resp['SecurityGroups']:
                    # check for open 0.0.0.0/0 rules
                    has_open = False
                    for perm in sg.get('IpPermissions', []):
                        for ip_range in perm.get('IpRanges', []):
                            if ip_range.get('CidrIp') == '0.0.0.0/0':
                                has_open = True
                    security_groups.append({
                        'id': sg['GroupId'],
                        'name': sg['GroupName'],
                        'open_to_internet': has_open
                    })
                vpcs.append({
                    'id': vpc_id,
                    'cidr': vpc['CidrBlock'],
                    'is_default': vpc.get('IsDefault', False),
                    'region': region,
                    'account_id': self.account_id,
                    'subnets': subnets,
                    'security_groups': security_groups,
                    'tags': tags
                })
        except Exception as e:
            print(f"  [!] VPC error in {region}: {e}")
        return vpcs

    def discover(self) -> Dict[str, Any]:
        """Run full discovery for all profiles and regions."""
        all_accounts = []
        all_resources = []
        all_compute = []
        all_storage = []
        all_networking = []
        all_owners = set()
        all_environments = set()

        for profile in self.profiles:
            try:
                self.session = boto3.Session(profile_name=profile)
                self.account_id = self._get_account_id()
                print(f"[*] AWS Profile: {profile} (Account: {self.account_id})")
            except Exception as e:
                print(f"[!] Failed to load profile {profile}: {e}")
                continue

            # Accounts (Organizations or single)
            accounts = self._get_organizational_accounts()
            all_accounts.extend(accounts)

            # For simplicity, we treat the current session's account as the target
            # If Organizations is used, we could assume the session has access to all members;
            # for this example we only scan the current account to avoid cross‑account complexity.
            current_account_id = self.account_id

            # Discover resources per region
            with ThreadPoolExecutor(max_workers=10) as executor:
                futures = []
                for region in self.regions:
                    futures.append(executor.submit(self._get_ec2_instances, region))
                    futures.append(executor.submit(self._get_lambda_functions, region))
                    futures.append(executor.submit(self._get_ebs_volumes, region))
                    futures.append(executor.submit(self._get_rds_instances, region))
                    futures.append(executor.submit(self._get_vpcs, region))
                # S3 is global
                s3_buckets = self._get_s3_buckets()

                for future in as_completed(futures):
                    result = future.result()
                    if isinstance(result, list):
                        for item in result:
                            if 'InstanceId' in item:  # EC2
                                all_compute.append(item)
                                all_resources.append(item)
                                # Owners from tags
                                owner = item.get('tags', {}).get('Owner') or item.get('tags', {}).get('owner')
                                if owner:
                                    all_owners.add(owner)
                                env = item.get('tags', {}).get('Environment') or item.get('tags', {}).get('environment')
                                if env:
                                    all_environments.add(env)
                            elif 'name' in item and 'runtime' in item:  # Lambda
                                all_compute.append(item)
                                all_resources.append(item)
                                owner = item.get('tags', {}).get('Owner')
                                if owner:
                                    all_owners.add(owner)
                                env = item.get('tags', {}).get('Environment')
                                if env:
                                    all_environments.add(env)
                            elif 'VolumeId' in item:  # EBS
                                all_storage.append(item)
                                all_resources.append(item)
                            elif 'DBInstanceIdentifier' in item:  # RDS
                                all_compute.append(item)  # treat as compute
                                all_resources.append(item)
                                owner = item.get('tags', {}).get('Owner')
                                if owner:
                                    all_owners.add(owner)
                                env = item.get('tags', {}).get('Environment')
                                if env:
                                    all_environments.add(env)
                            elif 'id' in item and 'cidr' in item:  # VPC
                                all_networking.append(item)
                                all_resources.append(item)

                # Add S3 buckets to storage
                for bucket in s3_buckets:
                    all_storage.append(bucket)
                    all_resources.append(bucket)
                    all_owners.add('')  # placeholder

        return {
            'provider': self.name,
            'accounts': all_accounts,
            'resources': all_resources,
            'compute': all_compute,
            'storage': all_storage,
            'networking': all_networking,
            'owners': list(all_owners),
            'environments': list(all_environments)
        }


# -----------------------------------------------------------------------------
# Placeholders for Azure and GCP (same structure, would use their SDKs)
# -----------------------------------------------------------------------------
class AzureProvider(CloudProvider):
    def __init__(self, subscription_ids: List[str] = None):
        super().__init__("Azure")
        self.subscription_ids = subscription_ids or []

    def discover(self) -> Dict[str, Any]:
        print("[!] Azure discovery not implemented – requires azure-identity and azure-mgmt-resource")
        return {
            'provider': self.name,
            'accounts': [],
            'resources': [],
            'compute': [],
            'storage': [],
            'networking': [],
            'owners': [],
            'environments': []
        }


class GCPProvider(CloudProvider):
    def __init__(self, project_ids: List[str] = None):
        super().__init__("GCP")
        self.project_ids = project_ids or []

    def discover(self) -> Dict[str, Any]:
        print("[!] GCP discovery not implemented – requires google-cloud-resource-manager")
        return {
            'provider': self.name,
            'accounts': [],
            'resources': [],
            'compute': [],
            'storage': [],
            'networking': [],
            'owners': [],
            'environments': []
        }


# -----------------------------------------------------------------------------
# Main Cloud Asset Intelligence Agent
# -----------------------------------------------------------------------------
class CloudAssetIntelligenceAgent:
    """
    Orchestrates discovery across multiple cloud providers,
    enriches data, assesses governance and risks,
    and produces the final report.
    """

    def __init__(self, aws_profiles: List[str] = None, azure_subs: List[str] = None, gcp_projects: List[str] = None):
        self.providers = []
        if aws_profiles and AWS_AVAILABLE:
            self.providers.append(AWSProvider(profiles=aws_profiles))
        if azure_subs and AZURE_AVAILABLE:
            self.providers.append(AzureProvider(subscription_ids=azure_subs))
        if gcp_projects and GCP_AVAILABLE:
            self.providers.append(GCPProvider(project_ids=gcp_projects))

        # Aggregated data
        self.accounts = []
        self.resources = []
        self.compute = []
        self.storage = []
        self.networking = []
        self.owners = set()
        self.environments = set()
        self.dependencies = []          # manually built later
        self.governance_findings = []
        self.risk_indicators = []

    def run_discovery(self):
        """Run discovery on all configured providers."""
        for provider in self.providers:
            print(f"\n[+] Discovering {provider.name} assets...")
            data = provider.discover()
            self.accounts.extend(data.get('accounts', []))
            self.resources.extend(data.get('resources', []))
            self.compute.extend(data.get('compute', []))
            self.storage.extend(data.get('storage', []))
            self.networking.extend(data.get('networking', []))
            self.owners.update(data.get('owners', []))
            self.environments.update(data.get('environments', []))
        # Deduplicate owners
        self.owners = [o for o in self.owners if o]

    def assess_governance_and_risks(self):
        """
        Evaluate tag coverage, missing owners, public resources, orphaned resources,
        and generate risk indicators.
        """
        # Governance: tag coverage
        total_resources = len(self.resources)
        tagged_resources = sum(1 for r in self.resources if r.get('tags') and len(r['tags']) > 0)
        coverage = (tagged_resources / total_resources * 100) if total_resources else 0
        self.governance_findings.append({
            'category': 'Tagging coverage',
            'total_resources': total_resources,
            'tagged_resources': tagged_resources,
            'coverage_percent': round(coverage, 2)
        })

        # Missing owners
        missing_owner_resources = [r for r in self.resources if not r.get('tags', {}).get('Owner')]
        if missing_owner_resources:
            self.risk_indicators.append({
                'severity': 'Medium',
                'description': f'{len(missing_owner_resources)} resources missing "Owner" tag',
                'evidence': f'Example: {missing_owner_resources[0].get("id", "unknown")}',
                'recommended_action': 'Assign an Owner tag to every resource for accountability.'
            })

        # Public S3 buckets
        public_buckets = [s for s in self.storage if s.get('public')]
        if public_buckets:
            self.risk_indicators.append({
                'severity': 'High',
                'description': f'Publicly accessible S3 buckets: {len(public_buckets)}',
                'evidence': f'Buckets: {", ".join([b["name"] for b in public_buckets[:3]])}',
                'recommended_action': 'Review bucket ACLs and block public access.'
            })

        # Security groups open to 0.0.0.0/0
        open_sgs = []
        for net in self.networking:
            for sg in net.get('security_groups', []):
                if sg.get('open_to_internet'):
                    open_sgs.append(sg['id'])
        if open_sgs:
            self.risk_indicators.append({
                'severity': 'High',
                'description': f'Security groups with inbound 0.0.0.0/0: {len(open_sgs)}',
                'evidence': f'Groups: {", ".join(open_sgs[:3])}',
                'recommended_action': 'Restrict inbound rules to specific IP ranges.'
            })

        # Orphaned EBS volumes (available state)
        orphaned_vols = [v for v in self.storage if v.get('state') == 'available']
        if orphaned_vols:
            self.risk_indicators.append({
                'severity': 'Medium',
                'description': f'Orphaned EBS volumes: {len(orphaned_vols)}',
                'evidence': f'Volumes: {", ".join([v["id"] for v in orphaned_vols[:3]])}',
                'recommended_action': 'Delete unattached volumes to reduce cost and clutter.'
            })

        # Untagged resources (low priority)
        untagged = [r for r in self.resources if not r.get('tags')]
        if untagged:
            self.risk_indicators.append({
                'severity': 'Low',
                'description': f'Untagged resources: {len(untagged)}',
                'evidence': f'Example ID: {untagged[0].get("id", "unknown")}',
                'recommended_action': 'Apply tags for governance and cost allocation.'
            })

        # Build dependency mapping (simplified)
        self.dependencies = [
            {'type': 'account_to_resources', 'account_count': len(self.accounts), 'resource_count': len(self.resources)},
            {'type': 'environment_breakdown', 'environments': list(self.environments)}
        ]

    def build_output(self) -> Dict[str, Any]:
        """Assemble final JSON following required schema."""
        exec_summary = (
            f"Cloud Asset Intelligence completed. "
            f"Providers: {[p.name for p in self.providers]}. "
            f"Total accounts: {len(self.accounts)}. "
            f"Resources: {len(self.resources)} (Compute: {len(self.compute)}, Storage: {len(self.storage)}, Networking: {len(self.networking)}). "
            f"Risk indicators: {len(self.risk_indicators)}."
        )

        return {
            "providers": [p.name for p in self.providers],
            "accounts": self.accounts,
            "environments": list(self.environments),
            "resources": self.resources,
            "compute": self.compute,
            "storage": self.storage,
            "networking": self.networking,
            "owners": self.owners,
            "dependencies": self.dependencies,
            "governance_findings": self.governance_findings,
            "risk_indicators": self.risk_indicators,
            "executive_summary": exec_summary
        }

    def run(self) -> Dict[str, Any]:
        """Main entry point."""
        self.run_discovery()
        self.assess_governance_and_risks()
        return self.build_output()


# -----------------------------------------------------------------------------
# Command-line entry point
# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Cloud Asset Intelligence Agent")
    parser.add_argument("--aws-profiles", nargs="+", help="AWS profile names (from ~/.aws/credentials)")
    parser.add_argument("--azure-subs", nargs="+", help="Azure subscription IDs (not implemented)")
    parser.add_argument("--gcp-projects", nargs="+", help="GCP project IDs (not implemented)")
    args = parser.parse_args()

    if not (args.aws_profiles or args.azure_subs or args.gcp_projects):
        print("Error: At least one cloud provider argument required.")
        sys.exit(1)

    agent = CloudAssetIntelligenceAgent(
        aws_profiles=args.aws_profiles,
        azure_subs=args.azure_subs,
        gcp_projects=args.gcp_projects
    )

    try:
        result = agent.run()
        print("\n" + "="*80)
        print("CLOUD ASSET INTELLIGENCE REPORT (JSON)")
        print("="*80)
        print(json.dumps(result, indent=2, default=str))
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)