#!/usr/bin/env python3
"""
AWS Cloud Security Posture & Misconfiguration Auditor
Uses boto3 to audit S3 buckets, IAM users/policies, and EC2 Security Groups
for common cloud misconfigurations. Includes --demo mode powered by Moto.
"""

import argparse
import csv
import json
from pathlib import Path

import boto3
from botocore.exceptions import ClientError


def setup_demo_environment():
    """Populate a mocked AWS account with insecure and compliant resources."""
    s3 = boto3.client("s3", region_name="us-east-1")
    iam = boto3.client("iam", region_name="us-east-1")
    ec2 = boto3.client("ec2", region_name="us-east-1")

    # 1. S3 Buckets (1 insecure public bucket, 1 compliant private bucket)
    s3.create_bucket(Bucket="prod-customer-backups-public", ACL="public-read")
    s3.create_bucket(Bucket="prod-internal-logs-private", ACL="private")
    s3.put_public_access_block(
        Bucket="prod-internal-logs-private",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    # 2. IAM Users & Overly Permissive Policy
    iam.create_user(UserName="dev-contractor")
    iam.create_user(UserName="cloud-admin")
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    policy = iam.create_policy(
        PolicyName="WildcardAdminPolicy",
        PolicyDocument=json.dumps(policy_doc),
    )
    iam.attach_user_policy(UserName="dev-contractor", PolicyArn=policy["Policy"]["Arn"])

    # 3. EC2 Security Group exposing SSH (22) and RDP (3389) to 0.0.0.0/0
    sg = ec2.create_security_group(
        GroupName="web-tier-sg",
        Description="Mock web tier security group with overly permissive ingress",
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg["GroupId"],
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        ],
    )


def audit_s3(s3):
    findings = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        acl = s3.get_bucket_acl(Bucket=name)
        public_acl = any(
            g.get("Grantee", {}).get("URI", "").endswith(("AllUsers", "AuthenticatedUsers"))
            for g in acl.get("Grants", [])
        )
        if public_acl:
            findings.append({
                "service": "S3",
                "resource": name,
                "issue": "Bucket ACL allows public access",
                "severity": "CRITICAL",
                "remediation": "Enable S3 Block Public Access and remove public ACL grants.",
            })
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(pab.values()):
                raise ClientError({"Error": {"Code": "Incomplete"}}, "GetPublicAccessBlock")
        except ClientError:
            findings.append({
                "service": "S3",
                "resource": name,
                "issue": "S3 Block Public Access is not fully enabled",
                "severity": "HIGH",
                "remediation": "Enable all four S3 Public Access Block settings.",
            })
    return findings


def audit_iam(iam):
    findings = []
    for user in iam.list_users().get("Users", []):
        username = user["UserName"]
        mfa = iam.list_mfa_devices(UserName=username).get("MFADevices", [])
        if not mfa:
            findings.append({
                "service": "IAM",
                "resource": username,
                "issue": "IAM user does not have MFA enabled",
                "severity": "HIGH",
                "remediation": "Enforce virtual or hardware MFA for all IAM users.",
            })

        attached = iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", [])
        for pol in attached:
            p_meta = iam.get_policy(PolicyArn=pol["PolicyArn"])["Policy"]
            ver = iam.get_policy_version(
                PolicyArn=pol["PolicyArn"],
                VersionId=p_meta["DefaultVersionId"],
            )["PolicyVersion"]["Document"]
            stmts = ver.get("Statement", [])
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts:
                if st.get("Effect") == "Allow" and st.get("Action") == "*" and st.get("Resource") == "*":
                    findings.append({
                        "service": "IAM",
                        "resource": f"{username} -> {pol['PolicyName']}",
                        "issue": "Wildcard administrative policy (Action: *, Resource: *)",
                        "severity": "CRITICAL",
                        "remediation": "Replace wildcard policy with least-privilege scoped permissions.",
                    })
    return findings


def audit_ec2_security_groups(ec2):
    findings = []
    risky_ports = {22: "SSH", 3389: "RDP"}
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        sg_id = f"{sg['GroupName']} ({sg['GroupId']})"
        for perm in sg.get("IpPermissions", []):
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            if from_p is None or to_p is None:
                continue
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    for port, label in risky_ports.items():
                        if from_p <= port <= to_p:
                            findings.append({
                                "service": "EC2",
                                "resource": sg_id,
                                "issue": f"Port {port} ({label}) exposed to 0.0.0.0/0",
                                "severity": "HIGH",
                                "remediation": f"Restrict {label} access to trusted VPN/office CIDR blocks.",
                            })
    return findings


def run_audit(output_dir: Path):
    s3 = boto3.client("s3", region_name="us-east-1")
    iam = boto3.client("iam", region_name="us-east-1")
    ec2 = boto3.client("ec2", region_name="us-east-1")

    findings = []
    findings.extend(audit_s3(s3))
    findings.extend(audit_iam(iam))
    findings.extend(audit_ec2_security_groups(ec2))

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: severity_order.get(x["severity"], 9))

    print(f"[+] AWS Security Posture Audit Complete.")
    print(f"[+] Total Misconfigurations Found: {len(findings)}\n")
    for f in findings:
        print(f"  [{f['severity']}] {f['service']} | {f['resource']}")
        print(f"      Issue: {f['issue']}")
        print(f"      Fix  : {f['remediation']}\n")

    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "aws_audit_report.json"
    csv_path = output_dir / "aws_audit_report.csv"

    json_path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.DictWriter(cf, fieldnames=["service", "resource", "issue", "severity", "remediation"])
        writer.writeheader()
        writer.writerows(findings)

    print(f"[✓] Reports exported to:\n    - {json_path}\n    - {csv_path}")


def main():
    parser = argparse.ArgumentParser(description="AWS Cloud Security Posture & Misconfiguration Auditor")
    parser.add_argument("--demo", action="store_true", help="Run against a local mocked AWS account using Moto")
    parser.add_argument("-o", "--output", default="reports", help="Output directory for JSON/CSV reports")
    args = parser.parse_args()

    if args.demo:
        from moto import mock_aws

        with mock_aws():
            setup_demo_environment()
            run_audit(Path(args.output))
    else:
        run_audit(Path(args.output))


if __name__ == "__main__":
    main()
