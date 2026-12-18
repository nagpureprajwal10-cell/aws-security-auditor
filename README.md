# AWS Cloud Security Posture & Misconfiguration Auditor

A lightweight Python/Boto3 Cloud Security Posture Management (CSPM) script that audits **AWS S3 buckets**, **IAM users/policies**, and **EC2 Security Groups** for common high-risk misconfigurations—exporting structured JSON and CSV remediation reports.

Includes an offline **`--demo` mode powered by [Moto](https://github.com/getmoto/moto)** so anyone can test and reproduce the audit locally without an AWS account or billing risk.

---

## Features & Security Checks
- **Amazon S3:** Flags buckets with public ACL grants (`AllUsers` / `AuthenticatedUsers`) and verifies all four **S3 Block Public Access** settings are enabled.
- **AWS IAM:** Identifies IAM users missing **MFA** and detects overly permissive wildcard administrative policies (`Effect: Allow`, `Action: *`, `Resource: *`).
- **Amazon EC2 Security Groups:** Flags ingress rules exposing sensitive management ports (**SSH `22`**, **RDP `3389`**) to `0.0.0.0/0` while ignoring standard HTTPS (`443`).
- **Structured Reporting:** Exports severity-sorted findings (`CRITICAL` / `HIGH`) with remediation guidance to `reports/aws_audit_report.json` and `reports/aws_audit_report.csv`.

---

## Usage

### 1. Run Locally (Offline Demo via Moto)
```bash
git clone [https://github.com/nagpureprajwal10-cell/aws-security-auditor.git](https://github.com/nagpureprajwal10-cell/aws-security-auditor.git)
cd aws-security-auditor
python3 -m venv venv
source venv/bin/activate
pip install boto3 "moto[s3,iam,ec2]"
python3 aws_auditor.py --demo -o reports
```

### 2. Run Against a Live AWS Account
With AWS CLI credentials configured (`aws configure` or IAM role):
```bash
python3 aws_auditor.py -o reports
```

---

## Demo Output
![AWS Security Auditor Terminal Output](demo_output.png)

### Sample Findings Summary
| service | resource | issue | severity | remediation |
|---|---|---|---|---|
| **S3** | `prod-customer-backups-public` | Bucket ACL allows public access | **CRITICAL** | Enable S3 Block Public Access and remove public ACL grants. |
| **IAM** | `dev-contractor -> WildcardAdminPolicy` | Wildcard administrative policy (`Action: *`, `Resource: *`) | **CRITICAL** | Replace wildcard policy with least-privilege scoped permissions. |
| **S3** | `prod-customer-backups-public` | S3 Block Public Access is not fully enabled | **HIGH** | Enable all four S3 Public Access Block settings. |
| **IAM** | `dev-contractor` / `cloud-admin` | IAM user does not have MFA enabled | **HIGH** | Enforce virtual or hardware MFA for all IAM users. |
| **EC2** | `web-tier-sg` | Port `22` (SSH) & `3389` (RDP) exposed to `0.0.0.0/0` | **HIGH** | Restrict SSH/RDP access to trusted VPN/office CIDR blocks. |

*(Compliant resources such as `prod-internal-logs-private` and HTTPS port `443` ingress are ignored.)*

---

## Disclaimer
The `--demo` mode uses **Moto** to simulate AWS APIs locally in memory for education, cloud-security engineering, and portfolio demonstration purposes. No live AWS infrastructure was scanned or modified.
