# Accmoveon Technologies — Enterprise GCP Telemetry Collector

A read-only, zero-infrastructure telemetry collector designed for **Accmoveon Cloud Assessments (Package A & Package B)**. It runs strictly inside your own Google Cloud Shell session—no external agents, service account keys, or inbound firewall rules are required.

---

## One-Click Execution

Click the button matching your engagement scope to launch Google Cloud Shell, clone this repository, and run the read-only collector automatically:

* **Package A (FinOps, Billing & Compute Optimization):**
[![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/AccmoveonDev/gcp-audit-collector&cloudshell_tutorial=tutorial.md)
* **Package B (Full Architecture, Security, Databases & GenAI Audit):**
  [![Open in Cloud Shell](https://gstatic.com/cloudssh/images/open-btn.svg)](https://shell.cloud.google.com/cloudshell/editor?cloudshell_git_repo=https://github.com/AccmoveonDev/gcp-audit-collector&cloudshell_tutorial=tutorial.md)

---

## InfoSec Transparency & Data Governance

* **Zero Write Operations:** The script enforces `CLOUDSDK_CORE_DISABLE_PROMPTS=1` and executes only `list` and `describe` operations. It never enables APIs, modifies IAM policies, or reads application data/payloads inside databases or storage buckets.
* **AUTO_ENABLE_APIS=false** can be passed when running under strict read-only accounts (AUTO_ENABLE_APIS=false bash collect_gcp_telemetry.sh A).
* **Client-Controlled Output:** Telemetry is packaged locally into a `.tar.gz` archive with a SHA-256 checksum and downloaded directly to your workstation for internal review before sharing.

### Command & Scope Matrix

| Domain | Scope | Commands Executed (`read-only`) |
| :--- | :--- | :--- |
| **Project Discovery** | All | `gcloud projects list`, `gcloud services list --enabled` |
| **FinOps & Billing** | Pkg A & B | `gcloud beta billing projects describe`, `gcloud recommender recommendations list` |
| **Compute & Containers** | Pkg A & B | `gcloud compute instances/disks/addresses list`, `gcloud container clusters list`, `gcloud run services list` |
| **IAM & Storage Posture** | Pkg B | `gcloud projects get-iam-policy`, `gcloud storage buckets list` (metadata only) |
| **Security Findings** | Pkg B | `gcloud scc findings list` (Active High/Critical findings) |
| **Databases & GenAI** | Pkg B | `gcloud sql instances list`, `gcloud alloydb clusters list`, `gcloud ai endpoints list` |
