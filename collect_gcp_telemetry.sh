#!/usr/bin/env bash
# ==============================================================================
# Accmoveon Technologies - Enterprise Zero-Access GCP Telemetry Collector
# Supports: Read-Only IAM | Non-Interactive Execution | Package A & B Scoping
# ==============================================================================
set -uo pipefail

# 1. Enforce strict non-interactive mode (prevents "(y/N)" prompts on disabled APIs)
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

PACKAGE="${1:-B}" # Default to Package B (Full Audit) if not passed
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUT_DIR="accmoveon_gcp_audit_pkg${PACKAGE}_${TIMESTAMP}"
mkdir -p "$OUT_DIR"
MANIFEST="$OUT_DIR/_audit_manifest.json"
ERROR_LOG="$OUT_DIR/execution_errors.log"

# Colors for clean client-facing terminal UX
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[1;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[OK]${NC}   $1"; }
log_skip() { echo -e "${YELLOW}[SKIP]${NC} $1"; }

# Initialize Manifest
cat <<EOF > "$MANIFEST"
{
  "vendor": "Accmoveon Technologies",
  "collector": "GCP-Enterprise-ReadOnly",
  "package_scope": "Package $PACKAGE",
  "timestamp_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "executor": "$(gcloud config get-value account 2>/dev/null || echo 'unknown')",
  "projects_scanned": []
}
EOF

# Helper: Check if API is enabled before calling (prevents noisy errors & delays)
is_api_enabled() {
  local proj="$1"
  local api="$2"
  echo "$ENABLED_APIS" | grep -q "^${api}$"
}

# Helper: Safe execution wrapper
safe_run() {
  local desc="$1"; local outfile="$2"; shift 2
  if "$@" > "$outfile" 2>>"$ERROR_LOG"; then
    log_ok "$desc"
  else
    log_skip "$desc (Insufficient read permissions or empty scope)"
    echo "[]" > "$outfile"
  fi
}

echo "======================================================================"
echo " Accmoveon Technologies | Enterprise Cloud Assessment Collector"
echo " Mode: Read-Only | Scope: Package $PACKAGE"
echo "======================================================================"

PROJECTS=$(gcloud projects list --filter="lifecycleState:ACTIVE" --format="value(projectId)" 2>>"$ERROR_LOG")

if [ -z "$PROJECTS" ]; then
  echo "No active projects found. Verify 'roles/viewer' or 'roles/browser' is assigned."
  exit 1
fi

for PROJ in $PROJECTS; do
  echo -e "\n----------------------------------------------------------------------"
  log_info "Scanning Project: $PROJ"
  P_DIR="$OUT_DIR/$PROJ"
  mkdir -p "$P_DIR"/{finops,inventory,security,databases,genai}

  # Fetch all enabled APIs in one fast call
  ENABLED_APIS=$(gcloud services list --project="$PROJ" --enabled --format="value(config.name)" 2>>"$ERROR_LOG" || true)
  echo "$ENABLED_APIS" > "$P_DIR/enabled_apis.txt"

  # ----------------------------------------------------------------------------
  # PACKAGE A & B: FinOps, Billing & Compute Inventory
  # ----------------------------------------------------------------------------
  if is_api_enabled "$PROJ" "cloudbilling.googleapis.com"; then
    safe_run "Billing Account Mapping" "$P_DIR/finops/billing_account.json" \
      gcloud beta billing projects describe "$PROJ" --format=json
  else
    log_skip "Billing API not enabled on $PROJ"
  fi

  if is_api_enabled "$PROJ" "compute.googleapis.com"; then
    safe_run "Compute Instances" "$P_DIR/inventory/compute_instances.json" \
      gcloud compute instances list --project="$PROJ" --format=json
    safe_run "Unattached Persistent Disks" "$P_DIR/inventory/unattached_disks.json" \
      gcloud compute disks list --project="$PROJ" --filter="-users:*" --format=json
    safe_run "Unused Static IPs" "$P_DIR/inventory/unused_ips.json" \
      gcloud compute addresses list --project="$PROJ" --filter="status=RESERVED" --format=json
    
    # Discover active zones & regions dynamically for accurate Recommender scanning
    ACTIVE_ZONES=$(gcloud compute instances list --project="$PROJ" --format="value(zone.basename())" 2>/dev/null | sort -u)
    ACTIVE_REGIONS=$(echo "$ACTIVE_ZONES" | sed 's/-[a-z]$//' | sort -u)
  else
    log_skip "Compute Engine API not enabled on $PROJ"
    ACTIVE_ZONES=""
    ACTIVE_REGIONS=""
  fi

  if is_api_enabled "$PROJ" "recommender.googleapis.com"; then
    # Zonal VM Right-sizing (only checks zones where VMs actually exist)
    echo "[]" > "$P_DIR/finops/MachineTypeRecommender.json"
    for ZONE in $ACTIVE_ZONES; do
      safe_run "VM Right-Sizing ($ZONE)" "$P_DIR/finops/vm_rec_${ZONE}.json" \
        gcloud recommender recommendations list --project="$PROJ" --location="$ZONE" \
        --recommender="google.compute.instance.MachineTypeRecommender" --format=json
    done

    # Regional CUD Recommendations
    for REGION in $ACTIVE_REGIONS; do
      safe_run "CUD Commitments ($REGION)" "$P_DIR/finops/cud_rec_${REGION}.json" \
        gcloud recommender recommendations list --project="$PROJ" --location="$REGION" \
        --recommender="google.compute.commitment.UsageCommitmentRecommender" --format=json
    done
  else
    log_skip "Recommender API not enabled on $PROJ (Skipping FinOps recommendations)"
  fi

  # Container & Serverless Inventory
  if is_api_enabled "$PROJ" "container.googleapis.com"; then
    safe_run "GKE Clusters" "$P_DIR/inventory/gke_clusters.json" \
      gcloud container clusters list --project="$PROJ" --format=json
  fi

  if is_api_enabled "$PROJ" "run.googleapis.com"; then
    safe_run "Cloud Run Services" "$P_DIR/inventory/cloud_run.json" \
      gcloud run services list --project="$PROJ" --platform=managed --format=json
  fi

  # ----------------------------------------------------------------------------
  # PACKAGE B ONLY: Deep Security, IAM, Databases & GenAI Architecture
  # ----------------------------------------------------------------------------
  if [ "$PACKAGE" == "B" ]; then
    safe_run "Project IAM Policy" "$P_DIR/security/iam_policy.json" \
      gcloud projects get-iam-policy "$PROJ" --format=json

    if is_api_enabled "$PROJ" "storage.googleapis.com"; then
      safe_run "GCS Buckets Security Posture" "$P_DIR/security/gcs_buckets.json" \
        gcloud storage buckets list --project="$PROJ" --format="json(name,location,storageClass,iamConfiguration)"
    fi

    if is_api_enabled "$PROJ" "securitycenter.googleapis.com"; then
      safe_run "SCC High/Critical Findings" "$P_DIR/security/scc_high_critical.json" \
        gcloud scc findings list "projects/$PROJ" \
        --filter='state="ACTIVE" AND (severity="HIGH" OR severity="CRITICAL")' --format=json
    else
      log_skip "Security Command Center API not enabled on $PROJ"
    fi

    if is_api_enabled "$PROJ" "sqladmin.googleapis.com"; then
      safe_run "Cloud SQL Instances" "$P_DIR/databases/cloudsql_instances.json" \
        gcloud sql instances list --project="$PROJ" --format=json
    fi

    if is_api_enabled "$PROJ" "alloydb.googleapis.com"; then
      safe_run "AlloyDB Clusters" "$P_DIR/databases/alloydb_clusters.json" \
        gcloud alloydb clusters list --project="$PROJ" --region=- --format=json
    fi

    if is_api_enabled "$PROJ" "aiplatform.googleapis.com"; then
      for AI_REG in us-central1 asia-south1 europe-west1; do
        safe_run "Vertex AI Endpoints ($AI_REG)" "$P_DIR/genai/vertex_endpoints_${AI_REG}.json" \
          gcloud ai endpoints list --project="$PROJ" --region="$AI_REG" --format=json
      done
    fi
  fi
done

# Package & Sign Output
ARCHIVE_NAME="${OUT_DIR}.tar.gz"
tar -czf "$ARCHIVE_NAME" "$OUT_DIR"
sha256sum "$ARCHIVE_NAME" > "${ARCHIVE_NAME}.sha256"

echo -e "\n======================================================================"
log_ok "Audit Collection Complete!"
echo " Archive  : $ARCHIVE_NAME"
echo " Checksum : ${ARCHIVE_NAME}.sha256"
echo "======================================================================"

# Auto-trigger Cloud Shell browser download if running inside Cloud Shell
if [ "${CLOUD_SHELL:-false}" == "true" ]; then
  log_info "Initiating automatic browser download..."
  cloudshell download "$ARCHIVE_NAME" "${ARCHIVE_NAME}.sha256"
fi
