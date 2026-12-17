#!/usr/bin/env bash
# ==============================================================================
# Accmoveon Technologies - Enterprise GCP Telemetry Collector
# Supports: Read-Only IAM + Optional Auto-Enable APIs | Package A & B Scoping
# ==============================================================================
set -uo pipefail

export CLOUDSDK_CORE_DISABLE_PROMPTS=1
export PYTHONWARNINGS="ignore"

# Set AUTO_ENABLE_APIS=true to attempt enabling required APIs before scanning
# (If running under strict read-only IAM without serviceUsageAdmin, it logs [SKIP] cleanly)
AUTO_ENABLE_APIS="${AUTO_ENABLE_APIS:-true}"

RAW_PKG="${1:-B}"
PACKAGE=$(echo "$RAW_PKG" | tr '[:lower:]' '[:upper:]')
if [[ "$PACKAGE" != "A" && "$PACKAGE" != "B" ]]; then
  echo "Invalid package '$RAW_PKG'. Use 'A' or 'B'. Defaulting to 'B'."
  PACKAGE="B"
fi

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUT_DIR="accmoveon_gcp_audit_pkg${PACKAGE}_${TIMESTAMP}"
mkdir -p "$OUT_DIR"
MANIFEST="$OUT_DIR/_audit_manifest.json"
ERROR_LOG="$OUT_DIR/execution_errors.log"
BILLING_CSV="$OUT_DIR/enterprise_gcp_billing.csv"
BILLING_HEADER_WRITTEN=false

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[1;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[OK]${NC}   $1"; }
log_skip() { echo -e "${YELLOW}[SKIP]${NC} $1"; }

EXECUTOR_ACCOUNT=$(gcloud config get-value account 2>/dev/null || echo 'unknown')
TIMESTAMP_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)

cat <<EOF > "$MANIFEST"
{
  "vendor": "Accmoveon Technologies",
  "collector": "GCP-Enterprise-ReadOnly",
  "package_scope": "Package $PACKAGE",
  "auto_enable_apis": $AUTO_ENABLE_APIS,
  "timestamp_utc": "$TIMESTAMP_UTC",
  "executor": "$EXECUTOR_ACCOUNT",
  "projects_scanned": []
}
EOF

is_api_enabled() {
  local api="$1"
  echo "$ENABLED_APIS" | grep -qx "$api"
}

ensure_api_enabled() {
  local proj="$1"
  local api="$2"

  if is_api_enabled "$api"; then
    return 0
  fi

  if [ "$AUTO_ENABLE_APIS" = "true" ]; then
    log_info "Enabling $api on $proj..."
    if gcloud services enable "$api" --project="$proj" --quiet >>"$ERROR_LOG" 2>&1; then
      log_ok "Enabled $api on $proj"
      ENABLED_APIS=$(printf "%s\n%s\n" "$ENABLED_APIS" "$api" | sort -u)
      echo "$ENABLED_APIS" > "$OUT_DIR/$proj/enabled_apis.txt"
      return 0
    else
      log_skip "Could not enable $api on $proj (Read-only IAM or billing constraint)"
      return 1
    fi
  fi

  return 1
}

safe_run() {
  local desc="$1"
  local outfile="$2"
  shift 2
  if "$@" > "$outfile" 2>>"$ERROR_LOG"; then
    log_ok "$desc"
  else
    log_skip "$desc (Insufficient read permissions, API disabled, or empty scope)"
    echo "[]" > "$outfile"
  fi
}

echo "======================================================================"
echo " Accmoveon Technologies | Enterprise Cloud Assessment Collector"
echo " Scope: Package $PACKAGE | Auto-Enable APIs: $AUTO_ENABLE_APIS"
echo "======================================================================"

PROJECTS=$(gcloud projects list --filter="lifecycleState:ACTIVE" --format="value(projectId)" 2>>"$ERROR_LOG" || true)

if [ -z "$PROJECTS" ]; then
  log_skip "No active projects found. Verify 'roles/viewer' or 'roles/browser' is assigned."
  exit 1
fi

if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import json, sys
manifest_path, projects = sys.argv[1], sys.argv[2:]
with open(manifest_path, "r", encoding="utf-8") as f:
    data = json.load(f)
data["projects_scanned"] = projects
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
' "$MANIFEST" $PROJECTS 2>>"$ERROR_LOG" || true
fi

for PROJ in $PROJECTS; do
  echo -e "\n----------------------------------------------------------------------"
  log_info "Scanning Project: $PROJ"
  P_DIR="$OUT_DIR/$PROJ"
  mkdir -p "$P_DIR"/{finops,inventory,security,databases,genai}

  ENABLED_APIS=$(gcloud services list --project="$PROJ" --enabled --format="value(config.name)" 2>>"$ERROR_LOG" || true)
  echo "$ENABLED_APIS" > "$P_DIR/enabled_apis.txt"

  # Ensure core Package A APIs are enabled if permitted
  for REQ_API in \
    "cloudbilling.googleapis.com" \
    "compute.googleapis.com" \
    "recommender.googleapis.com" \
    "bigquery.googleapis.com"; do
    ensure_api_enabled "$PROJ" "$REQ_API" || true
  done

  if [ "$PACKAGE" == "B" ]; then
    for PKG_B_API in \
      "storage.googleapis.com" \
      "sqladmin.googleapis.com" \
      "aiplatform.googleapis.com"; do
      ensure_api_enabled "$PROJ" "$PKG_B_API" || true
    done
  fi

  # --------------------------------------------------------------------------
  # PACKAGE A & B: FinOps, Billing Mapping & Compute/Serverless Inventory
  # --------------------------------------------------------------------------
  if is_api_enabled "cloudbilling.googleapis.com"; then
    safe_run "Billing Account Mapping" "$P_DIR/finops/billing_account.json" \
      gcloud beta billing projects describe "$PROJ" --format=json
  else
    log_skip "Billing API not enabled on $PROJ"
  fi

  ACTIVE_ZONES=""
  ACTIVE_REGIONS=""

  if is_api_enabled "compute.googleapis.com"; then
    safe_run "Compute Instances" "$P_DIR/inventory/compute_instances.json" \
      gcloud compute instances list --project="$PROJ" --format=json

    # Avoid 'filter key users not present' warning by filtering unattached disks in Python/JSON
    if gcloud compute disks list --project="$PROJ" --format=json > "$P_DIR/inventory/all_disks_raw.json" 2>>"$ERROR_LOG"; then
      python3 -c '
import json, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, encoding="utf-8") as f:
    disks = json.load(f)
unattached = [d for d in disks if not d.get("users")]
with open(dst, "w", encoding="utf-8") as f:
    json.dump(unattached, f, indent=2)
' "$P_DIR/inventory/all_disks_raw.json" "$P_DIR/inventory/unattached_disks.json" 2>>"$ERROR_LOG" && rm -f "$P_DIR/inventory/all_disks_raw.json"
      log_ok "Unattached Persistent Disks"
    else
      log_skip "Unattached Persistent Disks"
      echo "[]" > "$P_DIR/inventory/unattached_disks.json"
    fi

    safe_run "Unused Static IPs" "$P_DIR/inventory/unused_ips.json" \
      gcloud compute addresses list --project="$PROJ" --filter="status=RESERVED" --format=json

    ACTIVE_ZONES=$(gcloud compute instances list --project="$PROJ" --format="value(zone.basename())" 2>>"$ERROR_LOG" | sort -u || true)
    ACTIVE_REGIONS=$(echo "$ACTIVE_ZONES" | sed -E 's/-[a-z]+$//' | sort -u || true)
  else
    log_skip "Compute Engine API not enabled on $PROJ"
  fi

  if is_api_enabled "recommender.googleapis.com"; then
    if [ -n "$ACTIVE_ZONES" ]; then
      for ZONE in $ACTIVE_ZONES; do
        safe_run "VM Right-Sizing ($ZONE)" "$P_DIR/finops/vm_rec_${ZONE}.json" \
          gcloud recommender recommendations list --project="$PROJ" --location="$ZONE" \
          --recommender="google.compute.instance.MachineTypeRecommender" --format=json
      done
    else
      log_skip "No active VM zones on $PROJ for MachineTypeRecommender"
    fi

    if [ -n "$ACTIVE_REGIONS" ]; then
      for REGION in $ACTIVE_REGIONS; do
        safe_run "CUD Commitments ($REGION)" "$P_DIR/finops/cud_rec_${REGION}.json" \
          gcloud recommender recommendations list --project="$PROJ" --location="$REGION" \
          --recommender="google.compute.commitment.UsageCommitmentRecommender" --format=json
      done
    else
      log_skip "No active VM regions on $PROJ for UsageCommitmentRecommender"
    fi
  else
    log_skip "Recommender API not enabled on $PROJ"
  fi

  if is_api_enabled "container.googleapis.com"; then
    safe_run "GKE Clusters" "$P_DIR/inventory/gke_clusters.json" \
      gcloud container clusters list --project="$PROJ" --format=json
  fi

  if is_api_enabled "run.googleapis.com"; then
    safe_run "Cloud Run Services" "$P_DIR/inventory/cloud_run.json" \
      gcloud run services list --project="$PROJ" --platform=managed --format=json
  fi

  # --------------------------------------------------------------------------
  # BigQuery Detailed Billing Export
  # --------------------------------------------------------------------------
  if is_api_enabled "bigquery.googleapis.com" && command -v bq >/dev/null 2>&1; then
    DATASETS=$(bq --project_id="$PROJ" ls --format=json 2>>"$ERROR_LOG" | \
      { command -v jq >/dev/null 2>&1 && jq -r '.[].datasetReference.datasetId // empty' || true; })

    for DS in $DATASETS; do
      [ -z "$DS" ] && continue
      BILLING_TABLE=$(bq --project_id="$PROJ" ls "$DS" 2>>"$ERROR_LOG" | \
        grep -oE 'gcp_billing_export_resource_v1_[A-Za-z0-9_]+' | head -n 1 || true)

      if [ -n "$BILLING_TABLE" ]; then
        log_ok "Found Detailed Billing Export: ${PROJ}.${DS}.${BILLING_TABLE}"
        TMP_BILLING_CSV="$P_DIR/finops/billing_export_raw.csv"
        SQL_QUERY="SELECT
          project.id AS project_id,
          project.name AS project_name,
          service.description AS service_description,
          sku.description AS sku_description,
          IFNULL(resource.name, 'UNSPECIFIED') AS resource_name,
          IFNULL(location.region, 'global') AS region,
          TO_JSON_STRING(labels) AS labels,
          ROUND(SUM(usage.amount), 2) AS usage_amount,
          ANY_VALUE(usage.unit) AS usage_unit,
          ROUND(SUM(cost) + SUM(IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) c), 0)), 2) AS net_cost
        FROM \`${PROJ}.${DS}.${BILLING_TABLE}\`
        WHERE usage_start_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY)
        GROUP BY 1,2,3,4,5,6,7
        HAVING net_cost > 0
        ORDER BY net_cost DESC"

        if bq --project_id="$PROJ" query --use_legacy_sql=false --format=csv --max_rows=50000 "$SQL_QUERY" > "$TMP_BILLING_CSV" 2>>"$ERROR_LOG"; then
          if [ -s "$TMP_BILLING_CSV" ]; then
            if [ "$BILLING_HEADER_WRITTEN" = false ]; then
              head -n 1 "$TMP_BILLING_CSV" > "$BILLING_CSV"
              BILLING_HEADER_WRITTEN=true
            fi
            tail -n +2 "$TMP_BILLING_CSV" >> "$BILLING_CSV"
            log_ok "Appended billing rows from ${PROJ}.${DS}.${BILLING_TABLE}"
          fi
        else
          log_skip "Failed querying billing table ${PROJ}.${DS}.${BILLING_TABLE} (Check BigQuery permissions)"
        fi
        break
      fi
    done
  fi

  # --------------------------------------------------------------------------
  # PACKAGE B ONLY: Security, IAM, Databases & GenAI Architecture
  # --------------------------------------------------------------------------
  if [ "$PACKAGE" == "B" ]; then
    safe_run "Project IAM Policy" "$P_DIR/security/iam_policy.json" \
      gcloud projects get-iam-policy "$PROJ" --format=json

    if is_api_enabled "storage.googleapis.com"; then
      safe_run "GCS Buckets Security Posture" "$P_DIR/security/gcs_buckets.json" \
        gcloud storage buckets list --project="$PROJ" --format="json(name,location,storageClass,iamConfiguration)"
    fi

    if is_api_enabled "securitycenter.googleapis.com"; then
      safe_run "SCC High/Critical Findings" "$P_DIR/security/scc_high_critical.json" \
        gcloud scc findings list "projects/$PROJ" \
        --filter='state="ACTIVE" AND (severity="HIGH" OR severity="CRITICAL")' --format=json
    else
      log_skip "Security Command Center API not enabled on $PROJ"
    fi

    if is_api_enabled "sqladmin.googleapis.com"; then
      safe_run "Cloud SQL Instances" "$P_DIR/databases/cloudsql_instances.json" \
        gcloud sql instances list --project="$PROJ" --format=json
    fi

    if is_api_enabled "alloydb.googleapis.com"; then
      safe_run "AlloyDB Clusters" "$P_DIR/databases/alloydb_clusters.json" \
        gcloud alloydb clusters list --project="$PROJ" --region=- --format=json
    fi

    if is_api_enabled "aiplatform.googleapis.com"; then
      for AI_REG in us-central1 asia-south1 europe-west1; do
        safe_run "Vertex AI Endpoints ($AI_REG)" "$P_DIR/genai/vertex_endpoints_${AI_REG}.json" \
          gcloud ai endpoints list --project="$PROJ" --region="$AI_REG" --format=json
      done
    fi
  fi
done

ARCHIVE_NAME="${OUT_DIR}.tar.gz"
tar -czf "$ARCHIVE_NAME" "$OUT_DIR"
sha256sum "$ARCHIVE_NAME" > "${ARCHIVE_NAME}.sha256"

echo -e "\n======================================================================"
log_ok "Audit Collection Complete!"
echo " Archive  : $ARCHIVE_NAME"
echo " Checksum : ${ARCHIVE_NAME}.sha256"
echo "======================================================================"

if [ "${CLOUD_SHELL:-false}" == "true" ]; then
  log_info "Initiating automatic browser download..."
  cloudshell download "$ARCHIVE_NAME" "${ARCHIVE_NAME}.sha256" || true
fi
