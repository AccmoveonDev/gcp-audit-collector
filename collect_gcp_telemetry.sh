#!/usr/bin/env bash
# ==============================================================================
# Accmoveon Technologies - Enterprise GCP Telemetry Collector (v2.1)
# Supports: Read-Only IAM + Optional Auto-Enable APIs | Package A & B Scoping
# ==============================================================================
set -uo pipefail

export CLOUDSDK_CORE_DISABLE_PROMPTS=1
export PYTHONWARNINGS="ignore"

# Toggle auto-enablement of APIs (if read-only IAM lacks serviceusage.services.enable, it skips cleanly)
AUTO_ENABLE_APIS="${AUTO_ENABLE_APIS:-true}"

# Default regions & zones when a project has no active VMs or no region is specified
DEFAULT_REGIONS="${DEFAULT_REGIONS:-asia-south1 us-central1 europe-west1}"
DEFAULT_ZONES="${DEFAULT_ZONES:-asia-south1-a asia-south1-b us-central1-a europe-west1-b}"
BILLING_LOOKBACK_DAYS="${BILLING_LOOKBACK_DAYS:-30}"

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

touch "$ERROR_LOG"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[1;34m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok()   { echo -e "${GREEN}[OK]${NC}   $1"; }
log_skip() { echo -e "${YELLOW}[SKIP]${NC} $1"; }

EXECUTOR_ACCOUNT=$(gcloud config get-value account 2>>"$ERROR_LOG" || echo 'unknown')
TIMESTAMP_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)

cat <<EOF > "$MANIFEST"
{
  "vendor": "Accmoveon Technologies",
  "collector": "GCP-Enterprise-ReadOnly",
  "version": "2.1",
  "package_scope": "Package $PACKAGE",
  "auto_enable_apis": $AUTO_ENABLE_APIS,
  "billing_lookback_days": $BILLING_LOOKBACK_DAYS,
  "default_regions": "$DEFAULT_REGIONS",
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
    if [ ! -s "$outfile" ]; then
      echo "[]" > "$outfile"
    fi
    log_ok "$desc"
  else
    log_skip "$desc (Insufficient read permissions, API disabled, or empty scope)"
    echo "[]" > "$outfile"
  fi
}

echo "======================================================================"
echo " Accmoveon Technologies | Enterprise Cloud Assessment Collector v2.1"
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

# Discover BigQuery Detailed Billing Export table(s) across accessible projects once
BILLING_EXPORT_FQN=""
if command -v bq >/dev/null 2>&1; then
  for B_PROJ in $PROJECTS; do
    B_ENABLED=$(gcloud services list --project="$B_PROJ" --enabled --format="value(config.name)" 2>>"$ERROR_LOG" || true)
    if echo "$B_ENABLED" | grep -qx "bigquery.googleapis.com"; then
      DS_LIST=$(bq --project_id="$B_PROJ" ls --format=json 2>>"$ERROR_LOG" | python3 -c '
import sys, json
try:
    rows = json.load(sys.stdin)
    for r in rows:
        ds = r.get("datasetReference", {}).get("datasetId")
        if ds:
            print(ds)
except Exception:
    pass
' 2>>"$ERROR_LOG" || true)
      for DS in $DS_LIST; do
        TBL=$(bq --project_id="$B_PROJ" ls "$DS" 2>>"$ERROR_LOG" | grep -oE 'gcp_billing_export_resource_v1_[A-Za-z0-9_]+' | head -n 1 || true)
        if [ -n "$TBL" ]; then
          BILLING_EXPORT_FQN="${B_PROJ}.${DS}.${TBL}"
          log_ok "Located BigQuery Detailed Billing Export: $BILLING_EXPORT_FQN"
          break 2
        fi
      done
    fi
  done
fi

for PROJ in $PROJECTS; do
  echo -e "\n----------------------------------------------------------------------"
  log_info "Scanning Project: $PROJ"
  P_DIR="$OUT_DIR/$PROJ"
  mkdir -p "$P_DIR"/{finops,inventory,security,databases,genai}

  # Always initialize billing_export_raw.csv with standard header
  RAW_BILLING_FILE="$P_DIR/finops/billing_export_raw.csv"
  echo "project_id,project_name,service_description,sku_description,resource_name,region,labels,usage_amount,usage_unit,net_cost" > "$RAW_BILLING_FILE"

  ENABLED_APIS=$(gcloud services list --project="$PROJ" --enabled --format="value(config.name)" 2>>"$ERROR_LOG" || true)
  echo "$ENABLED_APIS" > "$P_DIR/enabled_apis.txt"

  # Ensure core APIs are enabled if permitted
  for REQ_API in \
    "cloudbilling.googleapis.com" \
    "compute.googleapis.com" \
    "recommender.googleapis.com" \
    "pubsub.googleapis.com" \
    "storage.googleapis.com" \
    "aiplatform.googleapis.com" \
    "cloudfunctions.googleapis.com" \
    "artifactregistry.googleapis.com"; do
    ensure_api_enabled "$PROJ" "$REQ_API" || true
  done

  if [ "$PACKAGE" == "B" ]; then
    for PKG_B_API in \
      "sqladmin.googleapis.com" ; do
      ensure_api_enabled "$PROJ" "$PKG_B_API" || true
    done
  fi

  # --------------------------------------------------------------------------
  # 1. Billing Mapping & BigQuery Resource-Level Cost Export
  # --------------------------------------------------------------------------
  if is_api_enabled "cloudbilling.googleapis.com"; then
    safe_run "Billing Account Mapping" "$P_DIR/finops/billing_account.json" \
      gcloud beta billing projects describe "$PROJ" --format=json
  else
    log_skip "Billing API not enabled on $PROJ"
  fi

  if [ -n "$BILLING_EXPORT_FQN" ] && command -v bq >/dev/null 2>&1; then
    SQL_QUERY="SELECT
      project.id AS project_id,
      project.name AS project_name,
      service.description AS service_description,
      sku.description AS sku_description,
      IFNULL(resource.name, 'UNSPECIFIED') AS resource_name,
      IFNULL(location.region, 'global') AS region,
      REPLACE(TO_JSON_STRING(labels), '\"', '\"\"') AS labels,
      ROUND(SUM(usage.amount), 2) AS usage_amount,
      ANY_VALUE(usage.unit) AS usage_unit,
      ROUND(SUM(cost) + SUM(IFNULL((SELECT SUM(c.amount) FROM UNNEST(credits) c), 0)), 2) AS net_cost
    FROM \`${BILLING_EXPORT_FQN}\`
    WHERE project.id = '${PROJ}'
      AND usage_start_time >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL ${BILLING_LOOKBACK_DAYS} DAY)
    GROUP BY 1,2,3,4,5,6,7
    HAVING net_cost > 0
    ORDER BY net_cost DESC"

    TMP_BQ_OUT="$P_DIR/finops/.bq_tmp.csv"
    if bq --project_id="${BILLING_EXPORT_FQN%%.*}" query --use_legacy_sql=false --format=csv --max_rows=50000 "$SQL_QUERY" > "$TMP_BQ_OUT" 2>>"$ERROR_LOG"; then
      if [ -s "$TMP_BQ_OUT" ] && [ "$(wc -l < "$TMP_BQ_OUT")" -gt 1 ]; then
        cp "$TMP_BQ_OUT" "$RAW_BILLING_FILE"
        log_ok "Exported $(($(wc -l < "$RAW_BILLING_FILE") - 1)) billing rows to $RAW_BILLING_FILE"
        if [ "$BILLING_HEADER_WRITTEN" = false ]; then
          head -n 1 "$RAW_BILLING_FILE" > "$BILLING_CSV"
          BILLING_HEADER_WRITTEN=true
        fi
        tail -n +2 "$RAW_BILLING_FILE" >> "$BILLING_CSV"
      else
        log_skip "No billed usage rows for project $PROJ in last ${BILLING_LOOKBACK_DAYS} days"
      fi
    else
      log_skip "BigQuery billing query failed for $PROJ (Check bigquery.jobs.create / dataViewer permissions)"
    fi
    rm -f "$TMP_BQ_OUT"
  else
    log_skip "BigQuery Detailed Billing Export not found; header written to $RAW_BILLING_FILE (will synthesize inventory baseline)"
  fi

  # --------------------------------------------------------------------------
  # 2. Compute, Disks, Static IPs (Unattached/Without VMs), VPC & Subnets
  # --------------------------------------------------------------------------
  DISCOVERED_ZONES=""
  DISCOVERED_REGIONS=""

  if is_api_enabled "compute.googleapis.com"; then
    safe_run "Compute Instances" "$P_DIR/inventory/compute_instances.json" \
      gcloud compute instances list --project="$PROJ" --format=json

    # All disks + unattached disks (no attached users)
    if gcloud compute disks list --project="$PROJ" --format=json > "$P_DIR/inventory/all_disks.json" 2>>"$ERROR_LOG"; then
      python3 -c '
import json, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src, encoding="utf-8") as f:
    disks = json.load(f)
unattached = [d for d in disks if not d.get("users")]
with open(dst, "w", encoding="utf-8") as f:
    json.dump(unattached, f, indent=2)
' "$P_DIR/inventory/all_disks.json" "$P_DIR/inventory/unattached_disks.json" 2>>"$ERROR_LOG"
      log_ok "Unattached Persistent Disks ($(python3 -c 'import json; print(len(json.load(open("'"$P_DIR/inventory/unattached_disks.json"'"))))' 2>/dev/null || echo 0) found)"
    else
      echo "[]" > "$P_DIR/inventory/all_disks.json"
      echo "[]" > "$P_DIR/inventory/unattached_disks.json"
      log_skip "Compute Disks list"
    fi

    # All static/allocated addresses + explicit IPs without VMs / unattached
    if gcloud compute addresses list --project="$PROJ" --format=json > "$P_DIR/inventory/all_addresses.json" 2>>"$ERROR_LOG"; then
      python3 -c '
import json, sys
src, dst_unused, dst_no_vm = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, encoding="utf-8") as f:
    addrs = json.load(f)
unused = [a for a in addrs if a.get("status") == "RESERVED" and not a.get("users")]
no_vm = [
    a for a in addrs
    if not any("/instances/" in u for u in a.get("users", []))
]
with open(dst_unused, "w", encoding="utf-8") as f:
    json.dump(unused, f, indent=2)
with open(dst_no_vm, "w", encoding="utf-8") as f:
    json.dump(no_vm, f, indent=2)
' "$P_DIR/inventory/all_addresses.json" "$P_DIR/inventory/unused_ips.json" "$P_DIR/inventory/static_ips_without_vms.json" 2>>"$ERROR_LOG"
      log_ok "Static IPs & Unattached/No-VM IPs"
    else
      echo "[]" > "$P_DIR/inventory/all_addresses.json"
      echo "[]" > "$P_DIR/inventory/unused_ips.json"
      echo "[]" > "$P_DIR/inventory/static_ips_without_vms.json"
      log_skip "Compute Addresses list"
    fi

    safe_run "VPC Networks" "$P_DIR/inventory/vpc_networks.json" \
      gcloud compute networks list --project="$PROJ" --format=json
    safe_run "VPC Subnets" "$P_DIR/inventory/vpc_subnets.json" \
      gcloud compute networks subnets list --project="$PROJ" --format=json

    VM_ZONES=$(gcloud compute instances list --project="$PROJ" --format="value(zone.basename())" 2>>"$ERROR_LOG" | sort -u || true)
    DISK_ZONES=$(python3 -c '
import json
try:
    for d in json.load(open("'"$P_DIR/inventory/all_disks.json"'")):
        z = d.get("zone", "").split("/")[-1]
        if z: print(z)
except Exception: pass
' 2>>"$ERROR_LOG" | sort -u || true)
    DISCOVERED_ZONES=$(printf "%s\n%s\n" "$VM_ZONES" "$DISK_ZONES" | sed '/^$/d' | sort -u || true)

    IP_REGS=$(python3 -c '
import json
try:
    for a in json.load(open("'"$P_DIR/inventory/all_addresses.json"'")):
        r = a.get("region", "").split("/")[-1]
        if r: print(r)
except Exception: pass
' 2>>"$ERROR_LOG" | sort -u || true)
    ZONE_REGS=$(echo "$DISCOVERED_ZONES" | sed -E 's/-[a-z0-9]+$//' | sed '/^$/d' | sort -u || true)
    DISCOVERED_REGIONS=$(printf "%s\n%s\n" "$ZONE_REGS" "$IP_REGS" | sed '/^$/d' | sort -u || true)
  else
    log_skip "Compute Engine API not enabled on $PROJ"
  fi

  # --------------------------------------------------------------------------
  # 3. Cloud Run, GKE, Cloud Functions, Artifact Registry & Pub/Sub
  # --------------------------------------------------------------------------
  if is_api_enabled "run.googleapis.com"; then
    safe_run "Cloud Run Services" "$P_DIR/inventory/cloud_run.json" \
      gcloud run services list --project="$PROJ" --platform=managed --format=json
    safe_run "Cloud Run Jobs" "$P_DIR/inventory/cloud_run_jobs.json" \
      gcloud run jobs list --project="$PROJ" --format=json

    RUN_REGS=$(python3 -c '
import json
try:
    for s in json.load(open("'"$P_DIR/inventory/cloud_run.json"'")):
        r = s.get("metadata", {}).get("labels", {}).get("cloud.googleapis.com/location") or s.get("region", "")
        if r: print(r)
except Exception: pass
' 2>>"$ERROR_LOG" | sort -u || true)
    DISCOVERED_REGIONS=$(printf "%s\n%s\n" "$DISCOVERED_REGIONS" "$RUN_REGS" | sed '/^$/d' | sort -u || true)
  fi

  if is_api_enabled "container.googleapis.com"; then
    safe_run "GKE Clusters" "$P_DIR/inventory/gke_clusters.json" \
      gcloud container clusters list --project="$PROJ" --format=json
    GKE_LOCS=$(python3 -c '
import json
try:
    for c in json.load(open("'"$P_DIR/inventory/gke_clusters.json"'")):
        loc = c.get("location", "")
        if loc: print(loc.split("-")[0] + "-" + loc.split("-")[1] if len(loc.split("-")) >= 2 else loc)
except Exception: pass
' 2>>"$ERROR_LOG" | sort -u || true)
    DISCOVERED_REGIONS=$(printf "%s\n%s\n" "$DISCOVERED_REGIONS" "$GKE_LOCS" | sed '/^$/d' | sort -u || true)
  fi

  if is_api_enabled "cloudfunctions.googleapis.com"; then
    safe_run "Cloud Functions" "$P_DIR/inventory/cloud_functions.json" \
      gcloud functions list --project="$PROJ" --format=json
  fi

  if is_api_enabled "artifactregistry.googleapis.com"; then
    safe_run "Artifact Registry Repositories" "$P_DIR/inventory/artifact_repositories.json" \
      gcloud artifacts repositories list --project="$PROJ" --format=json
  fi

  if is_api_enabled "pubsub.googleapis.com"; then
    safe_run "Pub/Sub Topics" "$P_DIR/inventory/pubsub_topics.json" \
      gcloud pubsub topics list --project="$PROJ" --format=json
    safe_run "Pub/Sub Subscriptions" "$P_DIR/inventory/pubsub_subscriptions.json" \
      gcloud pubsub subscriptions list --project="$PROJ" --format=json
  fi

  if is_api_enabled "storage.googleapis.com"; then
    safe_run "GCS Buckets Posture" "$P_DIR/security/gcs_buckets.json" \
      gcloud storage buckets list --project="$PROJ" --format="json(name,location,storageClass,iamConfiguration)"
  fi

  # Apply default zones/regions if none were discovered (ensures recommender & CUD files are generated)
  TARGET_ZONES="${DISCOVERED_ZONES:-$DEFAULT_ZONES}"
  TARGET_REGIONS="${DISCOVERED_REGIONS:-$DEFAULT_REGIONS}"

  # --------------------------------------------------------------------------
  # 4. Recommender APIs (VM Right-Sizing, Idle Disks, Idle IPs, CUDs)
  # --------------------------------------------------------------------------
  if is_api_enabled "recommender.googleapis.com"; then
    for ZONE in $TARGET_ZONES; do
      safe_run "VM Right-Sizing ($ZONE)" "$P_DIR/finops/vm_rec_${ZONE}.json" \
        gcloud recommender recommendations list --project="$PROJ" --location="$ZONE" \
        --recommender="google.compute.instance.MachineTypeRecommender" --format=json
      safe_run "Idle Disks Rec ($ZONE)" "$P_DIR/finops/idle_disk_rec_${ZONE}.json" \
        gcloud recommender recommendations list --project="$PROJ" --location="$ZONE" \
        --recommender="google.compute.disk.IdleResourceRecommender" --format=json
    done

    for REGION in $TARGET_REGIONS; do
      safe_run "CUD Commitments ($REGION)" "$P_DIR/finops/cud_rec_${REGION}.json" \
        gcloud recommender recommendations list --project="$PROJ" --location="$REGION" \
        --recommender="google.compute.commitment.UsageCommitmentRecommender" --format=json
      safe_run "Idle IP Rec ($REGION)" "$P_DIR/finops/idle_ip_rec_${REGION}.json" \
        gcloud recommender recommendations list --project="$PROJ" --location="$REGION" \
        --recommender="google.compute.address.IdleResourceRecommender" --format=json
    done
  else
    log_skip "Recommender API not enabled on $PROJ; writing empty default recommendation files"
    for ZONE in $TARGET_ZONES; do
      echo "[]" > "$P_DIR/finops/vm_rec_${ZONE}.json"
      echo "[]" > "$P_DIR/finops/idle_disk_rec_${ZONE}.json"
    done
    for REGION in $TARGET_REGIONS; do
      echo "[]" > "$P_DIR/finops/cud_rec_${REGION}.json"
      echo "[]" > "$P_DIR/finops/idle_ip_rec_${REGION}.json"
    done
  fi

  # --------------------------------------------------------------------------
  # 5. GenAI / Vertex AI Telemetry (Endpoints, Models, Index Endpoints)
  # --------------------------------------------------------------------------
  AI_REGIONS="${DISCOVERED_REGIONS:-$DEFAULT_REGIONS}"
  if is_api_enabled "aiplatform.googleapis.com"; then
    for AI_REG in $AI_REGIONS; do
      safe_run "Vertex AI Endpoints ($AI_REG)" "$P_DIR/genai/vertex_endpoints_${AI_REG}.json" \
        gcloud ai endpoints list --project="$PROJ" --region="$AI_REG" --format=json
      safe_run "Vertex AI Models ($AI_REG)" "$P_DIR/genai/vertex_models_${AI_REG}.json" \
        gcloud ai models list --project="$PROJ" --region="$AI_REG" --format=json
      safe_run "Vertex AI Index Endpoints ($AI_REG)" "$P_DIR/genai/vertex_index_endpoints_${AI_REG}.json" \
        gcloud ai index-endpoints list --project="$PROJ" --region="$AI_REG" --format=json
    done
  else
    log_skip "Vertex AI (aiplatform.googleapis.com) not enabled on $PROJ; writing default empty GenAI files"
    for AI_REG in $AI_REGIONS; do
      echo "[]" > "$P_DIR/genai/vertex_endpoints_${AI_REG}.json"
      echo "[]" > "$P_DIR/genai/vertex_models_${AI_REG}.json"
      echo "[]" > "$P_DIR/genai/vertex_index_endpoints_${AI_REG}.json"
    done
  fi

  # Build GenAI folder summary & zero-PII agentic trace schema reference
  python3 -c '
import glob, json, os, sys
p_dir, proj = sys.argv[1], sys.argv[2]
genai_dir = os.path.join(p_dir, "genai")
endpoints, models, indexes = [], [], []
for f in glob.glob(os.path.join(genai_dir, "vertex_endpoints_*.json")):
    try: endpoints.extend(json.load(open(f, encoding="utf-8")))
    except Exception: pass
for f in glob.glob(os.path.join(genai_dir, "vertex_models_*.json")):
    try: models.extend(json.load(open(f, encoding="utf-8")))
    except Exception: pass
for f in glob.glob(os.path.join(genai_dir, "vertex_index_endpoints_*.json")):
    try: indexes.extend(json.load(open(f, encoding="utf-8")))
    except Exception: pass

summary = {
    "project_id": proj,
    "vertex_ai_endpoints_count": len(endpoints),
    "vertex_ai_models_count": len(models),
    "vertex_ai_index_endpoints_count": len(indexes),
    "agentic_runtime_telemetry_required_file": "enterprise_agentic_telemetry.json",
    "note": "Populate enterprise_agentic_telemetry.json from LLM gateway/observability traces (zero PII) for token, cache, retry, and model routing analysis."
}
with open(os.path.join(genai_dir, "genai_inventory_summary.json"), "w", encoding="utf-8") as out:
    json.dump(summary, out, indent=2)
' "$P_DIR" "$PROJ" 2>>"$ERROR_LOG" || true

  # --------------------------------------------------------------------------
  # 6. PACKAGE B ONLY: IAM Policy, Security Command Center & Databases
  # --------------------------------------------------------------------------
  if [ "$PACKAGE" == "B" ]; then
    safe_run "Project IAM Policy" "$P_DIR/security/iam_policy.json" \
      gcloud projects get-iam-policy "$PROJ" --format=json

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
  fi
done

# ------------------------------------------------------------------------------
# 7. Build Enriched enterprise_gcp_billing.csv (Billing + IAM/Security + Assets)
# ------------------------------------------------------------------------------
python3 -c '
import csv, glob, json, os, sys

out_dir, billing_csv = sys.argv[1], sys.argv[2]
fieldnames = [
    "record_id", "project_id", "project_name", "service_description",
    "sku_description", "resource_name", "region", "iam_principal",
    "iam_role", "public_or_exposure", "labels", "usage_amount",
    "usage_unit", "net_cost", "data_source"
]

rows_out = []
rec_idx = 1

# Collect IAM & bucket posture per project
proj_iam = {}
public_buckets = set()
for entry in sorted(os.listdir(out_dir)):
    p_path = os.path.join(out_dir, entry)
    if not os.path.isdir(p_path) or entry.startswith("_"):
        continue
    iam_path = os.path.join(p_path, "security", "iam_policy.json")
    if os.path.exists(iam_path):
        try:
            pol = json.load(open(iam_path, encoding="utf-8"))
            bindings = pol.get("bindings", [])
            if bindings:
                top = bindings[0]
                member = (top.get("members") or ["NONE"])[0]
                proj_iam[entry] = (member, top.get("role", "NONE"))
        except Exception:
            pass
    gcs_path = os.path.join(p_path, "security", "gcs_buckets.json")
    if os.path.exists(gcs_path):
        try:
            for b in json.load(open(gcs_path, encoding="utf-8")):
                pap = (b.get("iamConfiguration") or {}).get("publicAccessPrevention", "")
                if pap != "enforced" and b.get("name"):
                    public_buckets.add(b["name"])
        except Exception:
            pass

# 1) Consume any rows exported from BigQuery billing
bq_rows_found = 0
for raw_f in sorted(glob.glob(os.path.join(out_dir, "*", "finops", "billing_export_raw.csv"))):
    with open(raw_f, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            if not r.get("project_id"):
                continue
            bq_rows_found += 1
            pid = r["project_id"]
            res = r.get("resource_name", "UNSPECIFIED")
            principal, role = proj_iam.get(pid, ("NONE", "NONE"))
            exposure = "NONE"
            if any(b and b in res for b in public_buckets):
                principal = "allUsers"
                role = "roles/storage.objectViewer"
                exposure = "PUBLIC_ACCESS"
            elif "nat" in res.lower() or "egress" in (r.get("sku_description") or "").lower():
                exposure = "HIGH_EGRESS"
            rows_out.append({
                "record_id": f"GCP-{rec_idx:03d}",
                "project_id": pid,
                "project_name": r.get("project_name", pid),
                "service_description": r.get("service_description", ""),
                "sku_description": r.get("sku_description", ""),
                "resource_name": res,
                "region": r.get("region", "global"),
                "iam_principal": principal,
                "iam_role": role,
                "public_or_exposure": exposure,
                "labels": r.get("labels", "{}"),
                "usage_amount": r.get("usage_amount", "0"),
                "usage_unit": r.get("usage_unit", ""),
                "net_cost": r.get("net_cost", "0"),
                "data_source": "bigquery_billing_export"
            })
            rec_idx += 1

# 2) If BigQuery billing export had no rows, build resource inventory records so Package A/B has structured items
if bq_rows_found == 0:
    for entry in sorted(os.listdir(out_dir)):
        p_path = os.path.join(out_dir, entry)
        if not os.path.isdir(p_path) or entry.startswith("_"):
            continue
        principal, role = proj_iam.get(entry, ("NONE", "NONE"))
        inv_dir = os.path.join(p_path, "inventory")

        # Cloud Run services
        cr_file = os.path.join(inv_dir, "cloud_run.json")
        if os.path.exists(cr_file):
            try:
                for svc in json.load(open(cr_file, encoding="utf-8")):
                    meta = svc.get("metadata", {})
                    name = meta.get("name", "cloud-run-service")
                    reg = meta.get("labels", {}).get("cloud.googleapis.com/location", "global")
                    rows_out.append({
                        "record_id": f"GCP-{rec_idx:03d}",
                        "project_id": entry,
                        "project_name": entry,
                        "service_description": "Cloud Run",
                        "sku_description": "Cloud Run Service (Inventory)",
                        "resource_name": name,
                        "region": reg,
                        "iam_principal": principal,
                        "iam_role": role,
                        "public_or_exposure": "NONE",
                        "labels": json.dumps(meta.get("labels", {})),
                        "usage_amount": "1",
                        "usage_unit": "service",
                        "net_cost": "0.00",
                        "data_source": "inventory_fallback"
                    })
                    rec_idx += 1
            except Exception:
                pass

        # Static IPs without VMs
        ip_file = os.path.join(inv_dir, "static_ips_without_vms.json")
        if os.path.exists(ip_file):
            try:
                for ip in json.load(open(ip_file, encoding="utf-8")):
                    reg = ip.get("region", "global").split("/")[-1]
                    rows_out.append({
                        "record_id": f"GCP-{rec_idx:03d}",
                        "project_id": entry,
                        "project_name": entry,
                        "service_description": "Compute Engine",
                        "sku_description": f"Static IP ({ip.get(\"status\", \"RESERVED\")})",
                        "resource_name": ip.get("name", "ip-address"),
                        "region": reg,
                        "iam_principal": principal,
                        "iam_role": role,
                        "public_or_exposure": "UNATTACHED_IP",
                        "labels": "{}",
                        "usage_amount": "720",
                        "usage_unit": "hour",
                        "net_cost": "0.00",
                        "data_source": "inventory_fallback"
                    })
                    rec_idx += 1
            except Exception:
                pass

        # Unattached disks
        dk_file = os.path.join(inv_dir, "unattached_disks.json")
        if os.path.exists(dk_file):
            try:
                for dk in json.load(open(dk_file, encoding="utf-8")):
                    zone = dk.get("zone", "").split("/")[-1]
                    reg = "-".join(zone.split("-")[:2]) if "-" in zone else "global"
                    rows_out.append({
                        "record_id": f"GCP-{rec_idx:03d}",
                        "project_id": entry,
                        "project_name": entry,
                        "service_description": "Compute Engine",
                        "sku_description": "Unattached Persistent Disk",
                        "resource_name": dk.get("name", "disk"),
                        "region": reg,
                        "iam_principal": principal,
                        "iam_role": role,
                        "public_or_exposure": "UNATTACHED_DISK",
                        "labels": json.dumps(dk.get("labels", {})),
                        "usage_amount": str(dk.get("sizeGb", "0")),
                        "usage_unit": "gibibyte",
                        "net_cost": "0.00",
                        "data_source": "inventory_fallback"
                    })
                    rec_idx += 1
            except Exception:
                pass

with open(billing_csv, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows_out)
' "$OUT_DIR" "$BILLING_CSV" 2>>"$ERROR_LOG" && log_ok "Generated $BILLING_CSV" || log_skip "Failed generating $BILLING_CSV"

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
