# Accmoveon Cloud Assessment Guide

Welcome to the **Accmoveon Technologies** automated telemetry collector. This utility collects read-only configuration metadata across your active GCP projects without making any changes to your environment.

---

## Step 1: Verify Your Active Identity

In the terminal below, confirm you are logged in with an account that holds read-only viewer permissions (`roles/viewer`, `roles/iam.securityReviewer`, `roles/recommender.viewer`, `roles/billing.viewer`):

```bash
gcloud auth list
