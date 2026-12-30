#!/bin/sh
# Put the web page on Google Cloud Run. Run this in Google Cloud Shell, from this folder:
#   sh deploy.sh YOUR-PROJECT-ID
set -eu
PROJECT="${1:?Usage: sh deploy.sh YOUR-PROJECT-ID}"
REGION="${REGION:-australia-southeast1}"
RUNNER="website-threat-check@$PROJECT.iam.gserviceaccount.com"

gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com --project "$PROJECT"

# The page runs as its own account that has no permissions in your project.
gcloud iam service-accounts describe "$RUNNER" --project "$PROJECT" >/dev/null 2>&1 ||
  gcloud iam service-accounts create website-threat-check --display-name "Website Threat Check (no permissions)" --project "$PROJECT"

# One instance at most: it keeps the visitor limits correct and caps the cost.
gcloud run deploy website-threat-check --source . --project "$PROJECT" --region "$REGION" --allow-unauthenticated \
  --service-account "$RUNNER" --min-instances 0 --max-instances 1 --concurrency 20 --cpu 1 --memory 2Gi --timeout 90

URL=$(gcloud run services describe website-threat-check --project "$PROJECT" --region "$REGION" --format 'value(status.url)')
printf '\nYour checker is at %s\n\nOn your website, add a page called Website Threat Check with the address /website-threat-check.\nPaste this into an HTML section on it:\n\n' "$URL"
printf '<iframe src="%s" title="Website Threat Check" style="display:block;width:100%%;height:1000px;border:0"></iframe>\n' "$URL"
