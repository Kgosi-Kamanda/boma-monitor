#!/bin/sh
# Deploy boma-watch to your Cloudflare account and connect Boma to it.
# Safe to re-run: existing secrets are kept unless you pass --new-secrets.
set -eu
cd "$(dirname "$0")"
BOMA="$(cd .. && pwd)"
ENV="$BOMA/.env"

npm install --silent
if ! npx wrangler whoami >/dev/null 2>&1; then
  # Two logins at once each open a consent page; approving the wrong one fails
  # with "CSRF value ... does not match". Only ever run one.
  if lsof -nP -iTCP:8976 -sTCP:LISTEN >/dev/null 2>&1; then
    echo "Another Cloudflare sign-in is already waiting (port 8976). Finish or close that one first."
    exit 1
  fi
  echo "Sign in to Cloudflare in the browser tab that opens. Close any older Cloudflare sign-in tabs first."
  echo "(If it fails in Brave, run: cd \"$(pwd)\" && npx wrangler login --browser=false  and open the link in Chrome.)"
  npx wrangler login
fi

touch "$ENV"; chmod 600 "$ENV"
get() { sed -n "s/^$1=//p" "$ENV" | tail -1; }
TOKEN="$(get BOMA_WATCH_TOKEN)"; TOPIC="$(get BOMA_NTFY_TOPIC)"
NEW=0
if [ -z "$TOKEN" ] || [ "${1:-}" = "--new-secrets" ]; then TOKEN="$(openssl rand -hex 32)"; NEW=1; fi
if [ -z "$TOPIC" ] || [ "${1:-}" = "--new-secrets" ]; then TOPIC="boma-$(openssl rand -hex 12)"; NEW=1; fi

echo "Deploying …"
OUT="$(npx wrangler deploy 2>&1)" || { echo "$OUT"; exit 1; }
URL="$(printf '%s\n' "$OUT" | grep -Eo 'https://[a-z0-9.-]+\.workers\.dev' | head -1)"
[ -n "$URL" ] || { echo "$OUT"; echo "Deployed, but couldn't find the workers.dev URL above."; exit 1; }

if [ "$NEW" = 1 ] || [ "${1:-}" = "--new-secrets" ]; then
  # Secrets go through a private temp file, never the command line.
  TMP="$(mktemp)"; chmod 600 "$TMP"
  printf '{"BOMA_TOKEN":"%s","NTFY_TOPIC":"%s"}' "$TOKEN" "$TOPIC" > "$TMP"
  npx wrangler secret bulk "$TMP" >/dev/null
  rm -f "$TMP"
  grep -v -E '^(BOMA_WATCH_TOKEN|BOMA_NTFY_TOPIC)=' "$ENV" > "$ENV.tmp" || true
  printf 'BOMA_WATCH_TOKEN=%s\nBOMA_NTFY_TOPIC=%s\n' "$TOKEN" "$TOPIC" >> "$ENV.tmp"
  mv "$ENV.tmp" "$ENV"; chmod 600 "$ENV"
fi

node "$BOMA/bin/boma.mjs" watch connect "$URL"
node "$BOMA/bin/boma.mjs" watch push
cat <<MSG

boma-watch is live at $URL and checks your sites every 5 minutes.

To get its alerts on your phone:
  1. Install the ntfy app (iOS App Store / Google Play).
  2. Tap +, and subscribe to this topic on ntfy.sh:

       $TOPIC

     Treat the name like a password: anyone who has it can read the alerts.
  3. Then run:  node "$BOMA/bin/boma.mjs" watch test
MSG
