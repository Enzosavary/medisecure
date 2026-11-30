#!/usr/bin/env bash
# Security log triage (same idea as Lecture 2, Challenge A).
# Usage: scripts/log_triage.sh [logs/security.log] [report.txt]
LOG="${1:-logs/security.log}"
OUT="${2:-triage_report.txt}"

if [ ! -f "$LOG" ] || [ ! -r "$LOG" ]; then
  echo "Error: log file '$LOG' not found or not readable" >&2
  exit 1
fi

{
  echo "=== MediSecure security log triage - $(date -u +%FT%TZ) ==="
  echo "Log file: $LOG"
  echo
  echo "Failed logins          : $(grep -c 'event=LOGIN_FAILED' "$LOG")"
  echo "Accounts locked        : $(grep -c 'event=ACCOUNT_LOCKED' "$LOG")"
  echo "Logins while locked    : $(grep -c 'event=LOGIN_BLOCKED_LOCKED' "$LOG")"
  echo "IP rate-limited        : $(grep -c 'event=LOGIN_RATE_LIMITED' "$LOG")"
  echo "Access denied (authz)  : $(grep -c 'event=ACCESS_DENIED' "$LOG")"
  echo "CSRF rejected          : $(grep -c 'event=CSRF_REJECTED' "$LOG")"
  echo "Data integrity alerts  : $(grep -c 'event=DATA_INTEGRITY_FAILURE' "$LOG")"
  echo
  echo "--- Top usernames targeted by failed logins ---"
  grep 'event=LOGIN_FAILED' "$LOG" | grep -o 'detail=username=[^ ]*' | sort | uniq -c | sort -rn | head -5
  echo
  echo "--- Source IPs of failures ---"
  grep 'outcome=failure' "$LOG" | grep -o 'ip=[^ ]*' | sort | uniq -c | sort -rn | head -5
  echo
  echo "--- Access-denied entries (who tried what) ---"
  grep 'event=ACCESS_DENIED' "$LOG" | tail -20
} > "$OUT"

cat "$OUT"
echo
echo "Report saved to $OUT"
