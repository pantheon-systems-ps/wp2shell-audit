#!/usr/bin/env bash
# wp2shell-audit.sh — checks a site's logs, DB, and core file integrity for
# the IOCs confirmed during a prior wp2shell (CVE-2026-60137 / CVE-2026-63030)
# incident investigation, and writes the full findings to a local markdown
# file. Read-only — see wp2shell-cleanup.sh for the destructive follow-up.
#
# Core file integrity (`wp core verify-checksums`) is included despite
# Pantheon's immutable container architecture: that immutability only
# applies to Live/Test/Dev's runtime filesystem, not to code committed
# through Git, and not at all to a site running in SFTP mode, where Dev is
# fully writable. A webshell/tampered-core-file written via either path gets
# deployed like any other legitimate commit — this check catches that class
# of persistence that the log/DB checks below can't see directly.
#
# Usage:
#   ./wp2shell-audit.sh --site SITE.ENV --output /path/to/dir
#   ./wp2shell-audit.sh --logs /path/to/log/dir --wp "wp" --output /path/to/dir
#   ./wp2shell-audit.sh --site SITE.ENV --stdout
#
# --site    Fetches logs directly (rsync over SSH) from EVERY appserver
#           backing SITE.ENV, and runs DB checks via `terminus wp SITE.ENV
#           --`. Requires Terminus auth already set up, plus `dig`, `rsync`,
#           `nc`, and `ssh` — standard tools, no Terminus plugin needed.
#           Does NOT use terminus-site-debug's `logs:get` — that plugin
#           rsyncs directly to a resolved appserver IP, but Pantheon's SSH
#           gateway routes by hostname, so that connection has been observed
#           to fail outright (confirmed directly: exit 255 on every retry,
#           against a real site) regardless of host-key trust. An
#           environment can also be backed by many appserver containers at
#           once (confirmed directly: one real site resolved to 16 distinct
#           IPs), each holding a different slice of traffic and log-rotation
#           history — fetching from only one, whichever happens to answer,
#           can silently miss the actual incident. This resolves every
#           backing appserver IP and fetches from each into its own
#           subdirectory; if some (not all) fail, the run proceeds on what
#           it has and says so explicitly in the report's Confidence
#           Assessment section, rather than either blocking entirely or
#           silently under-covering.
# --logs    Directory of already-downloaded logs (skips the fetch above).
# --wp      WP-CLI invocation prefix, for use with --logs. Omit to skip DB
#           checks (log-only run).
# --output  Directory to save the markdown report into. Required unless
#           --stdout is given instead.
# --stdout  Skip saving a report file — print the full findings to the
#           terminal instead. Mutually exclusive with --output.
# --gws     Optional. After the report is built, also publish it as a
#           Google Doc via lib/generate_google_doc.py (Poppins typography,
#           purple table headers — no cover page or logo). Requires `gws`
#           installed and authenticated — run
#           `gws drive about get --params '{"fields":"user"}'` once to
#           confirm. Requires --output (there must be a saved file to
#           upload). The doc is private to whoever's `gws` credentials
#           created it — nothing is shared automatically. Omit this flag
#           entirely (the default) and the audit runs fully without gws —
#           it is never required just to run the audit.
# --multisite  Opt-in only — without it, behavior is unchanged (single
#           implicit site, no extra WP-CLI calls). With it, requires --wp/
#           --site: enumerates every subsite via `wp site list` and runs
#           the four post/postmeta-based DB checks against EACH subsite's
#           own tables (WordPress's per-site table convention — blog 1 is
#           unprefixed, e.g. `wp_posts`; every other blog ID is
#           `<prefix><blog_id>_posts`, confirmed directly against a real
#           multisite install), tags findings by blog ID, and adds two
#           multisite-only checks: administrators on ANY subsite (not just
#           the main site), and network Super Admins (`wp_sitemeta`'s
#           `site_admins` option — full control over every subsite, the
#           highest-value target on a compromised network). Without this
#           flag, a multisite install only ever gets its main site (blog 1)
#           checked — every subsite's own tables are silently skipped.
#
# --url     Optional, --site mode only. Passed through to WP-CLI as a global
#           `--url=<url>`, for a multisite whose environment domain is not
#           itself a registered site in the network's `wp_blogs` table —
#           WordPress resolves DOMAIN_CURRENT_SITE to the platform domain
#           (e.g. `live-<site>.pantheonsite.io`), finds no matching blog,
#           and refuses to bootstrap at all. Confirmed directly against a
#           real WPMS serving its subsites under a custom domain: without
#           this flag `wp site list` and `wp plugin list` both fail outright,
#           while `wp db query` and `wp config get` still work (they need no
#           resolvable site) — so the failure mode is a --multisite run
#           silently collapsing to blog 1, not an obviously broken audit.
#           Pass the network's main site (blog 1). Omitting it leaves the
#           WP-CLI invocation byte-identical to a run without this flag, so
#           it costs nothing on a site that doesn't need it.
#
# Also prints (not included in the report) the site's 100 most recently
# registered users, plus a separate list of every administrator-role
# account by registration date, for the anomaly-review pass described in
# SKILL.md — the <prefix>_<hex> regex above only catches one specific
# naming convention; that pass is the broader net, and the admin-role list
# is what to check first.

set -euo pipefail

# Report is written next to this script (not /tmp) since that's also where
# --logs paths and the doc generator script live, keeping everything local
# to one predictable directory.
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

LOG_DIR=""
WP_CLI=""
SITE=""
CLEANUP_TMP=""
MD_FILE=""
OUTPUT_DIR=""
STDOUT_ONLY=0
DO_GWS=0
MULTISITE=0
SITE_URL=""

# Only cleans up the terminus logs tempdir — MD_FILE is Stage 1's actual
# deliverable now (SKILL.md Stage 2/3 read and edit it before publishing),
# so it must survive past this script's exit, not get wiped on the way out.
cleanup() {
  # A bare `[[ ... ]] && rm ...` here would make cleanup()'s own exit status
  # (false, i.e. 1) leak out as the trap's status whenever CLEANUP_TMP is
  # unset (every --logs run) — which silently overrides the script's real
  # `exit 0`/`exit 2` with 1. Confirmed directly: every --logs invocation
  # exited 1 regardless of findings until this was an if-block instead.
  if [[ -n "$CLEANUP_TMP" ]]; then
    rm -rf "$CLEANUP_TMP"
  fi
  if [[ -n "$QUERY_FAILURE_MARKER" ]]; then
    rm -f "$QUERY_FAILURE_MARKER"
  fi
}
trap cleanup EXIT

# sanitize_query_result() is always invoked as `$(sanitize_query_result ...)`
# by its callers (they need its stdout), which forks a subshell — any plain
# variable assignment made inside that function body (e.g. QUERY_FAILURE_SEEN=1)
# would mutate only that subshell's copy and vanish the instant it exits,
# never reaching the parent shell. A file, unlike a shell variable, is real
# OS-level state visible across that subshell boundary, so it's used here
# instead — confirmed directly: a plain variable flag silently never stuck.
QUERY_FAILURE_MARKER=$(mktemp)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --site)   SITE="$2"; shift 2 ;;
    --logs)   LOG_DIR="$2"; shift 2 ;;
    --wp)     WP_CLI="$2"; shift 2 ;;
    --output) OUTPUT_DIR="$2"; shift 2 ;;
    --stdout) STDOUT_ONLY=1; shift ;;
    --gws)    DO_GWS=1; shift ;;
    --multisite) MULTISITE=1; shift ;;
    --url)    SITE_URL="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$OUTPUT_DIR" && "$STDOUT_ONLY" -eq 0 ]]; then
  echo "Error: specify where to save the report — pass --output /path/to/dir, or --stdout to print findings to the terminal only (no file saved)." >&2
  exit 1
fi
if [[ -n "$OUTPUT_DIR" && "$STDOUT_ONLY" -eq 1 ]]; then
  echo "Error: --output and --stdout are mutually exclusive — pick one." >&2
  exit 1
fi
if [[ "$DO_GWS" -eq 1 && "$STDOUT_ONLY" -eq 1 ]]; then
  echo "Error: --gws needs a saved report file to publish — use --output instead of --stdout." >&2
  exit 1
fi
if [[ -n "$SITE_URL" && -z "$SITE" ]]; then
  echo "Error: --url only applies to --site mode — for --logs/--wp mode, bake --url=<url> into your --wp invocation instead." >&2
  exit 1
fi

# An environment is backed by however many appserver containers Pantheon
# has provisioned for it — confirmed directly against a real site: its
# appserver hostname resolved to 16 distinct IPs, each holding a DIFFERENT
# slice of traffic and log-rotation history (different byte sizes, same
# rotation date). Fetching from only one appserver — whichever happens to
# answer — can silently miss the actual incident if it landed on a
# container this run didn't reach; there is no way to tell from the output
# alone that anything was missed.
#
# This does NOT use terminus-site-debug's `logs:get` (a plugin, not stock
# Terminus). That plugin rsyncs directly to a resolved appserver IP, but
# Pantheon's SSH gateway routes by hostname — confirmed directly, against a
# real site, that every such attempt fails with exit 255 regardless of
# retries. The working pattern is hostname-based SSH auth with the TCP
# connection pinned to a specific IP via a ProxyCommand — this fetches from
# EVERY resolved appserver IP this way, into its own subdirectory.
# access_stream()/error_log() below already recurse the whole log directory
# by filename pattern (not a fixed path), so nothing else needs to change
# to pick up every appserver's logs once they're all fetched here.
#
# Requires: dig, rsync, nc, ssh — standard tools, no Terminus plugin. Minimal
# Docker/Lando dev containers commonly lack dig and nc specifically (rsync
# and ssh are more often already present) — confirmed directly: a stock
# Lando appserver container had neither. Without this check, a missing `dig`
# makes the lookup below fail silently (empty output, stderr suppressed) and
# produces the exact same "No appserver DNS records found" message as a
# genuinely missing environment — misleading, since the site/environment is
# actually fine. Check up front so the real problem is reported plainly.
fetch_all_appserver_logs() {
  local site_name="$1" site_env="$2" dest="$3"
  local uuid host ips ip ok=0 failed=0
  local missing=()

  for tool in dig rsync nc ssh; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Missing required tool(s) for --site mode: ${missing[*]}." >&2
    echo "This is common in minimal Docker/Lando dev containers. Install them and retry — e.g. on Debian/Ubuntu-based containers:" >&2
    echo "  apt-get update && apt-get install -y dnsutils rsync netcat-openbsd openssh-client" >&2
    echo "For Lando specifically, add a build_as_root step to .lando.yml (a one-off apt-get inside the container won't survive a rebuild) — see README." >&2
    return 1
  fi

  uuid=$(terminus site:info "$site_name" --field=id 2>/dev/null)
  if [[ -z "$uuid" ]]; then
    echo "Could not resolve site UUID for '$site_name' via terminus site:info." >&2
    return 1
  fi

  host="appserver.${site_env}.${uuid}.drush.in"
  ips=$(dig +short "$host" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true)
  if [[ -z "$ips" ]]; then
    echo "No appserver DNS records found for ${site_name}.${site_env} (${host}) — environment may not exist or isn't provisioned." >&2
    return 1
  fi

  while read -r ip; do
    [[ -z "$ip" ]] && continue
    ssh-keyscan -p 2222 -H "$ip" >> ~/.ssh/known_hosts 2>/dev/null
    mkdir -p "${dest}/appserver-${ip}"
    if rsync -rlz -e "ssh -p 2222 -o ProxyCommand='nc ${ip} 2222' -o StrictHostKeyChecking=accept-new" \
        "${site_env}.${uuid}@${host}:logs/" "${dest}/appserver-${ip}/" >&2 2>&1; then
      ok=$((ok + 1))
    else
      failed=$((failed + 1))
      echo "  [warn] appserver ${ip}: rsync failed — this appserver's logs are MISSING from this audit, not counted as clean" >&2
    fi
  done <<< "$ips"

  APPSERVERS_REACHED=$ok
  APPSERVERS_TOTAL=$((ok + failed))
  echo "Fetched logs from ${ok}/${APPSERVERS_TOTAL} appserver(s) for ${site_name}.${site_env}." >&2
  [[ "$ok" -gt 0 ]] && return 0 || return 1
}

APPSERVERS_REACHED=0
APPSERVERS_TOTAL=0

if [[ -n "$SITE" ]]; then
  SITE_NAME="${SITE%.*}"
  SITE_ENV="${SITE##*.}"
  CLEANUP_TMP=$(mktemp -d)
  echo "Fetching logs for $SITE from every backing appserver ..." >&2
  if ! fetch_all_appserver_logs "$SITE_NAME" "$SITE_ENV" "$CLEANUP_TMP"; then
    echo "Could not fetch logs from any appserver for $SITE — see output above." >&2
    exit 1
  fi
  LOG_DIR="$CLEANUP_TMP"
  WP_CLI="terminus wp $SITE --"
  if [[ -n "$SITE_URL" ]]; then
    WP_CLI="terminus wp $SITE -- --url=$SITE_URL"
  fi
fi

if [[ -z "$LOG_DIR" || ! -d "$LOG_DIR" ]]; then
  echo "Usage: $0 (--site SITE.ENV | --logs /path/to/log/dir [--wp \"wp-cli invocation\"]) [--url <url>] (--output /path/to/dir | --stdout) [--gws]" >&2
  exit 1
fi

# Counts non-zero checks. Not printed as a tally (see the end-of-run summary)
# — its only consumer is the exit code, so a caller can still branch on
# "anything at all came back non-zero" without parsing output.
flag=0

# Set whenever contaminated WP-CLI/PHP bootstrap output is detected anywhere
# in the DB-check phase (a noisy wp-config.php, most commonly). The saved
# report only ever shows numeric counts, and a check degraded to "unknown"
# by sanitize_query_result() prints 0 there — identical to a genuinely clean
# result. Without this flag surfaced into the report (see Section 6 below),
# that distinction only ever existed on stderr/terminal, invisible to anyone
# reading a saved --output file or a published Google Doc.
QUERY_FAILURE_SEEN=0

strip_ansi() {
  # WP-CLI/Terminus color output embeds raw ANSI escapes; the Google Docs
  # API returns a bare 500 if any survive into the uploaded content.
  sed -E $'s/\x1b\\[[0-9;]*[a-zA-Z]//g'
}

# A DB query that legitimately finds nothing returns empty output. A query
# that FAILS instead (bad table-prefix resolution, a stray PHP notice/
# warning corrupting the SQL) has also been observed to produce non-empty
# output — WP-CLI's own Error:/Warning:/Notice: text — even with --silent
# and 2>/dev/null (confirmed directly: that text prints to stdout, not
# stderr, so neither suppresses it). Naively counting lines of output as
# "rows found" then misreads a failed query as a compromise signal —
# confirmed directly against real sites, where this made every one of the
# six high-confidence checks fire identically from a single underlying
# failure, not six independent findings.
is_query_failure() {
  printf '%s' "$1" | strip_ansi | grep -qE '(Error:|Warning:|Notice:|Fatal error:|Deprecated:)'
}

# Row/count data can't be told apart line-by-line (a warning could sit next
# to real rows), so is_query_failure()/sanitize_query_result() discard the
# whole result rather than guess. A scalar or short list (table prefix,
# blog IDs) is different: real WP-CLI bootstrap noise is always its own
# line(s), so stripping just those lines and keeping whatever's left
# recovers the real value instead of blindly discarding it — which matters
# because the caller's hardcoded fallback (e.g. 'wp_') is only correct for
# a site that happens to already use that default; on a site with BOTH a
# customized value AND a noisy bootstrap, a blind fallback would silently
# run every later check against the wrong tables instead of the real ones.
strip_php_noise() {
  printf '%s' "$1" | strip_ansi | grep -vE '(Error:|Warning:|Notice:|Fatal error:|Deprecated:)'
}

# Returns $1 unchanged if it looks like real data, or nothing (plus a
# stderr warning) if it looks like a failed query — callers should treat an
# empty result as "0, unknown" rather than "0, confirmed clean" (the
# warning printed here is what makes that distinction visible). Optional
# $3 is the exact command a human can paste in to spot-check by hand —
# confirmed directly against a real noisy-bootstrap site: the discarded
# result matched the true (zero) answer on manual re-run.
sanitize_query_result() {
  local raw="$1" label="$2" spotcheck="${3:-}"
  if is_query_failure "$raw"; then
    echo 1 >> "$QUERY_FAILURE_MARKER"
    echo "WARNING: query for '$label' failed or produced a PHP warning/notice — treating as unknown (0), NOT counted as evidence. First line: $(printf '%s' "$raw" | strip_ansi | grep -m1 .)" >&2
    if [[ -n "$spotcheck" ]]; then
      echo "  Spot-check manually: $spotcheck" >&2
    fi
    return
  fi
  printf '%s' "$raw"
}

report() {
  local label="$1" count="$2"
  shift 2
  if [[ "$count" -gt 0 ]]; then
    printf '[FLAG] %-45s %s\n' "$label" "$count"
    [[ $# -gt 0 ]] && printf '       %s\n' "$@"
    ((flag++)) || true
  else
    printf '[ ok ] %-45s %s\n' "$label" "$count"
  fi
}

md_list() {
  # Renders args as a markdown bullet list, or "(none)" if empty.
  if [[ $# -eq 0 ]]; then
    echo "(none)"
  else
    printf -- '- `%s`\n' "$@"
  fi
}

# WordPress's own per-site table convention: blog 1 (the main site) uses
# unprefixed tables (e.g. wp_posts); every other blog ID gets its own
# infixed set (wp_<blog_id>_posts) — confirmed directly against a real
# multisite install.
blog_table() {
  local blog_id="$1" base="$2"
  if [[ "$blog_id" == "1" ]]; then
    echo "${TBL_PREFIX}${base}"
  else
    echo "${TBL_PREFIX}${blog_id}_${base}"
  fi
}

# Runs $3 (a query containing the literal token __TABLE__) once per blog ID
# in $BLOG_IDS, substituting each blog's own table name in turn, and
# accumulates a total count (MS_COUNT) plus a combined, blog-tagged row
# list (MS_LIST) — tags are only added when --multisite was actually given,
# so a default (non-multisite) run's output is byte-identical to a single
# direct query against $T_POSTS/etc. No `local -n` here: stock macOS bash
# (3.2.57) has no namerefs, so results are returned via these two globals
# by convention rather than a generic return value.
run_ms_check() {
  local label="$1" base_table="$2" query_tmpl="$3"
  local blog_id table query raw sanitized n_b tagged
  MS_COUNT=0
  MS_LIST=""
  for blog_id in $BLOG_IDS; do
    table=$(blog_table "$blog_id" "$base_table")
    query="${query_tmpl//__TABLE__/$table}"
    raw=$($WP_CLI db query --silent "$query" --skip-plugins --skip-themes 2>/dev/null || true)
    sanitized=$(sanitize_query_result "$raw" "$label (blog $blog_id)" "$WP_CLI db query --silent \"$query\" --skip-plugins --skip-themes")
    n_b=$(printf '%s' "$sanitized" | grep -c . || true)
    if [[ "$n_b" -gt 0 ]]; then
      if [[ "$MULTISITE" -eq 1 ]]; then
        tagged=$(printf '%s\n' "$sanitized" | sed "s/^/blog${blog_id}:/")
      else
        tagged="$sanitized"
      fi
      MS_LIST="${MS_LIST}${MS_LIST:+$'\n'}${tagged}"
    fi
    MS_COUNT=$((MS_COUNT + n_b))
  done
}

# Recursive: fetch_all_appserver_logs lands each appserver's logs in its
# own appserver-<ip>/ subdirectory, so this has to search rather than
# assume a single fixed path — which is also exactly what makes multi-
# appserver coverage transparent to these two functions: every appserver
# that was fetched just gets swept up the same way.
#
# gzip -dc, not zcat: on stock macOS (no Homebrew gzip shadowing the
# system binary), zcat expects .Z (compress-format) input, not .gz —
# confirmed directly: it silently failed on every rotated .gz archive,
# so a run only ever scanned the current, unrotated logs and could
# report Section 2 as clean while missing the actual attack traffic in
# rotated history. gzip -dc handles .gz correctly on both macOS and
# Linux.
access_stream() {
  find "$LOG_DIR" -name 'nginx-access.log*' 2>/dev/null | sort | while read -r f; do
    case "$f" in
      *.gz) gzip -dc "$f" ;;
      *)    cat "$f" ;;
    esac
  done
}

error_log() {
  find "$LOG_DIR" -name 'php-error.log*' 2>/dev/null | while read -r f; do
    case "$f" in
      *.gz) gzip -dc "$f" ;;
      *)    cat "$f" ;;
    esac
  done
}

# Determines the oldest date actually present across every fetched log line
# (nginx DD/Mon/YYYY and php-error DD-Mon-YYYY timestamps), as a YYYYMMDD
# string, so the report can say plainly whether the vulnerability window is
# even inside the available log history — a "no attack found" reading is
# meaningless if the oldest log entry postdates the window entirely.
# Deliberately not using rotated-filename dates as a shortcut: confirmed
# directly that a rotated file's suffix can be a day off from its actual
# content (e.g. nginx-access.log-20260531.gz's first line was 30/May, not
# 31/May), and php-error.log's own rotated-file naming isn't a plain date
# suffix at all. Scanning line content directly avoids depending on either.
# Not using `date -d` to parse/compare: GNU vs BSD date disagree on accepted
# formats, and a minimal container may lack GNU date entirely — plain
# zero-padded YYYYMMDD strings sort/compare correctly as both text and
# integers without it.
oldest_log_date() {
  {
    access_stream
    error_log
  } | awk '
    BEGIN {
      split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mo)
      for (i = 1; i <= 12; i++) mm[mo[i]] = sprintf("%02d", i)
    }
    {
      if (match($0, /[0-9][0-9]\/[A-Za-z][A-Za-z][A-Za-z]\/[0-9][0-9][0-9][0-9]/)) {
        split(substr($0, RSTART, RLENGTH), a, "/")
      } else if (match($0, /[0-9][0-9]-[A-Za-z][A-Za-z][A-Za-z]-[0-9][0-9][0-9][0-9]/)) {
        split(substr($0, RSTART, RLENGTH), a, "-")
      } else next
      if (a[2] in mm) print a[3] mm[a[2]] a[1]
    }
  ' | sort -n | head -1
}

OLDEST_LOG_DATE=$(oldest_log_date || true)

# Anchor dates from the Executive Summary: WordPress's 2026-07-17 emergency
# patch (6.8.6/6.9.5/7.0.2) and Wordfence's 2026-07-20 public disclosure of
# the chain. Full coverage means the available logs reach back to the patch
# date itself; anything short of the day after disclosure means the logs
# don't even span the highest-signal post-disclosure exploitation window.
LOG_WINDOW_FULL_CUTOFF=20260717
LOG_WINDOW_NO_COVERAGE_CUTOFF=20260721

if [[ -z "$OLDEST_LOG_DATE" ]]; then
  LOG_COVERAGE="UNKNOWN"
elif [[ "$OLDEST_LOG_DATE" -le "$LOG_WINDOW_FULL_CUTOFF" ]]; then
  LOG_COVERAGE="FULL"
elif [[ "$OLDEST_LOG_DATE" -le "$LOG_WINDOW_NO_COVERAGE_CUTOFF" ]]; then
  LOG_COVERAGE="PARTIAL"
else
  LOG_COVERAGE="NONE"
fi

echo "== wp2shell audit: $LOG_DIR =="
echo

### --- Nginx access log checks — always run in full, every field captured ---

n_batch=$(access_stream | grep -cE '(\?rest_route=/batch/v1|/wp-json/batch/v1)' || true)
report "batch/v1 route hits" "$n_batch"

# Anchored to a POST inside the quoted request field, for two reasons.
# First, the method: WordPress only ever performs the actual plugin-ZIP
# upload as a POST to this URL (the form on plugin-install.php?tab=upload
# posts here, and update.php's upload-plugin branch runs behind
# check_admin_referer()) — a GET of the same URL is an unauthenticated
# probe that WP bounces to wp-login.php, which is exactly what commodity
# scanners generate in volume. Confirmed directly: a customer running the
# unmethod-filtered version got 24 matches, all GETs, reported back as a
# late-stage-exploitation signal; and this validation set's own logs show
# the matching scanner shape (`GET /wp-admin/update.php` from
# Go-http-client, immediately 302'd to `wp-login.php?redirect_to=...`).
# Second, the quoted-field bound ([^"]*): Pantheon's nginx format logs the
# referer and user-agent as their own quoted fields after the request, so
# an unanchored grep also counts this URL when it appears merely as the
# referer of some later request — the same false-positive class already
# fixed for the batch/v1 check.
# `\?[^"]*action=` rather than a literal `?action=`: core emits the params
# in that order, but query-string order isn't guaranteed and an attacker
# can pad ahead of it, so don't hard-depend on adjacency.
n_upload=$(access_stream | grep -cE '"POST [^"]*update\.php\?[^"]*action=upload-plugin' || true)
report "wp-admin plugin-upload POSTs" "$n_upload"

users=$( { access_stream | grep -oE 'delete_user=[a-z0-9_]+' | sort -u; } || true)
n_deleteuser=$(printf '%s' "$users" | grep -c . || true)
report "delete_user= cleanup calls" "$n_deleteuser" $users

n_wplogin=$( { access_stream | awk '
  /POST \/wp-login\.php/ {
    ip=$1; ts=$4;
    if ($9 == "302") { if (!(ip in seen)) print ts, ip; }
    seen[ip]=1
  }' | wc -l | tr -d ' '; } || true)
report "wp-login 302 with no prior attempt logged (IP-hop heuristic, see header)" "$n_wplogin"

vers=$( { access_stream | grep -oE '"WordPress/[0-9.]+;' | sort -u | tr -d '"' | tr -d ';'; } || true)
n_selfua=$(printf '%s' "$vers" | grep -c . || true)
report "WordPress self-request UA (oEmbed loopback / version fingerprint)" "$n_selfua" $vers

n_recon=$(access_stream | grep -E 'readme\.html|wp-includes/version\.php' | grep -civE 'mozilla' || true)
report "non-browser version-fingerprint requests" "$n_recon"

# Attack payload itself, not just its PHP-error side effect (that side
# effect requires WP_DEBUG_LOG, which Live doesn't run by default — see
# Section 3). author.exclude / author exclude are alternate spellings a
# WAF-evading attacker can send instead of author_exclude — PHP folds all
# three into the same $_GET key when parsing query-string parameter names,
# so they're equally valid attack surface. A legitimate author_exclude
# value is always digits/commas; anything else is the payload.
authorexcl=$( { access_stream \
    | grep -oiE 'author([._+]|%20)exclude=[^&\" ]*' \
    | grep -viE '=([0-9]|%2c|,)*$' \
    | sort -u; } || true)
n_authorexcl=$(printf '%s' "$authorexcl" | grep -c . || true)
report "author_exclude SQLi payload (non-numeric value)" "$n_authorexcl" $authorexcl

# Only catches the GET-based variant (params in the query string, visible
# in the access log) — a POST-body-only nested write is invisible here for
# the same reason the batch/v1-in-body case is (see header).
n_nestedwrite=$(access_stream | grep -i 'batch/v1' | grep -icE 'wp/v2/users|wp/v2/plugins' || true)
report "nested privileged REST write in batch request (GET-based only)" "$n_nestedwrite"

echo

### --- PHP error log checks ------------------------------------------------

n_sqli=$(error_log | grep -c 'post_author NOT IN' || true)
report "author__not_in SQLi errors (CVE-2026-60137)" "$n_sqli"

n_nested=$(error_log | grep -c 'Constant REST_REQUEST already defined' || true)
report "nested REST dispatch (CVE-2026-63030 signature)" "$n_nested"

n_stall=$(error_log | grep -c 'Undefined array key "user_login"' || true)
report "changeset-publish pipeline stall marker" "$n_stall"

echo

### --- DB checks (require --wp / --site) -------------------------------

n_invalid=0; invalid=""
n_changesets=0; changesets=""
n_navmenu=0; navmenu=""
n_postmeta=0; postmeta=""
n_orphans=0; orphans=""
n_suspusers=0; suspusers=""
n_checksum_mismatch=0; checksum_mismatch=""
n_checksum_missing=0; checksum_missing=""
n_checksum_extra=0; checksum_extra=""
CHECKSUM_CHECK_STATUS="skipped"
CHECKSUM_EXCLUDE=""

if [[ -z "$WP_CLI" ]]; then
  echo "-- Skipping DB checks: no --wp or --site provided --"
else
  echo "== DB checks via: $WP_CLI =="

  # WordPress table prefix is frequently customized (e.g. wp_xfpfyq561c
  # instead of wp_) — never hardcode wp_* table names, always resolve this
  # first and build every query against it.
  TBL_PREFIX_RAW=$( { $WP_CLI config get table_prefix --skip-plugins --skip-themes 2>/dev/null; } || true)
  TBL_PREFIX=$(strip_php_noise "$TBL_PREFIX_RAW" | grep -m1 .)
  if [[ -z "$TBL_PREFIX" ]]; then
    QUERY_FAILURE_SEEN=1
    echo "WARNING: could not resolve table prefix via 'wp config get' (empty output, or entirely PHP warning/notice noise with no real value left over) — falling back to 'wp_'. If this site's real prefix is NOT 'wp_', every DB check below will silently find nothing (wrong tables), not confirm a clean site — verify the prefix manually if in doubt. Raw output: $(printf '%s' "$TBL_PREFIX_RAW" | strip_ansi | tr '\n' ' ')" >&2
    echo "  Spot-check manually: $WP_CLI config get table_prefix --skip-plugins --skip-themes" >&2
    TBL_PREFIX="wp_"
  fi
  echo "Table prefix: ${TBL_PREFIX}"
  T_POSTS="${TBL_PREFIX}posts"
  T_USERS="${TBL_PREFIX}users"
  T_USERMETA="${TBL_PREFIX}usermeta"
  T_POSTMETA="${TBL_PREFIX}postmeta"

  # BLOG_IDS drives every post/postmeta check below via run_ms_check().
  # Without --multisite this is always just "1" (blog 1, unprefixed tables)
  # — identical to this script's behavior before multisite support existed,
  # and zero extra WP-CLI calls for the common (non-multisite) case.
  BLOG_IDS="1"
  if [[ "$MULTISITE" -eq 1 ]]; then
    blog_ids_raw=$($WP_CLI site list --field=blog_id --skip-plugins --skip-themes 2>/dev/null || true)
    # A blog ID is always a bare integer on its own line — filtering to
    # that shape (not just stripping known Warning:/Notice:/etc. text)
    # also catches bootstrap noise that doesn't match those exact labels.
    blog_ids_clean=$(strip_php_noise "$blog_ids_raw" | grep -E '^[0-9]+$' || true)
    if [[ -z "$(printf '%s' "$blog_ids_clean" | tr -d '[:space:]')" ]]; then
      # Only a genuine failure signal (not just "this really isn't
      # multisite") if the raw output actually looked contaminated —
      # a clean, truly-empty response is a normal negative result, not
      # something to flag as reduced confidence in the saved report.
      if is_query_failure "$blog_ids_raw"; then QUERY_FAILURE_SEEN=1; fi
      echo "WARNING: --multisite was given but 'wp site list' returned no usable blog IDs (empty, or entirely PHP warning/notice noise) — this may not actually be a WordPress Multisite install, or the real blog list could not be read. Falling back to a single site (blog 1). Raw output: $(printf '%s' "$blog_ids_raw" | strip_ansi | tr '\n' ' ')" >&2
    else
      BLOG_IDS="$blog_ids_clean"
      echo "Multisite install — auditing $(printf '%s' "$BLOG_IDS" | grep -c . || true) site(s): $(printf '%s' "$BLOG_IDS" | tr '\n' ' ')"
    fi
  fi

  # Beyond WordPress core's own statuses, several widely-used plugins
  # register their own legitimate custom post_status values — most
  # commonly WooCommerce's order-status set (wc-completed/wc-pending/etc.),
  # which on an active store can affect hundreds of thousands of rows and
  # would otherwise swamp this check with pure noise. Confirmed directly
  # against a real WooCommerce site's data: wc-completed accounted for the
  # overwhelming majority of a 231,501-row false positive here. This list
  # is WooCommerce's own standard, documented order statuses only — not a
  # place to add arbitrary/one-off statuses; anything else non-standard
  # still surfaces below for a judgment call instead of being silently
  # trusted or silently flagged.
  # Beyond WordPress core's own statuses, several widely-used plugins
  # register their own legitimate custom post_status values — most
  # commonly WooCommerce's order-status set (wc-completed/wc-pending/etc.),
  # which on an active store can affect hundreds of thousands of rows and
  # would otherwise swamp this check with pure noise. This list is
  # WooCommerce's own standard, documented order statuses only — not a
  # place to add arbitrary/one-off statuses; anything else non-standard
  # still surfaces below for a judgment call instead of being silently
  # trusted or silently flagged.
  run_ms_check "invalid post_status" "posts" "
    SELECT ID FROM __TABLE__ WHERE post_status NOT IN (
      'publish','future','draft','pending','private','trash',
      'auto-draft','inherit',
      'request-pending','request-confirmed','request-failed','request-completed',
      'acf-disabled',
      'wc-pending','wc-processing','wc-on-hold','wc-completed',
      'wc-cancelled','wc-refunded','wc-failed','wc-checkout-draft'
    );"
  n_invalid=$MS_COUNT
  invalid=$MS_LIST
  if [[ "$MULTISITE" -eq 1 ]]; then
    report "posts with invalid post_status (across all sites)" "$n_invalid" $invalid
  else
    report "${T_POSTS} with invalid post_status" "$n_invalid" $invalid
  fi

  # Distinct remaining status values (not per-row IDs, which is what made
  # this check unusable on a large site — one status shared by hundreds of
  # thousands of legitimate rows would otherwise dump that many bullet
  # points into the report). A handful of statuses each covering many rows
  # reads as "another plugin's normal post type," worth a judgment call in
  # Stage 2, not automatically as compromise; a status appearing on
  # exactly one or two rows, or one that looks like random/injected
  # content rather than a plugin's own naming, is the more suspicious
  # shape. This never overrides the automated verdict above — it's context
  # for whoever reviews a FLAGGED result. Looped per blog on multisite —
  # a GROUP BY against a clean blog's table simply returns no rows, so no
  # separate per-blog nonzero tracking is needed here.
  if [[ "$n_invalid" -gt 0 ]]; then
    for blog_id in $BLOG_IDS; do
      t_posts_b=$(blog_table "$blog_id" posts)
      echo
      if [[ "$MULTISITE" -eq 1 ]]; then
        echo "== post_status breakdown for anomaly review (blog ${blog_id}: ${t_posts_b}) =="
      else
        echo "== post_status breakdown for anomaly review =="
      fi
      breakdown_query="
        SELECT post_status, COUNT(*) AS row_count FROM ${t_posts_b} WHERE post_status NOT IN (
          'publish','future','draft','pending','private','trash',
          'auto-draft','inherit',
          'request-pending','request-confirmed','request-failed','request-completed',
          'acf-disabled',
          'wc-pending','wc-processing','wc-on-hold','wc-completed',
          'wc-cancelled','wc-refunded','wc-failed','wc-checkout-draft'
        ) GROUP BY post_status ORDER BY row_count DESC LIMIT 20;"
      breakdown_raw=$($WP_CLI db query --silent "$breakdown_query" --skip-plugins --skip-themes 2>/dev/null || true)
      breakdown=$(sanitize_query_result "$breakdown_raw" "post_status breakdown (blog ${blog_id})" "$WP_CLI db query --silent \"$breakdown_query\" --skip-plugins --skip-themes")
      [[ -n "$breakdown" ]] && printf '%s\n' "$breakdown"
    done

    # Cross-reference for the breakdown above — without this, "does this
    # look plugin-like" was a naming-convention guess. This is the actual
    # active-plugin list, so a status prefix can be matched to a real,
    # named, installed plugin instead of just judged plausible-looking.
    # Network-activated plugins show here regardless of blog; a plugin
    # activated on only one specific subsite (not network-wide) may not —
    # WP-CLI's plugin list without --url reflects the main site's context.
    echo
    echo "== active plugins for post_status cross-reference =="
    plugins_raw=$($WP_CLI plugin list --status=active --fields=name,title --format=csv --skip-plugins --skip-themes 2>/dev/null || true)
    plugins=$(sanitize_query_result "$plugins_raw" "active plugins list" "$WP_CLI plugin list --status=active --fields=name,title --format=csv --skip-plugins --skip-themes")
    [[ -n "$plugins" ]] && printf '%s\n' "$plugins"
  fi

  # Not filtered by post_status: a forged changeset can sit in any status
  # (e.g. 'auto-draft', which is a normal transient state for this post
  # type), so restricting to 'publish' let real forgeries slip through.
  # The post_date/post_content signature is specific enough on its own.
  run_ms_check "suspicious changesets" "posts" "
    SELECT ID FROM __TABLE__ WHERE post_type = 'customize_changeset'
      AND (post_date = '2020-01-01 00:00:00' OR post_content LIKE '%example.invalid%');"
  n_changesets=$MS_COUNT
  changesets=$MS_LIST
  report "suspicious changesets" "$n_changesets" $changesets

  run_ms_check "forged nav_menu_item rows" "posts" "
    SELECT ID FROM __TABLE__ WHERE post_type = 'nav_menu_item'
      AND post_date = '2020-01-01 00:00:00';"
  n_navmenu=$MS_COUNT
  navmenu=$MS_LIST
  report "forged nav_menu_item rows" "$n_navmenu" $navmenu

  run_ms_check "postmeta rows referencing example.invalid" "postmeta" "
    SELECT DISTINCT post_id FROM __TABLE__ WHERE meta_value LIKE '%example.invalid%';"
  n_postmeta=$MS_COUNT
  postmeta=$MS_LIST
  if [[ "$MULTISITE" -eq 1 ]]; then
    report "postmeta rows referencing example.invalid (across all sites)" "$n_postmeta" $postmeta
  else
    report "${T_POSTMETA} rows referencing example.invalid" "$n_postmeta" $postmeta
  fi

  orphans_query="
    SELECT um.user_id FROM ${T_USERMETA} um
    LEFT JOIN ${T_USERS} u ON u.ID = um.user_id
    WHERE u.ID IS NULL LIMIT 20;"
  orphans_raw=$($WP_CLI db query --silent "$orphans_query" --skip-plugins --skip-themes 2>/dev/null || true)
  orphans=$(sanitize_query_result "$orphans_raw" "orphaned ${T_USERMETA} rows" "$WP_CLI db query --silent \"$orphans_query\" --skip-plugins --skip-themes")
  n_orphans=$(printf '%s' "$orphans" | grep -c . || true)
  report "orphaned ${T_USERMETA} rows" "$n_orphans" $orphans

  # Flags accounts named like <prefix>_<hex> (e.g. wp2_74cc526ddf49,
  # wpsvc_a1b2c3d4e5f6) — the throwaway-admin naming convention seen in the
  # reference incident. Checks user_login and display_name only; user_email
  # is intentionally excluded per instruction. Deliberately not using SQL
  # REPLACE() here — some layer between WP-CLI and Terminus misclassifies
  # any query containing that keyword as a write statement and returns
  # "Rows affected: -1" instead of the actual result set.
  suspusers_query="
    SELECT CONCAT(ID, ':', user_login)
    FROM ${T_USERS}
    WHERE user_login REGEXP '^[a-z0-9]+_[0-9a-f]{6,}\$'
       OR display_name REGEXP '^[a-z0-9]+_[0-9a-f]{6,}\$';"
  suspusers_raw=$($WP_CLI db query --silent "$suspusers_query" --skip-plugins --skip-themes 2>/dev/null || true)
  suspusers=$(sanitize_query_result "$suspusers_raw" "suspicious <prefix>_<hex>-style usernames" "$WP_CLI db query --silent \"$suspusers_query\" --skip-plugins --skip-themes")
  n_suspusers=$(printf '%s' "$suspusers" | grep -c . || true)
  report "suspicious <prefix>_<hex>-style usernames" "$n_suspusers" $suspusers

  # Raw data for the LLM/human judgment pass (see the wp2shell-audit skill) —
  # the regex above only catches one specific naming convention; this is the
  # broader net for anything that doesn't match it.
  echo
  echo "== Recent user accounts for anomaly review =="
  recentusers_query="
    SELECT ID, user_login, user_email, user_registered, display_name
    FROM ${T_USERS}
    ORDER BY user_registered DESC
    LIMIT 100;"
  recentusers_raw=$($WP_CLI db query --silent "$recentusers_query" --skip-plugins --skip-themes 2>/dev/null || true)
  recentusers=$(sanitize_query_result "$recentusers_raw" "recent user accounts" "$WP_CLI db query --silent \"$recentusers_query\" --skip-plugins --skip-themes")
  [[ -n "$recentusers" ]] && printf '%s\n' "$recentusers"

  # Every site has admins — a nonzero count here is not itself a flag, it's
  # a priority list: check these specific accounts first during Stage 2
  # instead of scanning all 100 recent signups blind to role. On multisite,
  # admin status is granted per-blog via <prefix><blog_id>_capabilities
  # (blog 1: unprefixed <prefix>capabilities) — a single capabilities key
  # only ever caught blog 1's admins, missing subsite-only ones entirely.
  CAP_CLAUSE="um.meta_key = '${TBL_PREFIX}capabilities'"
  if [[ "$MULTISITE" -eq 1 ]]; then
    for blog_id in $BLOG_IDS; do
      [[ "$blog_id" == "1" ]] && continue
      CAP_CLAUSE="${CAP_CLAUSE} OR um.meta_key = '${TBL_PREFIX}${blog_id}_capabilities'"
    done
  fi
  echo
  echo "== Administrator-role accounts for anomaly review =="
  admins_query="
    SELECT u.ID, u.user_login, u.user_email, u.user_registered, u.display_name, um.meta_key AS site_role_key
    FROM ${T_USERS} u
    JOIN ${T_USERMETA} um ON um.user_id = u.ID
    WHERE (${CAP_CLAUSE})
      AND um.meta_value LIKE '%administrator%'
    ORDER BY u.user_registered DESC;"
  admins_raw=$($WP_CLI db query --silent "$admins_query" --skip-plugins --skip-themes 2>/dev/null || true)
  admins=$(sanitize_query_result "$admins_raw" "administrator-role accounts" "$WP_CLI db query --silent \"$admins_query\" --skip-plugins --skip-themes")
  [[ -n "$admins" ]] && printf '%s\n' "$admins"

  # Network Super Admin — full control over EVERY subsite, the
  # highest-value target on a compromised multisite network. This is a
  # completely different mechanism from per-blog admin capabilities: a
  # serialized PHP array in wp_sitemeta's site_admins option, not user meta
  # at all. Extracted via the serialized-string marker (s:<len>:"<value>")
  # rather than writing a full PHP unserializer for one field — confirmed
  # directly this extracts cleanly against a real network's site_admins
  # value. wp_sitemeta doesn't exist on a non-multisite install, so this
  # only runs with --multisite.
  if [[ "$MULTISITE" -eq 1 ]]; then
    echo
    echo "== Network Super Admin accounts for anomaly review =="
    site_admins_query="
      SELECT meta_value FROM ${TBL_PREFIX}sitemeta WHERE meta_key = 'site_admins';"
    site_admins_raw=$($WP_CLI db query --silent "$site_admins_query" --skip-plugins --skip-themes 2>/dev/null || true)
    site_admins_clean=$(sanitize_query_result "$site_admins_raw" "network site_admins" "$WP_CLI db query --silent \"$site_admins_query\" --skip-plugins --skip-themes")
    site_admins=$( { printf '%s' "$site_admins_clean" | grep -oE 's:[0-9]+:"[^"]*"' | sed -E 's/^s:[0-9]+:"//; s/"$//'; } || true)
    if [[ -n "$site_admins" ]]; then
      printf '%s\n' "$site_admins"
    else
      echo "(none found, or could not parse wp_sitemeta site_admins — check manually)"
    fi
  fi

  # Pantheon injects these files into the WordPress root outside the
  # official core file set — wp-config-pantheon.php carries platform-supplied
  # DB/environment config, wp-config-ocp.php carries Object Cache Pro's
  # WP_REDIS_CONFIG when OCP is installed, wp-config-local.php/-sample.php
  # are Pantheon's local-dev config template — confirmed against
  # docs.pantheon.io and the pantheon-systems/WordPress upstream repo.
  # pantheon.yml/pantheon.upstream.yml/README.md/.gitignore are the site's
  # own repo-root metadata, present on every Pantheon site whose docroot is
  # the repo root — confirmed directly against a real site's output.
  # wp-native-php-sessions.php is a Pantheon-authored MU-plugin loader stub
  # ("MU WP Native PHP Sessions", conditionally requiring the real plugin
  # only when PANTHEON_ENVIRONMENT is set) — confirmed by reading its actual
  # content on a real site (not just matching the filename), present on 2
  # of 3 real sites checked, absent on the third, so it's a real but
  # non-universal Pantheon pattern, not a core file. --include-root below
  # would otherwise flag every one of these as "File should not exist" on
  # every site that has it, which is exactly the false-positive noise
  # --exclude exists to suppress.
  CHECKSUM_EXCLUDE="wp-config-pantheon.php,wp-config-ocp.php,wp-config-local.php,wp-config-local-sample.php,pantheon.yml,pantheon.upstream.yml,README.md,.gitignore,wp-native-php-sessions.php"

  echo
  echo "== Core file integrity: wp core verify-checksums =="

  # Deliberately NOT run through sanitize_query_result()/is_query_failure():
  # those treat any "Warning:"/"Notice:"/etc. line as a corrupted SQL query
  # result to discard. But wp core verify-checksums legitimately reports
  # its real findings as "Warning: <message>: <file>" lines — running that
  # through the SQL-failure detector would misclassify every genuine finding
  # as unknown. Real PHP bootstrap noise instead prints literal PHP-engine
  # text with no "File ... :" message, which the three patterns below don't
  # match, so it's never miscounted as a finding either.
  #
  # --include-root is what makes --exclude meaningful at all: without it,
  # wp-config-pantheon.php/etc. are never scanned in the first place (they
  # aren't part of WordPress's official core file manifest), so --exclude
  # alone against the default scan would be a silent no-op.
  checksum_raw=$($WP_CLI core verify-checksums --include-root --exclude="$CHECKSUM_EXCLUDE" --skip-plugins --skip-themes 2>&1) && checksum_rc=0 || checksum_rc=$?
  checksum_clean=$(printf '%s\n' "$checksum_raw" | strip_ansi)

  checksum_mismatch=$( { printf '%s\n' "$checksum_clean" | grep -F "File doesn't verify against checksum:" | sed -E "s/.*File doesn't verify against checksum: //" | sort -u; } || true)
  checksum_missing=$( { printf '%s\n' "$checksum_clean" | grep -F "File doesn't exist:" | sed -E "s/.*File doesn't exist: //" | sort -u; } || true)

  # .git/ can't go in --exclude above: that flag only matches an exact,
  # literal path, but everything under .git/objects/ and .git/logs/ is
  # named by content hash or varies with repo history, so no fixed list of
  # exact paths can cover it — confirmed directly (a real site's .git/
  # produced a different set of object-hash filenames on this run than a
  # rerun would). It's filtered here instead, in the script's own parsing,
  # not WP-CLI's. A repo-root .git/ directory is universal on any Pantheon
  # site whose docroot is the repo root — real signal here would be a
  # tracked file's *content* differing from what's expected, which this
  # check doesn't inspect; that's what the Section 4 DB checks and Section
  # 2/3 log checks are for.
  checksum_extra=$( { printf '%s\n' "$checksum_clean" | grep -F "File should not exist:" | sed -E "s/.*File should not exist: //" | grep -v '^\.git/' | sort -u; } || true)

  n_checksum_mismatch=$(printf '%s' "$checksum_mismatch" | grep -c . || true)
  n_checksum_missing=$(printf '%s' "$checksum_missing" | grep -c . || true)
  n_checksum_extra=$(printf '%s' "$checksum_extra" | grep -c . || true)
  n_checksum_findings=$((n_checksum_mismatch + n_checksum_missing + n_checksum_extra))

  # A nonzero exit with zero recognized findings means the command itself
  # failed to run to completion — most commonly no network egress to
  # api.wordpress.org, or a WordPress version with no published checksums
  # (a dev/nightly build). That is "unknown", never "0, confirmed clean" —
  # same principle as sanitize_query_result() above, applied to this check's
  # own failure mode instead of a SQL one.
  CHECKSUM_CHECK_STATUS="ok"
  if [[ "$n_checksum_findings" -eq 0 && "$checksum_rc" -ne 0 ]]; then
    CHECKSUM_CHECK_STATUS="unknown"
    QUERY_FAILURE_SEEN=1
    echo "WARNING: 'wp core verify-checksums' failed without returning any recognizable finding (exit $checksum_rc) — commonly a network egress issue reaching api.wordpress.org, or this WordPress version has no published checksums. Treating as unknown, NOT confirmed clean. First line: $(printf '%s' "$checksum_clean" | grep -m1 .)" >&2
    echo "  Spot-check manually: $WP_CLI core verify-checksums --include-root --exclude=\"$CHECKSUM_EXCLUDE\" --skip-plugins --skip-themes" >&2
  fi

  report "core files with checksum mismatch" "$n_checksum_mismatch" $checksum_mismatch
  report "missing core files" "$n_checksum_missing" $checksum_missing
  report "unexpected files in web root (--include-root)" "$n_checksum_extra" $checksum_extra
fi

echo
# Deliberately not a tally. "N ok, M flagged" read as a severity score to the
# first people who used this — an M of 5 looks like five problems, when a
# [FLAG] only ever means "this check's count was above zero" and the checks
# are nowhere near equal in weight (a batch/v1 count carries real signal; two
# non-browser readme.html hits are scanner noise). Naming what a [FLAG] is,
# and pointing at the report's per-section assessments for weight, is the
# only summary that can't be misread as a score.
#
# Only printed when something actually flagged, for two reasons: a clean run
# needs no gloss on a marker it never emitted, and these lines contain the
# literal string "[FLAG]" — printing them unconditionally means a clean run's
# output matches a grep for "[FLAG]", which is exactly the false positive the
# marker exists to avoid (caught by the suite's clean-baseline assertion).
if [[ "$flag" -gt 0 ]]; then
  echo "== Checks complete — review each [FLAG] line above =="
  echo "   A flagged check returned a non-zero count. That is not confirmed compromise,"
  echo "   and the checks differ in weight — see the assessment notes in the saved report."
else
  echo "== Checks complete — every check returned zero =="
fi

### --- Build the report, save/print it, and optionally publish -------------

# DB indicators reflect current site state and clear once the underlying rows/
# accounts are actually removed — phrased as "traces found", since that's
# what a re-run after real DB remediation should stop showing. The SQLi log
# signature is phrased separately as "confirmed attempt": it's a grep match
# against historical php-error.log content (fetched fresh each run,
# including rotated .gz archives — see Section 2 note), so it stays non-zero
# for as long as that log entry sits in the retention window regardless of
# whether the DB has been cleaned up, and is kept out of VERDICT so a re-run
# after remediation doesn't report "traces found" on log evidence alone.
if [[ "$n_invalid" -gt 0 || "$n_changesets" -gt 0 || "$n_navmenu" -gt 0 || "$n_postmeta" -gt 0 || "$n_suspusers" -gt 0 ]]; then
  VERDICT="COMPROMISE TRACES FOUND IN DATABASE — remediation required"
else
  VERDICT="NO COMPROMISE TRACES FOUND IN DATABASE"
fi

# Kept as its own verdict, deliberately not folded into VERDICT above — the
# two checks have different failure modes (a DB query either returns rows or
# doesn't; this depends on outbound network reachability to
# api.wordpress.org and a WordPress version that has published checksums at
# all) and different remediation paths (DB cleanup vs. restoring/patching a
# file), so collapsing them into one verdict would hide which kind of
# finding actually fired. Unexpected-but-unrecognized root files
# (--include-root, no checksum-manifest entry either way) are kept out of
# this verdict too — too often a legitimate site-specific file (favicon.ico,
# a custom robots.txt, etc.) to treat as authoritative on their own; see
# Section 4's assessment for that judgment call instead.
if [[ "$n_checksum_mismatch" -gt 0 || "$n_checksum_missing" -gt 0 ]]; then
  CHECKSUM_VERDICT="CORE FILE TAMPERING DETECTED — remediation required"
elif [[ "$CHECKSUM_CHECK_STATUS" == "unknown" ]]; then
  CHECKSUM_VERDICT="COULD NOT VERIFY — see Confidence Assessment"
elif [[ "$CHECKSUM_CHECK_STATUS" == "skipped" ]]; then
  CHECKSUM_VERDICT="SKIPPED — no --wp/--site provided for this run"
else
  CHECKSUM_VERDICT="NO CORE FILE TAMPERING DETECTED"
fi

# A zero here is NOT confirmation the exploit was never attempted — it only
# means no matching entry exists in the logs this run could read. Rather than
# leave that as a vague caveat, LOG_COVERAGE (computed above from the oldest
# date actually present in the fetched logs) says plainly whether the
# available history even reaches back far enough to make a zero meaningful.
# The database verdict is authoritative for current state regardless; this is
# supplementary color, decisive when it fires and scoped by coverage when it
# doesn't.
if [[ -n "$OLDEST_LOG_DATE" ]]; then
  OLDEST_LOG_DATE_PRETTY="${OLDEST_LOG_DATE:0:4}-${OLDEST_LOG_DATE:4:2}-${OLDEST_LOG_DATE:6:2}"
fi

if [[ "$n_sqli" -gt 0 ]]; then
  LOG_VERDICT="CONFIRMED EXPLOITATION ATTEMPT IN LOGS — historical; does not indicate ongoing compromise"
else
  case "$LOG_COVERAGE" in
    FULL)
      LOG_VERDICT="NO EXPLOITATION ATTEMPT FOUND — available logs go back to ${OLDEST_LOG_DATE_PRETTY}, which covers the full vulnerability window"
      ;;
    PARTIAL)
      LOG_VERDICT="NO EXPLOITATION ATTEMPT FOUND, BUT LOG COVERAGE IS PARTIAL — available logs only go back to ${OLDEST_LOG_DATE_PRETTY}, not far enough to fully clear the vulnerability window"
      ;;
    NONE)
      LOG_VERDICT="LOGS DO NOT COVER THE VULNERABILITY WINDOW — available logs only go back to ${OLDEST_LOG_DATE_PRETTY}"
      ;;
    *)
      LOG_VERDICT="NO EXPLOITATION ATTEMPT FOUND IN AVAILABLE LOGS — could not determine how far back available logs go; treat as inconclusive"
      ;;
  esac
fi

REPORT_SITE="${SITE:-$LOG_DIR}"
REPORT_DATE=$(date +%Y-%m-%d)
# Filesystem-safe identifier for the report filename — SITE.ENV with the dot
# swapped for a dash, or the log directory's basename when running via
# --logs (no --site). Falls back to "audit" if that's somehow still empty.
if [[ -n "$SITE" ]]; then
  REPORT_SLUG="${SITE//./-}"
else
  REPORT_SLUG="$(basename "$LOG_DIR")"
fi
REPORT_SLUG="${REPORT_SLUG:-audit}"

# Multisite covers more than one table set per check, so the single-table
# label ("wp_posts with invalid post_status") isn't accurate there — swap
# in a generic label instead. Single-site output is unaffected either way.
#
# The no-WP_CLI arm exists because $T_POSTS/$T_POSTMETA are only ever
# assigned inside the DB-check block, which a log-only run (--logs without
# --wp) skips entirely. Naming them here unconditionally therefore read two
# unset variables under `set -u` and killed the run at this line — before
# the report was written, so a log-only audit produced no report at all and
# exited 1 while still printing a full "10 ok, 1 flagged" summary to the
# terminal, which looks like success. Confirmed directly against real
# fetched logs. These labels are only ever consumed inside Section 4's
# heredoc, which independently renders "Skipped" when there's no --wp, so
# the generic names below are a safe placeholder rather than a claim that
# any table was examined — deliberately without the multisite arm's
# "(across all sites)" suffix, which would imply a scope that was never
# checked.
if [[ -z "$WP_CLI" ]]; then
  LABEL_INVALID="posts with invalid post_status"
  LABEL_POSTMETA="postmeta rows referencing example.invalid"
elif [[ "$MULTISITE" -eq 1 ]]; then
  LABEL_INVALID="posts with invalid post_status (across all sites)"
  LABEL_POSTMETA="postmeta rows referencing example.invalid (across all sites)"
else
  LABEL_INVALID="${T_POSTS} with invalid post_status"
  LABEL_POSTMETA="${T_POSTMETA} rows referencing example.invalid"
fi

# Precomputed into its own variable, rather than a second `cat <<TAG`
# heredoc nested directly inside REPORT_CONTENT's heredoc below (the way
# Section 4's DBEOF block does it) — confirmed directly: stock macOS bash
# (3.2.57, no GNU bash available) has a real parser bug where certain
# combinations of an apostrophe and a literal parenthetical inside a
# heredoc nested that way corrupt its paren-matching for the *outer*
# command substitution, producing "unexpected EOF" at the true end of the
# file. A plain variable interpolated into the outer heredoc sidesteps the
# nesting entirely rather than hunting for which specific wording triggers it.
if [[ "$CHECKSUM_CHECK_STATUS" == "unknown" ]]; then
  CHECKSUM_CONFIDENCE_BULLET=$(cat <<CKFUNKEOF
- **Section 5 (Core File Integrity) could not be verified: \`wp core verify-checksums\` failed to run to completion — commonly no outbound network reachability to \`api.wordpress.org\` from wherever WP-CLI executed, or this WordPress version has no published checksums (e.g. a dev/nightly build).** The Section 5 result is \`0\` because it's being treated as unknown, NOT because it was confirmed clean. Re-run with \`--stdout\` to see the original \`WARNING: 'wp core verify-checksums' failed...\` line, which includes a \`Spot-check manually:\` command.
CKFUNKEOF
)
elif [[ "$CHECKSUM_CHECK_STATUS" == "ok" ]]; then
  CHECKSUM_CONFIDENCE_BULLET=$(cat <<CKFOKEOF
- Section 5 (Core File Integrity) ran to completion, and its result is trustworthy as far as it goes. It depends on outbound network reachability to \`api.wordpress.org\` at the time of the run, a dependency none of the other checks in this report share.
CKFOKEOF
)
else
  CHECKSUM_CONFIDENCE_BULLET=""
fi

if [[ -z "$WP_CLI" ]]; then
  CORE_FILE_SECTION="**Skipped — no \`--wp\`/\`--site\` provided for this run.**"
else
  CORE_FILE_SECTION=$(cat <<CKEOF
Compares every official WordPress core file against WordPress.org's published checksums for the installed version, plus (via \`--include-root\`) a scan of the web root for files that aren't part of the official core distribution at all. \`--exclude\` was passed a fixed, Pantheon-specific list so the platform's own legitimate additions aren't reported as anomalies: \`$CHECKSUM_EXCLUDE\`. A repo-root \`.git/\` directory (present on any Pantheon site whose docroot is the repo root) is filtered out separately from that list — its contents are named by content hash and change with repo history, so no fixed exact-path list can cover it; this check doesn't inspect what's tracked inside it.

| Check | Result |
|---|---|
| Core files with checksum mismatch | ${n_checksum_mismatch} |
| Missing core files | ${n_checksum_missing} |
| Unexpected files in web root | ${n_checksum_extra} |

**Checksum-mismatched files:**
$(md_list $checksum_mismatch)

**Missing core files:**
$(md_list $checksum_missing)

**Unexpected web-root files:**
$(md_list $checksum_extra)

**Assessment:** a checksum mismatch or a missing core file is high-confidence, current-state evidence of core file tampering — WordPress core doesn't self-modify these files, and both clear on a re-run once the real file is restored/patched. This check is included specifically because Pantheon's immutable Live/Test/Dev container only prevents *runtime* tampering: it does nothing to stop a core file being modified via a Git commit on any environment, or, on a site running in SFTP mode, a direct write on Dev — either path then deploys like any other legitimate change. The *unexpected files in web root* row is weighted differently: it fires on any file \`--include-root\` doesn't recognize as core *and* isn't on the exclude list above, which can legitimately include a site's own \`favicon.ico\`, a custom \`robots.txt\`, or similar — treat each name on its own merits, a plausible ordinary site asset versus something that looks like a dropped shell, the same judgment-call treatment as the \`post_status\` breakdown in Section 4, not an automatic flag. This check depends on outbound network reachability to \`api.wordpress.org\`; see Section 6 if it could not run at all.
CKEOF
)
fi

# Stock macOS bash (3.2.57, no GNU bash available) has a confirmed parser
# bug affecting this specific heredoc: the TOTAL number of literal
# apostrophes in the prose below (across the whole heredoc body, not any
# one line) must stay odd, or parsing breaks with "unexpected EOF while
# looking for matching `)'"/`"'` at the true end of the file — confirmed
# directly by toggling a single apostrophe anywhere in this body and
# watching the failure flip. There is no principled way to avoid this by
# writing "careful" prose; run `/bin/bash -n scripts/wp2shell-audit.sh`
# (the real system bash, not whatever's first on PATH) or
# tests/regression-test.sh's bash-3.2 portability check after any edit to
# this heredoc, and if it breaks, add or remove one apostrophe anywhere in
# this body (an "is not"/"isn't" swap is the easiest lever) to flip parity
# back — do not assume a syntactically-fine-looking edit is actually fine.
REPORT_CONTENT=$(cat <<EOF
# wp2shell Security Audit Report — ${REPORT_SITE}

> CONFIDENTIAL
> This report contains customer site data and security findings. Follow your organization's data-handling and confidentiality policies before sharing it outside your team.

| | |
|---|---|
| Site/Source | ${REPORT_SITE} |
| Audit Date | ${REPORT_DATE} |
| Tooling | wp2shell-audit.sh (automated, no manual write-up) |
| Scope | Audit only — no remediation/cleanup performed |
| Status (database) | **${VERDICT}** |
| Status (core files) | **${CHECKSUM_VERDICT}** |
| Status (logs) | **${LOG_VERDICT}** |

---

## 1. Executive Summary

This report covers CVE-2026-60137 (unauthenticated SQL injection via \`author__not_in\`) and CVE-2026-63030 (REST API \`batch/v1\` route-confusion), the chained WordPress Core vulnerability disclosed by Wordfence 2026-07-20 following WordPress's 2026-07-17 emergency patch (6.8.6 / 6.9.5 / 7.0.2).

**Database verdict: ${VERDICT}**
**Core-file verdict: ${CHECKSUM_VERDICT}**
**Log verdict: ${LOG_VERDICT}**

The five highest-confidence *database* indicators — invalid \`post_status\` rows, forged \`customize_changeset\` rows, forged \`nav_menu_item\` rows, malicious \`postmeta\` rows referencing \`example.invalid\`, and \`<prefix>_<hex>\`-style usernames — are independent and mutually corroborating when non-zero, and reflect the site's *current* state: a legitimate DB cleanup should bring all five to zero on a re-run.

The core-file verdict is kept separate from the database verdict rather than merged into it: both reflect current, re-checkable state, but \`wp core verify-checksums\` depends on outbound network reachability to \`api.wordpress.org\` and on the installed WordPress version having published checksums at all — a failure mode the DB checks do not share — and its remediation path is different from a DB cleanup too: restoring or patching a file, not removing rows. See Section 5 for what specifically was found, if anything.

The \`author__not_in\` SQLi error signature is evaluated separately from both of the above. It comes from the PHP error log, which is re-fetched from the appserver on every run (including rotated \`.gz\` archives) and reflects *historical* activity — a non-zero count is confirmed evidence the exploit was attempted at some point in the log retention window, but it does not clear when the DB/files are remediated and does not by itself mean the site is still compromised. If the database and core-file verdicts are both clean but this log signature is non-zero, that is the expected state for a successfully remediated site whose logs haven't yet rotated out — not a sign remediation failed. Conversely, a zero on the log verdict is only meaningful if the available logs actually reach back far enough to cover the vulnerability window — the log verdict above states this explicitly (full/partial/no coverage, with the oldest available log date) rather than leaving it as an open question. Treat the database and core-file verdicts as authoritative for current-state compromise; the log verdict is corroborating historical color, weighted by how far back it actually reaches. All other checks are supporting evidence only; see per-section assessments below.

---

## 2. Nginx Access Log Analysis

All results below come from every nginx-access.log file found under the fetched log directory (including rotated \`.gz\` archives), read as one continuous stream.

| Check | Result |
|---|---|
| \`batch/v1\` route hits | ${n_batch} |
| \`wp-admin\` plugin-upload POSTs | ${n_upload} |
| \`delete_user=\` cleanup calls | ${n_deleteuser} |
| wp-login 302-on-first-attempt pattern (IP-hop heuristic) | ${n_wplogin} |
| WordPress self-request UA (oEmbed loopback / version fingerprint) | ${n_selfua} |
| Non-browser version-fingerprint requests | ${n_recon} |
| \`author_exclude\` SQLi payload (non-numeric value) | ${n_authorexcl} |
| Nested privileged REST write in batch request (GET-based only) | ${n_nestedwrite} |

**\`delete_user=\` targets found:**
$(md_list $users)

**WordPress self-request versions found:**
$(md_list $vers)

**\`author_exclude\` payload values found:**
$(md_list $authorexcl)

**Assessment:** prior to this CVE's disclosure, the \`batch/v1\` route had near-zero legitimate traffic platform-wide — elevated volume here should be read as a real signal leaning toward attack/probe activity, not dismissed as plausibly-organic REST/Jetpack/mobile-client usage. \`wp-admin\` upload POSTs, \`delete_user=\` calls, and the wp-login-first-try pattern are the direct nginx-side fingerprint of the later RCE/webshell stage seen in prior confirmed exploitation of this chain — zero here means no nginx-log evidence the attack reached that stage, not proof it didn't (see confidence notes below). The upload check counts only POSTs to the upload URL, since that is the only shape WordPress uses to actually receive a plugin ZIP; unauthenticated GET probes of the same URL are ordinary scanner noise and are deliberately excluded. Note also that a routine administrator installing a plugin by ZIP produces an identical POST, so a nonzero count here is a lead to reconcile against known admin activity, not exploitation on its own. The \`author_exclude\` check catches the SQLi payload itself (not just its PHP-error side effect in Section 3) and also matches the \`author.exclude\`/\`author exclude\` spellings an attacker can use to dodge a WAF rule written against the literal string \`author_exclude\` — PHP folds all three into the same request parameter when parsing. The nested-privileged-write check only catches a GET-based batch call with sub-request paths in the query string; a POST-body variant of either this or the raw \`batch/v1\` hit itself is invisible to nginx access logs, which do not capture POST body content — a zero on either of these two checks is not evidence the technique wasn't attempted, only that it wasn't attempted in a form the access log can see.

---

## 3. PHP Error Log Analysis

| Check | Result |
|---|---|
| \`author__not_in\` SQLi errors (CVE-2026-60137 signature) | ${n_sqli} |
| Nested REST dispatch / \`Constant REST_REQUEST already defined\` (CVE-2026-63030 signature) | ${n_nested} |
| Changeset-publish pipeline stall marker (\`Undefined array key "user_login"\`) | ${n_stall} |

**Assessment:** a non-zero SQLi count is direct, confirmed evidence CVE-2026-60137 fired at some point — this is not inferred. It is historical, not current-state, evidence: this log file is re-fetched from the appserver on every run, so the count stays non-zero for as long as that entry remains within the log retention window, independent of any DB remediation performed since. Do not read a non-zero count here on a re-audit as proof remediation failed — check the Section 4 (Database Analysis) verdict for that. All three signatures depend on verbose PHP error logging (\`WP_DEBUG_LOG\`-style) being enabled. This is common on Dev but Pantheon Live environments do not run with \`WP_DEBUG\` on — a zero result here on Live is not meaningful evidence of anything and should not be read as "no compromise"; rely on Section 4 instead. On Dev/Test, treat a zero result with the same caution unless debug logging is independently confirmed enabled. A zero result can also simply mean the available log history doesn't reach back far enough to cover the vulnerability window at all, regardless of what happened on the site — see the log coverage note in Section 6 for whether that applies here before reading this section's zero as meaningful.

---

## 4. Database Analysis

$(if [[ -z "$WP_CLI" ]]; then echo "**Skipped — no \`--wp\`/\`--site\` provided for this run.**"; else cat <<DBEOF
$(if [[ "$MULTISITE" -eq 1 ]]; then echo "Multisite install — the four post/postmeta-based checks below cover every subsite (blog IDs: $(printf '%s' "$BLOG_IDS" | tr '\n' ' ')), not just the main site. Row IDs are tagged \`blog<ID>:<row-ID>\` since post IDs restart per subsite and aren't meaningful without knowing which subsite's table they came from."; fi)

| Check | Result |
|---|---|
| \`${LABEL_INVALID}\` | ${n_invalid} |
| Suspicious \`customize_changeset\` rows (any status) | ${n_changesets} |
| Forged \`nav_menu_item\` rows | ${n_navmenu} |
| \`${LABEL_POSTMETA}\` | ${n_postmeta} |
| Orphaned \`${T_USERMETA}\` rows | ${n_orphans} |
| Suspicious \`<prefix>_<hex>\`-style usernames | ${n_suspusers} |

**Invalid post_status row IDs:**
$(md_list $invalid)

**Suspicious changeset row IDs:**
$(md_list $changesets)

**Forged nav_menu_item row IDs:**
$(md_list $navmenu)

**${LABEL_POSTMETA} (post IDs):**
$(md_list $postmeta)

**Orphaned ${T_USERMETA} user IDs:**
$(md_list $orphans)

**Suspicious usernames found (ID:user_login — matched via user_login or display_name):**
$(md_list $suspusers)

**Assessment:** the invalid-\`post_status\` check is the single highest-confidence signal in this entire report when the status values involved are actually unrecognized — WordPress core cannot natively produce a \`post_status\` outside its known set, and this check's whitelist also excludes WooCommerce's own standard order statuses (\`wc-completed\`, \`wc-pending\`, etc.), which otherwise produced a confirmed false positive at real-world scale (hundreds of thousands of legitimate order rows on one site). If this count is still non-zero, check the \`== post_status breakdown for anomaly review ==\` block printed during the audit (not written to this report) before treating it as compromise — a handful of distinct statuses each covering many rows reads as another plugin's own post type, not forged content; a status on exactly one or two rows, or one that looks like random/injected text rather than a plugin's naming convention, is the more suspicious shape. This does not depend on debug logging or any other environment-specific configuration, unlike Sections 2 and 3. The changeset check is no longer filtered to \`post_status = 'publish'\` — a forged changeset can sit in any status, including the transient \`auto-draft\` state this post type normally uses, so restricting to published rows let real forgeries through undetected. The \`nav_menu_item\` and \`postmeta\` checks target the same \`2020-01-01 00:00:00\` / \`example.invalid\` signature in other tables the exploit is known to touch — like the invalid-\`post_status\` check, these do not depend on debug logging. The suspicious-username check flags any \`user_login\` or \`display_name\` matching \`<prefix>_<hex-string>\` (e.g. \`wp2_74cc526ddf49\`, \`wpsvc_a1b2c3d4e5f6\`) — the throwaway-admin naming convention observed in the reference incident. Only \`user_login\`/\`display_name\` are checked; \`user_email\` is intentionally excluded. A non-zero result here is high-confidence on its own — this pattern does not occur in normal WordPress usage.
$(if [[ "$MULTISITE" -eq 1 ]]; then echo "On multisite, this also runs against every subsite's own tables — see \`== Administrator-role accounts for anomaly review ==\` (now tagged by which capability key/blog matched) and the new \`== Network Super Admin accounts for anomaly review ==\` block printed during the audit (both stdout-only, not written to this file, same as the existing user-review blocks) for the account-side anomaly review. A planted network Super Admin is the highest-value target on a compromised multisite — check that block first."; fi)
DBEOF
fi)

---

## 5. Core File Integrity (\`wp core verify-checksums\`)

${CORE_FILE_SECTION}

---

## 6. Confidence Assessment

$(if [[ "$QUERY_FAILURE_SEEN" -eq 1 || -s "$QUERY_FAILURE_MARKER" ]]; then
cat <<QFEOF
- **One or more Database checks in Section 4 could not be verified: the site's WP-CLI bootstrap printed a PHP warning/notice to stdout that corrupted part of the query output — commonly caused by a non-standard \`wp-config.php\` (e.g. code reading \`\$_SERVER['HTTP_HOST']\` without an \`isset()\` check, which has no meaning in a CLI context).** Any Section 4 check this affected shows \`0\` because it's being treated as unknown, NOT because it was confirmed clean — this report alone can't distinguish the two. The original terminal/stdout output from this run has \`WARNING: query for '<check>' failed or produced a PHP warning/notice\` lines identifying exactly which check(s) were affected; re-run with \`--stdout\` to see them again if that's no longer available.
QFEOF
fi)
- Section 4 (Database) results are the most reliable — they don't depend on log retention or debug-logging configuration.
${CHECKSUM_CONFIDENCE_BULLET}
- Section 3 (PHP error log) results corroborate Section 4 but can under-report on environments where verbose error logging is off.
- Section 2 (Nginx) is complete for the log retention window fetched from every appserver reached, but a fully clean Section 2 does not rule out compromise if Sections 3/4 are non-zero — it means the later attack stages left no nginx-visible trace in this window, not that they didn't happen.
- Standard nginx access logs never capture POST body content. A \`rest_route=/batch/v1\` reference, a nested privileged write, or an \`author_exclude\` payload sent entirely inside a POST body (rather than the URL/query string) is structurally invisible to every check in Section 2 — this is a data-source limit, not a detection gap that a different grep would close.
$(if [[ "$APPSERVERS_TOTAL" -gt 0 && "$APPSERVERS_REACHED" -lt "$APPSERVERS_TOTAL" ]]; then
cat <<APPEOF
- **Log coverage is INCOMPLETE: only ${APPSERVERS_REACHED} of ${APPSERVERS_TOTAL} backing appserver(s) were reached.** Each appserver can hold a different slice of traffic and a different log-rotation window — Section 2 above reflects only what the reached appserver(s) had, not the whole environment. Do not treat a clean Section 2 as conclusive here; re-run once connectivity to the missing appserver(s) is fixed before ruling anything out on nginx-log grounds alone.
APPEOF
elif [[ "$APPSERVERS_TOTAL" -gt 0 ]]; then
cat <<APPEOF
- Log coverage: all ${APPSERVERS_TOTAL} backing appserver(s) were reached.
APPEOF
fi)
$(if [[ "$LOG_COVERAGE" == "FULL" ]]; then
cat <<COVEOF
- **Log date coverage: FULL.** The oldest available log entry is from ${OLDEST_LOG_DATE_PRETTY}, which reaches back to the 2026-07-17 patch date — a clean Section 3 result can be read as meaningful for the whole vulnerability window.
COVEOF
elif [[ "$LOG_COVERAGE" == "PARTIAL" ]]; then
cat <<COVEOF
- **Log date coverage: PARTIAL.** The oldest available log entry is from ${OLDEST_LOG_DATE_PRETTY}, which does not reach back to the 2026-07-17 patch date. A clean Section 3 result only covers the period from ${OLDEST_LOG_DATE_PRETTY} forward — it says nothing about anything earlier.
COVEOF
elif [[ "$LOG_COVERAGE" == "NONE" ]]; then
cat <<COVEOF
- **Log date coverage: NONE.** The oldest available log entry is from ${OLDEST_LOG_DATE_PRETTY}, which is after the 2026-07-20 disclosure date — the available logs don't reach back into the vulnerability window at all, so Section 3 has no bearing on it either way. Section 4 (Database) is the evidence to read here.
COVEOF
else
cat <<COVEOF
- **Log date coverage: UNKNOWN.** Could not determine how far back the available logs go — treat Section 3's result as inconclusive rather than clean.
COVEOF
fi)
EOF
)

DOC_TITLE="wp2shell Security Audit — ${REPORT_SITE} (${REPORT_DATE})"
GOOGLE_DOC_GENERATOR="$SCRIPT_DIR/lib/generate_google_doc.py"

echo
echo "== Stage 1 complete =="

if [[ -n "$OUTPUT_DIR" ]]; then
  mkdir -p "$OUTPUT_DIR"
  MD_FILE="${OUTPUT_DIR%/}/wp2shell-report-${REPORT_SLUG}-$(date +%s).md"
  printf '%s\n' "$REPORT_CONTENT" > "$MD_FILE"
  echo "Report saved to: $MD_FILE"
  echo
  echo "Next: run Stage 2 (LLM anomaly review of the recent-users block above)"
  echo "and insert the findings into that file — see SKILL.md Stage 3."
  if [[ "$DO_GWS" -eq 0 ]]; then
    echo "To publish this as a Google Doc later (optional, not required to use this report):"
    echo "  python3 \"$GOOGLE_DOC_GENERATOR\" --input \"$MD_FILE\" --title \"$DOC_TITLE\" --delete-after"
  fi
fi

if [[ "$STDOUT_ONLY" -eq 1 ]]; then
  echo
  echo "$REPORT_CONTENT"
fi

if [[ "$DO_GWS" -eq 1 ]]; then
  if ! command -v gws >/dev/null 2>&1; then
    echo "Error: --gws was requested but the gws CLI isn't installed/on PATH. Install it and try again, or omit --gws — the report at \"$MD_FILE\" is already complete without it." >&2
    exit 1
  fi
  if [[ ! -f "$GOOGLE_DOC_GENERATOR" ]]; then
    echo "Error: --gws was requested but the generator script is missing at $GOOGLE_DOC_GENERATOR — check lib/ wasn't stripped out of this checkout." >&2
    exit 1
  fi
  echo
  echo "== Publishing to Google Docs (--gws) =="
  python3 "$GOOGLE_DOC_GENERATOR" --input "$MD_FILE" --title "$DOC_TITLE" --delete-after
fi

[[ "$flag" -gt 0 ]] && exit 2 || exit 0
