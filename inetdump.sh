#!/usr/bin/env bash
# Simple IP geolocation helper
# - file or comma-separated IPs
# - optional active connections
# - classifies public vs private
# - export to CSV
# - simple vs verbose output

set -euo pipefail

usage() {
  cat <<EOF
Usage:
  $0 [options] [IP[,IP...] ...]

Options:
  -f, --file FILE      File containing IPs (one per line or comma-separated)
  -a, --active         Include IPs from current active connections (ss/netstat)
      --public-only    Only show public IP results (no private summary)
      --private-only   Only show private/local IPs, no geolocation
  -e, --export FILE    Export results to CSV file
  -v, --verbose        Verbose/extended output
  -s, --simple         Simple output (default)
  -h, --help           Show this help

Examples:
  $0 --active
  $0 -f ips.txt
  $0 1.1.1.1,8.8.8.8
  $0 --active -f ips.txt 1.1.1.1,8.8.8.8
  $0 --active --public-only -e output.csv -v
EOF
}

# ---------- Helpers ----------

have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# CSV escaping (double-quote + escape inner quotes)
csv_escape() {
  local s="$1"
  s=${s//\"/\"\"}
  printf '"%s"' "$s"
}

# Simple private/local IP check (IPv4 + a bit of IPv6)
is_private_ip() {
  local ip="$1"

  # IPv4 – RFC1918, loopback, link-local
  case "$ip" in
    10.*) return 0 ;;
    192.168.*) return 0 ;;
    127.*) return 0 ;;
    169.254.*) return 0 ;;
  esac

  if [[ "$ip" == 172.* ]]; then
    local rest second
    rest="${ip#172.}"       # x.y.z
    second="${rest%%.*}"    # x
    if [[ "$second" =~ ^[0-9]+$ ]] && (( second >= 16 && second <= 31 )); then
      return 0
    fi
  fi

  # IPv6 – loopback, link-local, ULA
  case "$ip" in
    ::1) return 0 ;;
    fe80:*) return 0 ;;
    fc:*|fd:*) return 0 ;;
  esac

  return 1
}

# Very loose IP sanity (allow IPv4/IPv6-ish, skip obvious junk)
is_plausible_ip() {
  local ip="$1"
  # IPv4
  if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    return 0
  fi
  # IPv6 (very loose: contains ':' and no spaces)
  if [[ "$ip" == *:* && "$ip" != *" "* ]]; then
    return 0
  fi
  return 1
}

# Collect active remote IPs using ss or netstat
get_active_ips() {
  local ip_list=()

  if have_cmd ss; then
    # ss: Peer Address:Port is column 6
    while read -r peer; do
      [[ "$peer" == "*:*" ]] && continue

      local host
      if [[ "$peer" == \[*\]*:* ]]; then
        # [IPv6]:port
        host="${peer%%]*}"
        host="${host#[}"
      else
        host="${peer%:*}"
      fi

      host=$(trim "$host")
      [[ -z "$host" ]] && continue
      ip_list+=("$host")
    done < <(ss -ntu 2>/dev/null | awk 'NR>1 {print $6}')
  elif have_cmd netstat; then
    # netstat: Foreign Address is column 5
    while read -r peer; do
      [[ "$peer" == "*:*" ]] && continue

      local host
      if [[ "$peer" == \[*\]*:* ]]; then
        host="${peer%%]*}"
        host="${host#[}"
      else
        host="${peer%:*}"
      fi

      host=$(trim "$host")
      [[ -z "$host" ]] && continue
      ip_list+=("$host")
    done < <(netstat -ntu 2>/dev/null | awk 'NR>2 {print $5}')
  else
    echo "[-] Neither ss nor netstat found; cannot collect active connections." >&2
  fi

  printf '%s\n' "${ip_list[@]}" | sort -u
}

# Global flags
ACTIVE=0
INPUT_FILE=""
EXPORT_FILE=""
PUBLIC_ONLY=0
PRIVATE_ONLY=0
VERBOSE=0   # 0 = simple, 1 = verbose

geo_lookup_ip() {
  local ip="$1"
  local url="http://ip-api.com/json/$ip?fields=status,message,query,reverse,as,org,isp,country,regionName,city,zip,lat,lon,timezone"
  local json

  if have_cmd curl; then
    json=$(curl -s --max-time 5 "$url" || true)
  elif have_cmd wget; then
    json=$(wget -qO- "$url" || true)
  else
    echo "[-] Neither curl nor wget is installed; cannot query IP API." >&2
    return
  fi

  [[ -z "$json" ]] && {
    echo "[!] $ip: empty response from IP API"
    echo "----------------------------------------"
    return
  }

  if have_cmd jq; then
    local status
    status=$(printf '%s\n' "$json" | jq -r '.status // empty')

    if [[ "$status" != "success" ]]; then
      local msg
      msg=$(printf '%s\n' "$json" | jq -r '.message // "unknown error"')
      echo "[!] $ip: lookup failed: $msg"
      echo "----------------------------------------"
      return
    fi

    local q rev asn org isp country region city zip lat lon tz

    q=$(printf '%s\n' "$json" | jq -r '.query // empty')
    rev=$(printf '%s\n' "$json" | jq -r '.reverse // empty')
    asn=$(printf '%s\n' "$json" | jq -r '.as // empty')
    org=$(printf '%s\n' "$json" | jq -r '.org // empty')
    isp=$(printf '%s\n' "$json" | jq -r '.isp // empty')
    country=$(printf '%s\n' "$json" | jq -r '.country // empty')
    region=$(printf '%s\n' "$json" | jq -r '.regionName // empty')
    city=$(printf '%s\n' "$json" | jq -r '.city // empty')
    zip=$(printf '%s\n' "$json" | jq -r '.zip // empty')
    lat=$(printf '%s\n' "$json" | jq -r '.lat // empty')
    lon=$(printf '%s\n' "$json" | jq -r '.lon // empty')
    tz=$(printf '%s\n' "$json" | jq -r '.timezone // empty')

    # ---- stdout output ----
    if [[ "$VERBOSE" -eq 1 ]]; then
      echo "IP:        ${q:-$ip}"
      echo "Type:      PUBLIC"
      [[ -n "$rev" && "$rev" != "null" ]] && echo "Reverse:   $rev"
      [[ -n "$asn" && "$asn" != "null" ]] && echo "ASN:       $asn"
      [[ -n "$org" && "$org" != "null" ]] && echo "Org:       $org"
      if [[ -n "$isp" && "$isp" != "null" && "$isp" != "$org" ]]; then
        echo "ISP:       $isp"
      fi

      local loc=""
      [[ -n "$city" && "$city" != "null" ]] && loc="$city"
      if [[ -n "$region" && "$region" != "null" ]]; then
        [[ -n "$loc" ]] && loc="$loc, "
        loc="${loc}${region}"
      fi
      if [[ -n "$country" && "$country" != "null" ]]; then
        [[ -n "$loc" ]] && loc="$loc, "
        loc="${loc}${country}"
      fi
      [[ -n "$loc" ]] && echo "Location:  $loc"
      [[ -n "$zip" && "$zip" != "null" ]] && echo "Postcode:  $zip"
      if [[ -n "$lat" && "$lat" != "null" && -n "$lon" && "$lon" != "null" ]]; then
        echo "Coords:    $lat, $lon"
      fi
      [[ -n "$tz" && "$tz" != "null" ]] && echo "Timezone:  $tz"
      echo "----------------------------------------"
    else
      # Simple mode
      echo "IP:        ${q:-$ip}"
      echo "Type:      PUBLIC"
      local loc=""
      [[ -n "$city" && "$city" != "null" ]] && loc="$city"
      if [[ -n "$country" && "$country" != "null" ]]; then
        [[ -n "$loc" ]] && loc="$loc, "
        loc="${loc}${country}"
      fi
      [[ -n "$loc" ]] && echo "Location:  $loc"
      [[ -n "$org" && "$org" != "null" ]] && echo "Org:       $org"
      [[ -n "$asn" && "$asn" != "null" ]] && echo "ASN:       $asn"
      echo "----------------------------------------"
    fi

    # ---- CSV export ----
    if [[ -n "$EXPORT_FILE" ]]; then
      local csv_line
      csv_line=$(
        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
          "$(csv_escape "${q:-$ip}")" \
          "$(csv_escape "public")" \
          "$(csv_escape "${rev:-}")" \
          "$(csv_escape "${asn:-}")" \
          "$(csv_escape "${org:-}")" \
          "$(csv_escape "${isp:-}")" \
          "$(csv_escape "${country:-}")" \
          "$(csv_escape "${region:-}")" \
          "$(csv_escape "${city:-}")" \
          "$(csv_escape "${zip:-}")" \
          "$(csv_escape "${lat:-}")" \
          "$(csv_escape "${lon:-}")" \
          "$(csv_escape "${tz:-}")"
      )
      echo "$csv_line" >> "$EXPORT_FILE"
    fi

  else
    echo "IP: $ip"
    echo "Type: PUBLIC"
    echo "(jq not installed; raw API response below)"
    echo "$json"
    echo "----------------------------------------"
    # Best-effort CSV: only IP + type
    if [[ -n "$EXPORT_FILE" ]]; then
      local csv_line
      csv_line=$(
        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
          "$(csv_escape "$ip")" \
          "$(csv_escape "public")" "" "" "" "" "" "" "" "" "" "" ""
      )
      echo "$csv_line" >> "$EXPORT_FILE"
    fi
  fi
}

# ---------- Arg parsing ----------

POSITIONAL=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    -f|--file)
      [[ $# -lt 2 ]] && { echo "[-] Missing argument for $1" >&2; usage; exit 1; }
      INPUT_FILE="$2"
      shift 2
      ;;
    -a|--active)
      ACTIVE=1
      shift
      ;;
    --public-only)
      PUBLIC_ONLY=1
      shift
      ;;
    --private-only)
      PRIVATE_ONLY=1
      shift
      ;;
    -e|--export)
      [[ $# -lt 2 ]] && { echo "[-] Missing argument for $1" >&2; usage; exit 1; }
      EXPORT_FILE="$2"
      shift 2
      ;;
    -v|--verbose)
      VERBOSE=1
      shift
      ;;
    -s|--simple)
      VERBOSE=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

if [[ "$PUBLIC_ONLY" -eq 1 && "$PRIVATE_ONLY" -eq 1 ]]; then
  echo "[-] --public-only and --private-only are mutually exclusive." >&2
  exit 1
fi

# ---------- Collect IPs ----------

ALL_IPS=()

# From file
if [[ -n "${INPUT_FILE}" ]]; then
  if [[ ! -f "$INPUT_FILE" ]]; then
    echo "[-] File not found: $INPUT_FILE" >&2
    exit 1
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    IFS=',' read -ra parts <<< "$line"
    for p in "${parts[@]}"; do
      val=$(trim "$p")
      [[ -n "$val" ]] && ALL_IPS+=("$val")
    done
  done < "$INPUT_FILE"
fi

# From positional args (comma-separated)
if [[ ${#POSITIONAL[@]} -gt 0 ]]; then
  joined="${POSITIONAL[*]}"
  IFS=',' read -ra parts <<< "$joined"
  for p in "${parts[@]}"; do
    val=$(trim "$p")
    [[ -n "$val" ]] && ALL_IPS+=("$val")
  done
fi

# From active connections
if [[ "$ACTIVE" -eq 1 ]]; then
  mapfile -t active_list < <(get_active_ips)
  if [[ ${#active_list[@]} -gt 0 ]]; then
    echo "[+] Found ${#active_list[@]} active remote IPs"
    ALL_IPS+=("${active_list[@]}")
  else
    echo "[!] No active IPs found (or ss/netstat unavailable)"
  fi
fi

if [[ ${#ALL_IPS[@]} -eq 0 ]]; then
  echo "No IPs to process."
  echo
  usage
  exit 1
fi

# ---------- De-duplicate and classify ----------

declare -A seen_private
declare -A seen_external
PRIVATE_IPS=()
EXTERNAL_IPS=()

for ip in "${ALL_IPS[@]}"; do
  ip=$(trim "$ip")
  [[ -z "$ip" ]] && continue

  if ! is_plausible_ip "$ip"; then
    echo "[!] Skipping non-IP value: $ip"
    continue
  fi

  if is_private_ip "$ip"; then
    if [[ -z "${seen_private[$ip]:-}" ]]; then
      seen_private["$ip"]=1
      PRIVATE_IPS+=("$ip")
    fi
  else
    if [[ -z "${seen_external[$ip]:-}" ]]; then
      seen_external["$ip"]=1
      EXTERNAL_IPS+=("$ip")
    fi
  fi
done

# ---------- CSV header ----------

if [[ -n "$EXPORT_FILE" ]]; then
  echo 'ip,type,reverse,asn,org,isp,country,region,city,zip,lat,lon,timezone' > "$EXPORT_FILE"
  # private rows get appended later if needed
fi

# ---------- Output: private ----------

if [[ "$PUBLIC_ONLY" -ne 1 ]]; then
  if [[ ${#PRIVATE_IPS[@]} -gt 0 ]]; then
    echo "[+] Private/local IPs (not geolocated):"
    for ip in "${PRIVATE_IPS[@]}"; do
      echo "   - $ip"
      if [[ -n "$EXPORT_FILE" ]]; then
        line=$(
          printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$(csv_escape "$ip")" \
            "$(csv_escape "private")" "" "" "" "" "" "" "" "" "" "" ""
        )
        echo "$line" >> "$EXPORT_FILE"
      fi
    done
    echo
  fi
fi

# If only private requested
if [[ "$PRIVATE_ONLY" -eq 1 ]]; then
  exit 0
fi

# ---------- Output: public / external ----------

if [[ ${#EXTERNAL_IPS[@]} -eq 0 ]]; then
  echo "No external IPs to geolocate."
  exit 0
fi

for ip in "${EXTERNAL_IPS[@]}"; do
  geo_lookup_ip "$ip"
done
