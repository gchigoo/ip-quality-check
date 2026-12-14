#!/usr/bin/env bash
# Independent public IPv4 quality check.
# https://github.com/gchigoo/ip-quality-check
#
#   curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/gchigoo/ip-quality-check/main/ip-quality.sh | bash -s -- --json
set -u

SCRIPT_VERSION='0.1.0'
OUTPUT_MODE='text'
COLOR_MODE='auto'
NEIGHBORS_MODE='auto'
FULL_IP=0
PROXY_URL=''
RUN_DIR=''
CANCEL_REQUESTED=0
CANCEL_STATUS=0
ACTIVE_COLLECTOR_PIDS=''
STARTED_COLLECTOR_PIDS=''
ACCOUNTED_COLLECTOR_PIDS=''
WATCHDOG_PID=''
HTTP_CONNECT_TIMEOUT_DEFAULT=4
HTTP_CONNECT_TIMEOUT_MAX=10
HTTP_MAX_TIME_DEFAULT=12
HTTP_MAX_TIME_CEILING=30
HTTP_MAX_REDIRECTS_DEFAULT=10
HTTP_MAX_REDIRECTS_CEILING=10
HTTP_RETRIES_DEFAULT=1
HTTP_RETRIES_CEILING=2
HTTP_MAX_BODY_BYTES_DEFAULT=2097152
HTTP_MAX_BODY_BYTES_CEILING=16777216
SERVICE_HTTP_MAX_BODY_BYTES_DEFAULT=8388608
RUN_MAX_SECONDS_DEFAULT=90
RUN_MAX_SECONDS_CEILING=300
SMTP_TIMEOUT_DEFAULT=7
SMTP_TIMEOUT_CEILING=20
NEIGHBOR_SAMPLE_SIZE_DEFAULT=12
NEIGHBOR_SAMPLE_SIZE_CEILING=32
HTTP_CONNECT_TIMEOUT=${HTTP_CONNECT_TIMEOUT:-$HTTP_CONNECT_TIMEOUT_DEFAULT}
HTTP_MAX_TIME=${HTTP_MAX_TIME:-$HTTP_MAX_TIME_DEFAULT}
HTTP_MAX_REDIRECTS=${HTTP_MAX_REDIRECTS:-$HTTP_MAX_REDIRECTS_DEFAULT}
HTTP_RETRIES=${HTTP_RETRIES:-$HTTP_RETRIES_DEFAULT}
HTTP_MAX_BODY_BYTES=${HTTP_MAX_BODY_BYTES:-$HTTP_MAX_BODY_BYTES_DEFAULT}
DNS_WAIT_TIMEOUT=${DNS_WAIT_TIMEOUT:-3}
DNS_TRIES=${DNS_TRIES:-1}
SMTP_TIMEOUT=${SMTP_TIMEOUT:-$SMTP_TIMEOUT_DEFAULT}
NEIGHBOR_SAMPLE_SIZE=${NEIGHBOR_SAMPLE_SIZE:-$NEIGHBOR_SAMPLE_SIZE_DEFAULT}
USER_AGENT='ip-quality-check/0.1 (+https://github.com/gchigoo/ip-quality-check)'
SERVICE_USER_AGENT='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36'
HTTP_BROWSER_PROFILE=${HTTP_BROWSER_PROFILE:-0}

usage() {
  cat <<'EOF'
Usage: bash ip-quality.sh [--json] [--no-color] [--no-neighbors] [-f|--full-ip] [-x|--proxy URL] [--help]

  --json              仅输出合法 JSON（保留完整 IP）
  --no-color          禁用 ANSI 颜色
  --no-neighbors      跳过同 /24 邻居 IP 质量抽样检测
  -f, --full-ip       文本报告显示完整 IP（默认脱敏显示）
  -x, --proxy URL     通过 HTTP/HTTPS/SOCKS 代理检测出口质量（自动跳过本地 SMTP 25）
  -h, --help          显示帮助
EOF
}

validate_proxy_url() {
  local value rest authority
  value=${1:-}
  [ -n "$value" ] || return 1
  if printf '%s' "$value" | LC_ALL=C grep -q '[[:cntrl:][:space:]]'; then
    return 1
  fi
  case "$value" in
    http://*|https://*|socks4://*|socks4a://*|socks5://*|socks5h://*)
      rest=${value#*://}
      ;;
    *) return 1 ;;
  esac
  authority=${rest%%/*}
  [ -n "$authority" ] || return 1
  return 0
}

parse_args() {
  local proxy_arg
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --json) OUTPUT_MODE='json' ;;
      --no-color) COLOR_MODE='never' ;;
      --no-neighbors) NEIGHBORS_MODE='off' ;;
      -f|--full-ip) FULL_IP=1 ;;
      -x|--proxy)
        shift
        [ "$#" -gt 0 ] || { printf '缺少代理地址参数: -x/--proxy\n' >&2; usage >&2; return 2; }
        proxy_arg=$1
        if ! validate_proxy_url "$proxy_arg"; then
          printf '无效代理地址（仅支持 http/https/socks4/socks4a/socks5/socks5h URL）: %s\n' "$proxy_arg" >&2
          usage >&2
          return 2
        fi
        PROXY_URL=$proxy_arg
        ;;
      --proxy=*)
        proxy_arg=${1#--proxy=}
        if ! validate_proxy_url "$proxy_arg"; then
          printf '无效代理地址（仅支持 http/https/socks4/socks4a/socks5/socks5h URL）: %s\n' "$proxy_arg" >&2
          usage >&2
          return 2
        fi
        PROXY_URL=$proxy_arg
        ;;
      -h|--help) usage; return 10 ;;
      *) printf '未知参数: %s\n' "$1" >&2; usage >&2; return 2 ;;
    esac
    shift
  done
  return 0
}

require_commands() {
  local missing cmd
  missing=''
  for cmd in "$@"; do
    command -v "$cmd" >/dev/null 2>&1 || missing="$missing $cmd"
  done
  [ -z "$missing" ] || {
    printf '缺少必需命令:%s\n' "$missing" >&2
    return 1
  }
}

signal_exit_status() {
  case "${1:-}" in
    HUP) printf '129\n' ;;
    INT) printf '130\n' ;;
    TERM) printf '143\n' ;;
    *) printf '1\n' ;;
  esac
}

remove_active_collector_pid() {
  local remove_pid active_pid retained_pids
  remove_pid=$1
  retained_pids=''
  for active_pid in $ACTIVE_COLLECTOR_PIDS; do
    [ "$active_pid" = "$remove_pid" ] || retained_pids="$retained_pids $active_pid"
  done
  ACTIVE_COLLECTOR_PIDS=$retained_pids
}

cancellation_marker_path() {
  [ -n "${RUN_DIR:-}" ] || return 1
  printf '%s/cancelled\n' "$RUN_DIR"
}

collector_authorization_path() {
  [ -n "${RUN_DIR:-}" ] || return 1
  printf '%s/collector-authorization\n' "$RUN_DIR"
}

record_cancellation() {
  local signal_name signal_status marker_dir authorization_file
  signal_name=${1:-TERM}
  signal_status=$(signal_exit_status "$signal_name")
  if [ "$CANCEL_REQUESTED" -eq 0 ]; then
    CANCEL_REQUESTED=1
    CANCEL_STATUS=$signal_status
  fi
  [ -n "${RUN_DIR:-}" ] || return 0
  authorization_file=$(collector_authorization_path) || return 0
  rm -f "$authorization_file" 2>/dev/null || true
  marker_dir=$(cancellation_marker_path) || return 0
  if mkdir "$marker_dir" 2>/dev/null; then
    printf '%s\n' "$signal_status" > "$marker_dir/status" 2>/dev/null || true
  fi
  return 0
}

handle_cancellation() {
  record_cancellation "${1:-TERM}"
}

cancellation_requested() {
  local marker_dir marker_status marker_attempts
  if [ "$CANCEL_REQUESTED" -eq 1 ]; then
    return 0
  fi
  marker_dir=$(cancellation_marker_path 2>/dev/null) || return 1
  [ -d "$marker_dir" ] && [ ! -L "$marker_dir" ] || return 1
  marker_status=''
  marker_attempts=0
  while [ -z "$marker_status" ] && [ "$marker_attempts" -lt 100 ]; do
    marker_status=$(sed -n '1p' "$marker_dir/status" 2>/dev/null)
    [ -n "$marker_status" ] || sleep 0.01
    marker_attempts=$((marker_attempts + 1))
  done
  case "$marker_status" in
    129|130|143) CANCEL_STATUS=$marker_status ;;
    *) CANCEL_STATUS=1 ;;
  esac
  CANCEL_REQUESTED=1
  return 0
}

cancellation_status() {
  if cancellation_requested; then
    printf '%s\n' "$CANCEL_STATUS"
  else
    printf '0\n'
  fi
}

cleanup() {
  stop_run_watchdog
  [ -z "$ACTIVE_COLLECTOR_PIDS" ] || return 0
  [ -z "$RUN_DIR" ] || [ ! -d "$RUN_DIR" ] || rm -rf "$RUN_DIR"
}

rollback_runtime_initialization() {
  local runtime_dir
  runtime_dir=$1
  [ -n "$runtime_dir" ] || return 1
  if [ "${RUN_DIR:-}" = "$runtime_dir" ] && [ -d "$runtime_dir" ] && [ ! -L "$runtime_dir" ]; then
    rm -rf "$runtime_dir" 2>/dev/null || return 1
  fi
  if [ "${RUN_DIR:-}" = "$runtime_dir" ] && [ ! -e "$runtime_dir" ] && [ ! -L "$runtime_dir" ]; then
    RUN_DIR=''
  fi
  return 0
}

init_runtime() {
  local authorization_file runtime_dir
  RUN_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality.XXXXXX") || return 1
  runtime_dir=$RUN_DIR
  trap cleanup EXIT
  CANCEL_REQUESTED=0
  CANCEL_STATUS=0
  ACTIVE_COLLECTOR_PIDS=''
  STARTED_COLLECTOR_PIDS=''
  ACCOUNTED_COLLECTOR_PIDS=''
  WATCHDOG_PID=''
  mkdir -p "$RUN_DIR/http" "$RUN_DIR/results" "$RUN_DIR/collector-gates" || {
    rollback_runtime_initialization "$runtime_dir" || true
    return 1
  }
  chmod 700 "$RUN_DIR/results" "$RUN_DIR/collector-gates" || {
    rollback_runtime_initialization "$runtime_dir" || true
    return 1
  }
  authorization_file=$(collector_authorization_path) || {
    rollback_runtime_initialization "$runtime_dir" || true
    return 1
  }
  (umask 077; : > "$authorization_file") || {
    rollback_runtime_initialization "$runtime_dir" || true
    return 1
  }
  trap 'handle_cancellation HUP' HUP
  trap 'handle_cancellation INT' INT
  trap 'handle_cancellation TERM' TERM
}

run_deadline_seconds() {
  safe_nonnegative_integer "${RUN_MAX_SECONDS:-}" "$RUN_MAX_SECONDS_DEFAULT" "$RUN_MAX_SECONDS_CEILING"
}

run_timed_out() {
  [ -n "${RUN_DIR:-}" ] && [ -d "$RUN_DIR/timed_out" ] && [ ! -L "$RUN_DIR/timed_out" ]
}

watchdog_stop_path() {
  [ -n "${RUN_DIR:-}" ] || return 1
  printf '%s/watchdog-stop\n' "$RUN_DIR"
}

stop_run_watchdog() {
  local watchdog_pid stop_file
  watchdog_pid=${WATCHDOG_PID:-}
  WATCHDOG_PID=''
  if [ -n "${RUN_DIR:-}" ]; then
    stop_file=$(watchdog_stop_path 2>/dev/null) || stop_file=''
    if [ -n "$stop_file" ]; then
      : > "$stop_file" 2>/dev/null || true
    fi
  fi
  if [ -n "$watchdog_pid" ]; then
    kill "$watchdog_pid" 2>/dev/null || true
    builtin wait "$watchdog_pid" 2>/dev/null || true
  fi
}

terminate_process_tree() {
  local root_pid child_pid children
  root_pid=${1:-}
  case "$root_pid" in ''|*[!0-9]*) return 0 ;; esac
  if command -v ps >/dev/null 2>&1; then
    children=$(ps -Ao pid=,ppid= 2>/dev/null | awk -v p="$root_pid" '$2 == p {print $1}')
    for child_pid in $children; do
      terminate_process_tree "$child_pid"
    done
  fi
  kill -TERM "$root_pid" 2>/dev/null || true
}

start_run_watchdog() {
  local max_seconds parent_pid
  stop_run_watchdog
  max_seconds=$(run_deadline_seconds)
  [ "$max_seconds" -gt 0 ] 2>/dev/null || return 0
  [ -n "${RUN_DIR:-}" ] && [ -d "$RUN_DIR" ] && [ ! -L "$RUN_DIR" ] || return 1
  rm -f "$RUN_DIR/watchdog-stop" 2>/dev/null || true
  parent_pid=$(sh -c 'echo "$PPID"')
  (
    exec </dev/null >/dev/null 2>&1
    sleep "$max_seconds" &
    sleep_pid=$!
    trap 'kill "$sleep_pid" 2>/dev/null || true; builtin wait "$sleep_pid" 2>/dev/null || true; exit 0' HUP INT TERM
    builtin wait "$sleep_pid" 2>/dev/null || true
    [ -d "$RUN_DIR" ] || exit 0
    [ -f "$RUN_DIR/watchdog-stop" ] && [ ! -L "$RUN_DIR/watchdog-stop" ] && exit 0
    mkdir "$RUN_DIR/timed_out" 2>/dev/null || true
    record_cancellation TERM
    if [ -n "$parent_pid" ]; then
      kill -TERM "$parent_pid" 2>/dev/null || true
    fi
    exit 0
  ) &
  WATCHDOG_PID=$!
}

main_interrupt_return() {
  cancellation_requested || return 1
  stop_run_watchdog
  if run_timed_out; then
    emit_fatal_error run_timeout
    MAIN_INTERRUPT_STATUS=124
  else
    MAIN_INTERRUPT_STATUS=$CANCEL_STATUS
  fi
  return 0
}

is_ipv4() {
  local value old_ifs octet
  value=$1
  case "$value" in
    ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
  esac
  old_ifs=$IFS; IFS=.; set -- $value; IFS=$old_ifs
  [ "$#" -eq 4 ] || return 1
  for octet in "$@"; do
    [ -n "$octet" ] && [ "$octet" -ge 0 ] 2>/dev/null && [ "$octet" -le 255 ] 2>/dev/null || return 1
  done
}

count_ipv6_hextets() {
  local ipv6_side old_ifs hextet
  ipv6_side=$1
  IPV6_HEXTET_COUNT=0
  [ -z "$ipv6_side" ] && return 0
  case "$ipv6_side" in
    :*|*:|*[!0-9A-Fa-f:]*) return 1 ;;
  esac
  old_ifs=$IFS; IFS=:; set -- $ipv6_side; IFS=$old_ifs
  for hextet in "$@"; do
    [ -n "$hextet" ] && [ "${#hextet}" -le 4 ] || return 1
    IPV6_HEXTET_COUNT=$((IPV6_HEXTET_COUNT + 1))
  done
}

is_ipv6() {
  local value left right left_count total_count
  value=$1
  case "$value" in
    ''|*[!0-9A-Fa-f:]*) return 1 ;;
  esac
  case "$value" in
    *::* )
      left=${value%%::*}
      right=${value#*::}
      case "$right" in *::*) return 1 ;; esac
      count_ipv6_hextets "$left" || return 1
      left_count=$IPV6_HEXTET_COUNT
      count_ipv6_hextets "$right" || return 1
      total_count=$((left_count + IPV6_HEXTET_COUNT))
      [ "$total_count" -lt 8 ]
      ;;
    *)
      count_ipv6_hextets "$value" || return 1
      [ "$IPV6_HEXTET_COUNT" -eq 8 ]
      ;;
  esac
}

parse_cloudflare_trace() {
  jq -Rn '[inputs | capture("^(?<key>[^=]+)=(?<value>.*)$")?] | map(select(. != null)) | from_entries | {source:"cloudflare",status:(if .ip then "ok" else "error" end),ip:(.ip // null),country:(.loc // null),colo:(.colo // null),http:(.http // null),tls:(.tls // null)}' < "$1"
}

parse_ipwho() {
  jq -c 'if .success == true then {source:"ipwho.is",status:"ok",ip,ip_type:.type,country,country_code,region,city,latitude,longitude,timezone:(.timezone.id // null),asn:(.connection.asn // null),organization:(.connection.org // null),isp:(.connection.isp // null),domain:(.connection.domain // null)} else {source:"ipwho.is",status:"error",error:(.message // "unknown error")} end' "$1"
}

parse_ripe_network() {
  jq -c 'if .status == "ok" and .status_code == 200 then {source:"ripestat",status:"ok",asns:(.data.asns // []),asn:(.data.asns[0] // null),prefix:(.data.prefix // null),cached:(.cached // null)} else {source:"ripestat",status:"error",error:(.messages // [])} end' "$1"
}

parse_cymru_txt() {
  printf '%s\n' "$1" | awk -F '|' '{for(i=1;i<=NF;i++){gsub(/^[[:space:]]+|[[:space:]]+$/, "", $i)}; printf "%s\t%s\t%s\t%s\t%s\n",$1,$2,$3,$4,$5}' |
    jq -R 'split("\t") | (.[0] | split(" ") | map(select(test("^[0-9]+$")))) as $asns | {source:"team_cymru",status:"ok",asn:($asns[0] // null),asns:$asns,prefix:.[1],country:.[2],registry:.[3],allocated:.[4]}'
}

parse_rdap() {
  jq -c '{source:"rdap",status:(if .objectClassName == "ip network" then "ok" else "error" end),handle:(.handle // null),start_address:(.startAddress // null),end_address:(.endAddress // null),network_name:(.name // null),network_type:(.type // null),country:(.country // null),registrant:([.entities[]? | select((.roles // []) | index("registrant")) | .vcardArray[1][]? | select(.[0] == "fn") | .[3]][0] // null)}' "$1"
}

parse_proxycheck() {
  local ip file
  ip=$1 file=$2
  jq -c --arg ip "$ip" 'if .status == "ok" and .address == $ip then {source:"proxycheck.io",status:"ok",address,network,location,detections,operator,last_updated,query_time} else {source:"proxycheck.io",status:"error",error:(.message // .status // "unknown error")} end' "$file"
}

parse_tor_exit_list() {
  local ip file hit
  ip=$1 file=$2
  if grep -Fxq "$ip" "$file"; then hit=true; else hit=false; fi
  jq -n --arg ip "$ip" --argjson hit "$hit" '{source:"tor_project",status:"ok",ip:$ip,is_tor_exit:$hit}'
}

safe_positive_integer() {
  local value default_value ceiling
  value=$1 default_value=$2 ceiling=$3
  case "$value" in
    ''|*[!0-9]*) printf '%s\n' "$default_value"; return 0 ;;
  esac
  value=$(printf '%s\n' "$value" | sed 's/^0*//')
  [ -n "$value" ] || {
    printf '%s\n' "$default_value"
    return 0
  }
  if [ "${#value}" -gt "${#ceiling}" ] ||
     { [ "${#value}" -eq "${#ceiling}" ] && LC_ALL=C [ "$value" \> "$ceiling" ]; }; then
    printf '%s\n' "$ceiling"
  else
    printf '%s\n' "$value"
  fi
}

safe_nonnegative_integer() {
  local value default_value ceiling
  value=$1 default_value=$2 ceiling=$3
  case "$value" in
    ''|*[!0-9]*) printf '%s\n' "$default_value"; return 0 ;;
  esac
  value=$(printf '%s\n' "$value" | sed 's/^0*//')
  [ -n "$value" ] || value=0
  if [ "${#value}" -gt "${#ceiling}" ] ||
     { [ "${#value}" -eq "${#ceiling}" ] && LC_ALL=C [ "$value" \> "$ceiling" ]; }; then
    printf '%s\n' "$ceiling"
  else
    printf '%s\n' "$value"
  fi
}

safe_total_timeout() {
  local requested connect_timeout total_timeout
  requested=$1 connect_timeout=$2
  connect_timeout=$(safe_positive_integer "$connect_timeout" "$HTTP_CONNECT_TIMEOUT_DEFAULT" "$HTTP_CONNECT_TIMEOUT_MAX")
  total_timeout=$(safe_positive_integer "$requested" "$HTTP_MAX_TIME_DEFAULT" "$HTTP_MAX_TIME_CEILING")
  if [ "${#total_timeout}" -lt "${#connect_timeout}" ] ||
     { [ "${#total_timeout}" -eq "${#connect_timeout}" ] && LC_ALL=C [ "$total_timeout" \< "$connect_timeout" ]; }; then
    printf '%s\n' "$connect_timeout"
  else
    printf '%s\n' "$total_timeout"
  fi
}

json_file_is_single_object() {
  jq -e -s 'length == 1 and (.[0] | type) == "object"' "$1" >/dev/null 2>&1
}

json_text_is_single_object() {
  printf '%s' "$1" | jq -e -s 'length == 1 and (.[0] | type) == "object"' >/dev/null 2>&1
}

parse_single_object() {
  local source_name parser_name file parser_output parser_status
  source_name=$1 parser_name=$2 file=$3
  shift 3
  if ! json_file_is_single_object "$file"; then
    json_error "$source_name" 'error' 'response must contain exactly one JSON object'
    return 0
  fi
  case "$parser_name" in
    parse_proxycheck) parser_output=$($parser_name "$1" "$file" 2>/dev/null) ;;
    *) parser_output=$($parser_name "$file" "$@" 2>/dev/null) ;;
  esac
  parser_status=$?
  if [ "$parser_status" -ne 0 ] || ! json_text_is_single_object "$parser_output"; then
    json_error "$source_name" 'error' 'parser must return exactly one JSON object'
    return 0
  fi
  printf '%s\n' "$parser_output"
}

json_error() {
  local source_name error_status message
  source_name=$1
  error_status=$2
  message=$3
  jq -n --arg source "$source_name" --arg status "$error_status" --arg error "$message" '{source:$source,status:$status,error:$error}'
}

is_http_success() {
  local meta_json
  meta_json=$1
  printf '%s' "$meta_json" | jq -e '
    type == "object" and
    .curl_status == 0 and
    .body_status == "ok" and
    (.http_code | type == "string" and test("^2[0-9][0-9]$"))' >/dev/null 2>&1
}

http_capture_is_retryable() {
  local curl_code http_status
  curl_code=$1
  http_status=$2
  case "$curl_code" in
    18|28|52|55|56) return 0 ;;
  esac
  if [ "$curl_code" -eq 0 ] 2>/dev/null; then
    case "$http_status" in
      408|500|502|503|504) return 0 ;;
    esac
  fi
  return 1
}

http_capture() {
  local name url ip_version headers body meta stderr_file pipe_dir pipe_file body_status_file body_writer_file capture_file
  local ip_flag connect_timeout max_time max_redirects retries body_limit probe_limit
  local attempt body_writer_pid curl_status wait_status body_status body_writer_status body_bytes curl_error transport_error
  local meta_line tab_char meta_rest http_code final_url content_type
  local curl_args
  name=$1 url=$2 ip_version=${3:-4}
  [ -n "${RUN_DIR:-}" ] || {
    json_error 'http' 'error' 'runtime is not initialized'
    return 1
  }
  mkdir -p "$RUN_DIR/http" 2>/dev/null || {
    json_error 'http' 'error' 'cannot create HTTP capture directory'
    return 1
  }
  headers="$RUN_DIR/http/$name.headers"
  body="$RUN_DIR/http/$name.body"
  meta="$RUN_DIR/http/$name.meta"
  stderr_file="$RUN_DIR/http/$name.stderr"
  pipe_dir="$RUN_DIR/http/$name.pipe"
  pipe_file="$pipe_dir/body"
  body_status_file="$RUN_DIR/http/$name.body-status"
  body_writer_file="$RUN_DIR/http/$name.body-writer-status"

  case "$ip_version" in
    6) ip_flag='-6' ;;
    *) ip_flag='-4' ;;
  esac

  connect_timeout=$(safe_positive_integer "${HTTP_CONNECT_TIMEOUT:-}" "$HTTP_CONNECT_TIMEOUT_DEFAULT" "$HTTP_CONNECT_TIMEOUT_MAX")
  max_time=$(safe_total_timeout "${HTTP_MAX_TIME:-}" "$connect_timeout")
  max_redirects=$(safe_nonnegative_integer "${HTTP_MAX_REDIRECTS:-}" "$HTTP_MAX_REDIRECTS_DEFAULT" "$HTTP_MAX_REDIRECTS_CEILING")
  retries=$(safe_nonnegative_integer "${HTTP_RETRIES:-}" "$HTTP_RETRIES_DEFAULT" "$HTTP_RETRIES_CEILING")
  body_limit=$(safe_positive_integer "${HTTP_MAX_BODY_BYTES:-}" "$HTTP_MAX_BODY_BYTES_DEFAULT" "$HTTP_MAX_BODY_BYTES_CEILING")
  probe_limit=$((body_limit + 1))

  attempt=0
  while :; do
    rm -rf "$pipe_dir" 2>/dev/null || true
    mkdir "$pipe_dir" 2>/dev/null || {
      json_error 'http' 'error' 'cannot create HTTP body pipe directory'
      return 1
    }
    mkfifo "$pipe_file" 2>/dev/null || {
      rm -rf "$pipe_dir" 2>/dev/null || true
      json_error 'http' 'error' 'cannot create HTTP body pipe'
      return 1
    }
    for capture_file in "$headers" "$body" "$meta" "$stderr_file" "$body_status_file" "$body_writer_file"; do
      : > "$capture_file" 2>/dev/null || {
        rm -rf "$pipe_dir" 2>/dev/null || true
        json_error 'http' 'error' 'cannot initialize HTTP capture file'
        return 1
      }
    done

    # Keep one read/write descriptor open while the reader and curl attach to the
    # FIFO.  Both children close their inherited copy.  Closing the parent copy
    # after curl returns gives the reader EOF even when curl failed before opening
    # its output file.
    exec 9<> "$pipe_file" || {
      rm -rf "$pipe_dir" 2>/dev/null || true
      json_error 'http' 'error' 'cannot open HTTP body pipe'
      return 1
    }
    (
      set +e
      exec 8< "$pipe_file"
      exec 9>&-

      # Read at most body_limit + 1 bytes in a single head invocation so BSD
      # stdio buffering cannot swallow the overflow byte on a FIFO, then drain
      # any remaining bytes through EOF.
      LC_ALL=C head -c "$probe_limit" <&8 > "$pipe_dir/bounded"
      copy_status=$?
      LC_ALL=C cat <&8 > /dev/null
      drain_status=$?
      exec 8<&-

      if [ "$copy_status" -ne 0 ] || [ "$drain_status" -ne 0 ]; then
        writer_status=74
      else
        bounded_bytes=$(wc -c < "$pipe_dir/bounded" | tr -d ' ')
        if [ "$bounded_bytes" -gt "$body_limit" ] 2>/dev/null; then
          if LC_ALL=C head -c "$body_limit" < "$pipe_dir/bounded" > "$body"; then
            writer_status=3
          else
            writer_status=74
          fi
        else
          if mv -f "$pipe_dir/bounded" "$body" 2>/dev/null; then
            writer_status=0
          else
            writer_status=74
          fi
        fi
      fi
      case "$writer_status" in
        0) printf 'ok\n' > "$body_status_file" ;;
        3) printf 'too_large\n' > "$body_status_file" ;;
        *) printf 'error\n' > "$body_status_file" ;;
      esac
      printf '%s\n' "$writer_status" > "$body_writer_file"
      exit "$writer_status"
    ) &
    body_writer_pid=$!

    # Retries are managed per-attempt in http_capture with --retry 0 so a
    # transient error body is never concatenated onto the retried response FIFO.
    if [ -n "${PROXY_URL:-}" ]; then
      curl_args=(--proxy "$PROXY_URL")
    else
      curl_args=("$ip_flag")
    fi
    curl_args+=(
      -sS -L --compressed
      --connect-timeout "$connect_timeout" --max-time "$max_time"
      --max-redirs "$max_redirects" --retry 0
      -A "$USER_AGENT"
    )
    if [ "${HTTP_BROWSER_PROFILE:-0}" = '1' ]; then
      curl_args+=(
        -H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7'
        -H 'Accept-Language: en-US,en;q=0.9'
        -H 'Upgrade-Insecure-Requests: 1'
      )
    else
      curl_args+=(-H 'Accept-Language: en-US,en;q=0.5')
    fi
    curl "${curl_args[@]}" \
      -D "$headers" -o "$pipe_file" \
      -w '%{http_code}\t%{url_effective}\t%{content_type}\n' "$url" > "$meta" 2> "$stderr_file" 9>&-
    curl_status=$?
    exec 9>&-
    wait "$body_writer_pid" 2>/dev/null
    wait_status=$?
    rm -rf "$pipe_dir" 2>/dev/null || true

    body_status=$(sed -n '1p' "$body_status_file")
    body_writer_status=$(sed -n '1p' "$body_writer_file")
    [ -n "$body_writer_status" ] || body_writer_status=$wait_status
    [ -n "$body_status" ] || body_status='error'
    http_code=''
    final_url=''
    content_type=''
    meta_line=$(sed -n '1p' "$meta")
    tab_char=$(printf '\t')
    case "$meta_line" in
      *"$tab_char"*"$tab_char"*)
        http_code=${meta_line%%"$tab_char"*}
        meta_rest=${meta_line#*"$tab_char"}
        final_url=${meta_rest%%"$tab_char"*}
        content_type=${meta_rest#*"$tab_char"}
        ;;
      *"$tab_char"*)
        http_code=${meta_line%%"$tab_char"*}
        final_url=${meta_line#*"$tab_char"}
        ;;
      *)
        http_code=$meta_line
        ;;
    esac

    if [ "$attempt" -lt "$retries" ] &&
       [ "$body_status" != 'too_large' ] &&
       ! cancellation_requested &&
       http_capture_is_retryable "$curl_status" "${http_code:-000}"; then
      attempt=$((attempt + 1))
      sleep 1
      continue
    fi
    break
  done

  body_bytes=$(wc -c < "$body" | tr -d ' ')
  curl_error=$(tr -d '\000-\010\013\014\016-\037\177' < "$stderr_file")
  if [ "$body_status" = 'too_large' ]; then
    transport_error='response body exceeded decompressed byte limit'
  else
    transport_error=$curl_error
  fi
  jq -n \
    --argjson curl_status "$curl_status" \
    --argjson body_writer_status "$body_writer_status" \
    --argjson body_bytes "$body_bytes" \
    --argjson body_limit "$body_limit" \
    --arg body_status "$body_status" \
    --arg http_code "${http_code:-000}" \
    --arg final_url "${final_url:-$url}" \
    --arg content_type "${content_type:-}" \
    --arg headers "$headers" \
    --arg body "$body" \
    --arg error "$transport_error" \
    '{curl_status:$curl_status,body_writer_status:$body_writer_status,body_status:$body_status,body_bytes:$body_bytes,body_limit:$body_limit,http_code:$http_code,final_url:$final_url,content_type:$content_type,headers_file:$headers,body_file:$body,error:(if $error == "" then null else $error end)}'
}

service_temp_dir() {
  local base_dir
  base_dir=${RUN_DIR:-${TMPDIR:-/tmp}}
  [ -d "$base_dir" ] || base_dir=${TMPDIR:-/tmp}
  mktemp -d "$base_dir/ip-quality-svc.XXXXXX"
}

dir_exists() {
  [ -n "${1:-}" ] && [ -d "$1" ]
}

service_url_host() {
  local url rest authority host_port host port
  url=${1:-}
  case "$url" in
    http://*) rest=${url#http://} ;;
    https://*) rest=${url#https://} ;;
    *) return 1 ;;
  esac
  case "$url" in
    *[[:space:]\\]*) return 1 ;;
  esac
  authority=${rest%%[/?#]*}
  [ -n "$authority" ] || return 1
  host_port=${authority##*@}
  [ -n "$host_port" ] || return 1
  case "$host_port" in
    *:*)
      host=${host_port%:*}
      port=${host_port##*:}
      case "$port" in ''|*[!0-9]*) return 1 ;; esac
      [ "$port" -ge 1 ] 2>/dev/null && [ "$port" -le 65535 ] 2>/dev/null || return 1
      ;;
    *) host=$host_port ;;
  esac
  host=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
  host=${host%.}
  case "$host" in
    ''|.*|*.|*..*|*[!a-z0-9.-]*) return 1 ;;
  esac
  printf '%s\n' "$host"
}

service_url_path() {
  local url rest authority path
  url=${1:-}
  url=${url%%\#*}
  url=${url%%\?*}
  case "$url" in
    http://*) rest=${url#http://} ;;
    https://*) rest=${url#https://} ;;
    *) return 1 ;;
  esac
  authority=${rest%%/*}
  [ -n "$authority" ] || return 1
  path=${rest#"$authority"}
  case "$path" in ''|/*) ;; *) return 1 ;; esac
  printf '%s\n' "$path"
}

sanitize_service_final_url() {
  local url scheme rest authority host_port host port path safe_authority
  url=${1:-}
  service_url_host "$url" >/dev/null 2>&1 || return 1
  url=${url%%\#*}
  url=${url%%\?*}
  case "$url" in
    http://*) scheme='http'; rest=${url#http://} ;;
    https://*) scheme='https'; rest=${url#https://} ;;
    *) return 1 ;;
  esac
  authority=${rest%%/*}
  path=${rest#"$authority"}
  host_port=${authority##*@}
  case "$host_port" in
    *:*) host=${host_port%:*}; port=${host_port##*:} ;;
    *) host=$host_port; port='' ;;
  esac
  host=$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')
  host=${host%.}
  safe_authority=$host
  [ -z "$port" ] || safe_authority=$safe_authority:$port
  case "$path" in
    /cdn-cgi/challenge-platform|/cdn-cgi/challenge-platform/*) path='/cdn-cgi/challenge-platform/' ;;
  esac
  if [ "$host" = 'google.com' ] || [ "$host" = 'www.google.com' ]; then
    case "$path" in /sorry|/sorry/*) path='/sorry' ;; esac
  fi
  printf '%s://%s%s\n' "$scheme" "$safe_authority" "$path"
}

service_host_matches_domain() {
  local host domain
  host=$1
  domain=$2
  case "$host" in
    "$domain"|*."$domain") return 0 ;;
  esac
  return 1
}

service_final_host_is_owned() {
  local service_name final_url host
  service_name=$1
  final_url=$2
  host=$(service_url_host "$final_url") || return 1
  case "$service_name" in
    netflix) service_host_matches_domain "$host" 'netflix.com' ;;
    youtube) service_host_matches_domain "$host" 'youtube.com' ;;
    chatgpt) service_host_matches_domain "$host" 'chatgpt.com' ;;
    gemini) service_host_matches_domain "$host" 'gemini.google.com' ;;
    grok) service_host_matches_domain "$host" 'grok.com' ;;
    claude) service_host_matches_domain "$host" 'claude.ai' ;;
    *) return 1 ;;
  esac
}

service_final_origin_is_owned() {
  case "${2:-}" in
    https://*) ;;
    *) return 1 ;;
  esac
  service_final_host_is_owned "$1" "$2"
}

service_url_is_google_sorry() {
  local final_url host path
  final_url=$1
  case "$final_url" in
    https://*) ;;
    *) return 1 ;;
  esac
  host=$(service_url_host "$final_url") || return 1
  path=$(service_url_path "$final_url") || return 1
  case "$host:$path" in
    google.com:/sorry|google.com:/sorry/*|www.google.com:/sorry|www.google.com:/sorry/*) return 0 ;;
  esac
  return 1
}

service_google_sorry_is_allowed() {
  case "${1:-}" in
    youtube|gemini) ;;
    *) return 1 ;;
  esac
  service_url_is_google_sorry "$2"
}

service_url_is_challenge_path() {
  local path
  path=$(service_url_path "$1") || return 1
  case "$path" in
    /cdn-cgi/challenge-platform|/cdn-cgi/challenge-platform/*) return 0 ;;
  esac
  return 1
}

service_response_is_authoritative_challenge() {
  local headers_file body_file final_url
  headers_file=$1
  body_file=$2
  final_url=$3
  if final_http_headers_have_cf_challenge "$headers_file"; then
    return 0
  fi
  if service_url_is_challenge_path "$final_url"; then
    return 0
  fi
  if file_contains_ci "$body_file" 'Just a moment' &&
     file_contains_ci "$body_file" '/cdn-cgi/challenge-platform/'; then
    return 0
  fi
  return 1
}

youtube_oembed_is_available() {
  local body_file
  body_file=$1
  [ -f "$body_file" ] && [ -r "$body_file" ] || return 1
  json_file_is_single_object "$body_file" || return 1
  jq -e '
    type == "object" and
    (.title | type == "string" and length > 0) and
    ((has("author_name") | not) or (.author_name | type == "string"))
  ' "$body_file" >/dev/null 2>&1
}

service_classification_result() {
  local service_name result_status http_code final_url reason safe_url numeric_code
  service_name=${1:-unknown}
  result_status=${2:-failed}
  http_code=${3:-000}
  final_url=${4:-}
  reason=${5:-classification failed}
  case "$result_status" in
    normal_flow|region_blocked|risk_blocked|reachable_only|failed) ;;
    *) result_status='failed'; reason='internal classification failure' ;;
  esac
  case "$http_code" in
    [1-5][0-9][0-9]) numeric_code=$http_code ;;
    *) numeric_code=0 ;;
  esac
  safe_url=$(sanitize_service_final_url "$final_url")
  jq -cn \
    --arg service "$service_name" \
    --arg status "$result_status" \
    --argjson http_code "$numeric_code" \
    --arg final_url "$safe_url" \
    --arg reason "$reason" \
    '{service:$service,status:$status,http_code:$http_code,final_url:$final_url,reason:$reason}'
}

service_failed_result() {
  service_classification_result "${1:-unknown}" failed "${2:-000}" "${3:-}" "${4:-classification failed}"
}

file_contains_ci() {
  LC_ALL=C grep -Fqi "$2" "$1" 2>/dev/null
}

file_matches_ci() {
  LC_ALL=C grep -Eqi "$2" "$1" 2>/dev/null
}

final_http_headers_have_cf_challenge() {
  LC_ALL=C awk '
    {
      line = $0
      sub(/\r$/, "", line)
      if (line ~ /^HTTP\/[0-9]+(\.[0-9]+)?[[:space:]]+[0-9][0-9][0-9]([[:space:]]|$)/) {
        saw_response = 1
        in_response = 1
        final_match = 0
        next
      }
      if (in_response && line == "") {
        in_response = 0
        next
      }
      lower_line = tolower(line)
      if (in_response && lower_line ~ /^[[:space:]]*cf-mitigated[[:space:]]*:[[:space:]]*challenge[[:space:]]*$/) {
        final_match = 1
      }
    }
    END { exit !(saw_response && final_match) }
  ' "$1" 2>/dev/null
}

file_phrase_count_at_least() {
  local file phrase minimum
  file=$1
  phrase=$2
  minimum=$3
  LC_ALL=C awk -v needle="$phrase" -v minimum="$minimum" '
    BEGIN { needle = tolower(needle); count = 0 }
    {
      text = tolower($0)
      while ((position = index(text, needle)) > 0) {
        count++
        text = substr(text, position + length(needle))
      }
    }
    END { exit !(count >= minimum) }
  ' "$file" 2>/dev/null
}

service_redirect_is_reachable_only() {
  local service_name final_url host
  service_name=$1
  final_url=$2
  host=$(service_url_host "$final_url") || return 1
  case "$service_name:$host" in
    youtube:consent.youtube.com|youtube:consent.google.com) return 0 ;;
    gemini:accounts.google.com|gemini:consent.google.com) return 0 ;;
  esac
  return 1
}

extract_youtube_playability_objects() {
  LC_ALL=C awk '
    BEGIN {
      target = "\"playabilityStatus\""
      target_length = length(target)
      mode = 0
    }
    {
      rest = $0 "\n"
      while (length(rest) > 0) {
        if (mode == 0) {
          pos = index(rest, target)
          if (pos == 0) break
          rest = substr(rest, pos + target_length)
          mode = 1
          continue
        }
        if (mode == 1) {
          sub(/^[[:space:]]+/, "", rest)
          if (length(rest) == 0) break
          if (substr(rest, 1, 1) == ":") {
            rest = substr(rest, 2)
            mode = 2
          } else {
            mode = 0
          }
          continue
        }
        if (mode == 2) {
          sub(/^[[:space:]]+/, "", rest)
          if (length(rest) == 0) break
          if (substr(rest, 1, 1) == "{") {
            object = "{"
            depth = 1
            in_string = 0
            escaped = 0
            rest = substr(rest, 2)
            mode = 3
          } else {
            mode = 0
          }
          continue
        }
        rest_len = length(rest)
        consumed = rest_len
        for (i = 1; i <= rest_len; i++) {
          character = substr(rest, i, 1)
          object = object character
          if (in_string) {
            if (escaped) {
              escaped = 0
            } else if (character == "\\") {
              escaped = 1
            } else if (character == "\"") {
              in_string = 0
            }
          } else if (character == "\"") {
            in_string = 1
          } else if (character == "{") {
            depth++
          } else if (character == "}") {
            depth--
            if (depth == 0) {
              print object
              object = ""
              mode = 0
              consumed = i
              break
            }
          }
        }
        rest = substr(rest, consumed + 1)
      }
    }
  ' "$1" 2>/dev/null
}

select_first_valid_youtube_playability() {
  local raw selected candidate
  raw=${1:-}
  [ -n "$raw" ] || return 0
  selected=$(printf '%s' "$raw" | jq -c -s '
    map(select(
      type == "object" and
      (.status | type == "string") and
      ((has("reason") | not) or (.reason | type == "string"))
    )) | .[0] // empty
  ' 2>/dev/null) || selected=''
  if json_text_is_single_object "$selected"; then
    printf '%s\n' "$selected"
    return 0
  fi
  while IFS= read -r candidate || [ -n "$candidate" ]; do
    [ -n "$candidate" ] || continue
    selected=$(printf '%s' "$candidate" | jq -c '
      select(
        type == "object" and
        (.status | type == "string") and
        ((has("reason") | not) or (.reason | type == "string"))
      )
    ' 2>/dev/null) || selected=''
    if json_text_is_single_object "$selected"; then
      printf '%s\n' "$selected"
      return 0
    fi
  done <<EOF
$raw
EOF
}

extract_netflix_region() {
  local headers_file body_file region
  headers_file=$1
  body_file=$2
  region=''
  if [ -r "$headers_file" ]; then
    region=$(LC_ALL=C awk '
      {
        line = $0
        sub(/\r$/, "", line)
        lower = tolower(line)
        if (lower ~ /^[[:space:]]*x-originating-url[[:space:]]*:/) {
          sub(/^[[:space:]]*x-originating-url[[:space:]]*:[[:space:]]*/, "", lower)
          if (match(lower, /^https?:\/\/www\.netflix\.com\/[a-z][a-z](-[a-z][a-z])?(\/|$)/)) {
            rest = substr(lower, index(lower, "netflix.com/") + 12)
            code = toupper(substr(rest, 1, 2))
            if (code ~ /^[A-Z][A-Z]$/) found = code
          }
        }
      }
      END { if (found != "") print found }
    ' "$headers_file" 2>/dev/null)
  fi
  if [ -z "$region" ] && [ -r "$body_file" ]; then
    region=$(LC_ALL=C awk '
      found == "" && match($0, /"(requestCountry|currentCountry|country|countryCode)"[[:space:]]*:[[:space:]]*"[A-Z][A-Z]"/) {
        seg = substr($0, RSTART, RLENGTH)
        found = substr(seg, length(seg) - 2, 2)
      }
      END { if (found != "") print found }
    ' "$body_file" 2>/dev/null)
  fi
  if [ -z "$region" ] && [ -r "$headers_file" ]; then
    region=$(LC_ALL=C awk '
      {
        line = $0
        sub(/\r$/, "", line)
        lower = tolower(line)
        if (lower ~ /^[[:space:]]*x-originating-url[[:space:]]*:/) {
          sub(/^[[:space:]]*x-originating-url[[:space:]]*:[[:space:]]*/, "", lower)
          if (lower ~ /^https?:\/\/www\.netflix\.com\/($|title\/|browse|login|signup)/) {
            found = "US"
          }
        }
      }
      END { if (found != "") print found }
    ' "$headers_file" 2>/dev/null)
  fi
  case "$region" in
    [A-Z][A-Z]) printf '%s\n' "$region" ;;
  esac
}

extract_youtube_region() {
  local body_file region
  body_file=$1
  region=''
  if [ -r "$body_file" ]; then
    region=$(LC_ALL=C awk '
      {
        if (primary == "" && match($0, /"INNERTUBE_CONTEXT_GL"[[:space:]]*:[[:space:]]*"[A-Z][A-Z]"/)) {
          seg = substr($0, RSTART, RLENGTH)
          primary = substr(seg, length(seg) - 2, 2)
        }
        if (secondary == "" && match($0, /"contentRegion"[[:space:]]*:[[:space:]]*"[A-Z][A-Z]"/)) {
          seg = substr($0, RSTART, RLENGTH)
          secondary = substr(seg, length(seg) - 2, 2)
        }
        if (tertiary == "" && match($0, /"GL"[[:space:]]*:[[:space:]]*"[A-Z][A-Z]"/)) {
          seg = substr($0, RSTART, RLENGTH)
          tertiary = substr(seg, length(seg) - 2, 2)
        }
      }
      END {
        if (primary != "") print primary
        else if (secondary != "") print secondary
        else if (tertiary != "") print tertiary
      }
    ' "$body_file" 2>/dev/null)
  fi
  case "$region" in
    [A-Z][A-Z]) printf '%s\n' "$region" ;;
  esac
}

classify_service_response() {
  local service_name curl_status http_code final_url headers_file body_file canonical_curl_status safe_final_url youtube_playability url_path
  service_name=${1:-unknown}
  curl_status=${2:-}
  http_code=${3:-000}
  final_url=${4:-}
  headers_file=${5:-}
  body_file=${6:-}

  case "$service_name" in
    netflix|youtube|chatgpt|gemini|grok|claude) ;;
    *) service_failed_result "$service_name" "$http_code" "$final_url" 'unsupported service'; return 0 ;;
  esac

  case "$curl_status" in
    ''|*[!0-9]*) service_failed_result "$service_name" "$http_code" "$final_url" 'invalid transport metadata'; return 0 ;;
  esac
  canonical_curl_status=$(printf '%s\n' "$curl_status" | sed 's/^0*//')
  [ -n "$canonical_curl_status" ] || canonical_curl_status=0
  if [ "${#canonical_curl_status}" -gt 3 ] || ! [ "$canonical_curl_status" -le 255 ] 2>/dev/null; then
    service_failed_result "$service_name" "$http_code" "$final_url" 'invalid transport metadata'
    return 0
  fi
  case "$http_code" in
    [1-5][0-9][0-9]) ;;
    *) service_failed_result "$service_name" "$http_code" "$final_url" 'no valid HTTP response'; return 0 ;;
  esac
  safe_final_url=$(sanitize_service_final_url "$final_url" 2>/dev/null) || safe_final_url=''
  if [ -z "$safe_final_url" ]; then
    service_failed_result "$service_name" "$http_code" '' 'invalid final URL'
    return 0
  fi
  if [ ! -f "$headers_file" ] || [ ! -r "$headers_file" ] || [ ! -f "$body_file" ] || [ ! -r "$body_file" ]; then
    service_failed_result "$service_name" "$http_code" "$final_url" 'response capture is unavailable'
    return 0
  fi

  if service_redirect_is_reachable_only "$service_name" "$final_url"; then
    service_classification_result "$service_name" reachable_only "$http_code" "$final_url" 'consent or account redirect reached'
    return 0
  fi

  if service_google_sorry_is_allowed "$service_name" "$final_url" && file_contains_ci "$body_file" 'unusual traffic'; then
    service_classification_result "$service_name" risk_blocked "$http_code" "$final_url" 'Google unusual-traffic challenge'
    return 0
  fi

  if ! service_final_origin_is_owned "$service_name" "$final_url"; then
    case "$http_code" in
      5??) service_classification_result "$service_name" failed "$http_code" "$final_url" "HTTP $http_code server error at untrusted final origin" ;;
      *) service_classification_result "$service_name" reachable_only "$http_code" "$final_url" 'HTTP response ended at an untrusted final origin' ;;
    esac
    return 0
  fi

  if service_response_is_authoritative_challenge "$headers_file" "$body_file" "$final_url"; then
    service_classification_result "$service_name" risk_blocked "$http_code" "$final_url" 'authoritative challenge response'
    return 0
  fi

  youtube_playability=''
  if [ "$service_name" = 'youtube' ]; then
    youtube_playability=$(select_first_valid_youtube_playability "$(extract_youtube_playability_objects "$body_file")")
    if ! json_text_is_single_object "$youtube_playability"; then
      youtube_playability=''
    fi
  fi

  case "$service_name" in
    netflix)
      if file_contains_ci "$body_file" 'Sorry Netflix is not available in your region'; then
        service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'Netflix explicitly unavailable in this region'
        return 0
      fi
      ;;
    youtube)
      if [ -n "$youtube_playability" ] &&
         printf '%s' "$youtube_playability" | jq -e '
           .status != "OK" and
           (.reason | type == "string" and test("not available in your country"; "i"))' >/dev/null 2>&1; then
        service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'YouTube playability explicitly unavailable in this country'
        return 0
      fi
      ;;
    chatgpt)
      if file_contains_ci "$body_file" 'unsupported_country' || file_contains_ci "$body_file" 'services are not available in your country'; then
        service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'ChatGPT explicitly unavailable in this country'
        return 0
      fi
      ;;
    gemini)
      if file_contains_ci "$body_file" "Gemini isn't currently supported in your country" && file_contains_ci "$body_file" 'Stay tuned'; then
        service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'Gemini explicitly unavailable in this country'
        return 0
      fi
      ;;
    grok)
      if file_matches_ci "$body_file" 'grok.{0,120}(is[[:space:]]+)?(not[[:space:]]+(currently[[:space:]]+)?available|unavailable).{0,120}(your[[:space:]]+)?(country|region)'; then
        service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'Grok explicitly unavailable in this country or region'
        return 0
      fi
      ;;
    claude)
      if file_contains_ci "$body_file" 'App unavailable' && file_contains_ci "$body_file" 'Claude is only available in certain regions'; then
        service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'Claude explicitly unavailable in this region'
        return 0
      fi
      ;;
  esac

  if [ "$canonical_curl_status" -ne 0 ]; then
    service_classification_result "$service_name" failed "$http_code" "$final_url" "HTTP transport failed (exit $canonical_curl_status)"
    return 0
  fi

  url_path=$(service_url_path "$safe_final_url" 2>/dev/null) || url_path=''

  case "$http_code" in
    2??)
      case "$service_name" in
        netflix)
          case "$url_path" in
            /title/70143836|/*/title/70143836|/title/81280792|/*/title/81280792)
              if { file_contains_ci "$body_file" 'Oh no!' && file_contains_ci "$body_file" 'available to watch in your country'; } ||
                 file_contains_ci "$body_file" 'title currently isn'; then
                service_classification_result "$service_name" reachable_only "$http_code" "$final_url" 'Netflix non-original title unavailable in this region'
                return 0
              fi
              if { file_contains_ci "$body_file" 'Breaking Bad' || file_contains_ci "$body_file" 'Ninjago' || file_contains_ci "$body_file" 'Join Now'; } &&
                 file_contains_ci "$body_file" 'Netflix'; then
                service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'Netflix non-original title is available'
                return 0
              fi
              ;;
          esac
          if file_contains_ci "$body_file" 'Unlimited movies' ||
             { file_contains_ci "$body_file" 'Watch Test Patterns' && file_phrase_count_at_least "$body_file" 'Test Patterns' 2; }; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'strong Netflix anonymous-flow markers'
            return 0
          fi
          ;;
        youtube)
          case "$url_path" in
            /premium|/premium/*)
              if file_contains_ci "$body_file" 'Premium is not available in your country'; then
                service_classification_result "$service_name" region_blocked "$http_code" "$final_url" 'YouTube Premium is not available in this country'
                return 0
              fi
              if file_contains_ci "$body_file" 'YouTube Premium' &&
                 { file_contains_ci "$body_file" 'Try ' || file_contains_ci "$body_file" 'Get YouTube Premium' || file_contains_ci "$body_file" 'All YouTube' || file_contains_ci "$body_file" 'INNERTUBE_CONTEXT_GL'; }; then
                service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'YouTube Premium entry is available'
                return 0
              fi
              ;;
          esac
          if youtube_oembed_is_available "$body_file"; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'YouTube oembed metadata is available'
            return 0
          fi
          if [ -n "$youtube_playability" ] &&
             printf '%s' "$youtube_playability" | jq -e '.status == "OK"' >/dev/null 2>&1; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'strong YouTube playable-video markers'
            return 0
          fi
          if [ -n "$youtube_playability" ] &&
             printf '%s' "$youtube_playability" | jq -e '.status == "LOGIN_REQUIRED"' >/dev/null 2>&1; then
            service_classification_result "$service_name" reachable_only "$http_code" "$final_url" 'YouTube requires sign-in to confirm this is not a bot'
            return 0
          fi
          ;;
        chatgpt)
          if file_contains_ci "$body_file" 'ChatGPT' &&
             { file_contains_ci "$body_file" 'Ready when you are' || file_contains_ci "$body_file" 'Log in' || file_contains_ci "$body_file" 'Sign up for free' || file_contains_ci "$body_file" 'Ask anything' || file_contains_ci "$body_file" 'New chat'; }; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'strong ChatGPT anonymous-flow markers'
            return 0
          fi
          ;;
        gemini)
          if file_contains_ci "$body_file" 'Gemini' &&
             { file_contains_ci "$body_file" 'Ask Gemini' || file_contains_ci "$body_file" 'Enter a prompt' || file_contains_ci "$body_file" 'Sign in'; }; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'strong Gemini app-flow markers'
            return 0
          fi
          ;;
        grok)
          if file_contains_ci "$body_file" 'Grok' &&
             { file_contains_ci "$body_file" 'What do you want to know?' || file_contains_ci "$body_file" 'og:title' || file_contains_ci "$body_file" 'Sign in' || file_contains_ci "$body_file" 'Log in'; }; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'strong Grok anonymous-flow markers'
            return 0
          fi
          ;;
        claude)
          if { file_contains_ci "$body_file" 'Claude' || file_contains_ci "$body_file" 'Anthropic'; } &&
             { file_contains_ci "$body_file" 'Continue with Google' || file_contains_ci "$body_file" 'Continue with email' || file_contains_ci "$body_file" 'Continue with SSO' || file_contains_ci "$body_file" 'Sign in' || file_contains_ci "$body_file" 'Log in'; }; then
            service_classification_result "$service_name" normal_flow "$http_code" "$final_url" 'strong Claude anonymous-flow markers'
            return 0
          fi
          ;;
      esac
      ;;
  esac

  case "$http_code" in
    5??) service_classification_result "$service_name" failed "$http_code" "$final_url" "HTTP $http_code server error" ;;
    404)
      if [ "$service_name" = 'netflix' ]; then
        case "$url_path" in
          /title/70143836|/*/title/70143836|/title/81280792|/*/title/81280792)
            service_classification_result "$service_name" reachable_only "$http_code" "$final_url" 'Netflix non-original title unavailable in this region'
            return 0
            ;;
        esac
      fi
      service_classification_result "$service_name" reachable_only "$http_code" "$final_url" "HTTP $http_code reached service without strong markers"
      ;;
    403) service_classification_result "$service_name" reachable_only "$http_code" "$final_url" '403 without explicit regional or challenge signal' ;;
    *) service_classification_result "$service_name" reachable_only "$http_code" "$final_url" "HTTP $http_code reached service without strong markers" ;;
  esac
}

check_service() {
  local service_name url capture_name meta_json curl_status http_code final_url headers_file body_file classification_result extracted_region
  local saved_http_max_body_bytes service_body_limit saved_user_agent saved_browser_profile
  service_name=${1:-unknown}
  url=${2:-}
  capture_name=''
  case "$service_name" in
    netflix)
      if [ "$url" = 'https://www.netflix.com/' ]; then
        capture_name='service_netflix_home'
      elif [ "$url" = 'https://www.netflix.com/title/80018499' ]; then
        capture_name='service_netflix_test_patterns'
      elif [ "$url" = 'https://www.netflix.com/title/70143836' ]; then
        capture_name='service_netflix_title_bb'
      elif [ "$url" = 'https://www.netflix.com/title/81280792' ]; then
        capture_name='service_netflix_title_ninjago'
      fi
      ;;
    youtube)
      if [ "$url" = 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' ]; then
        capture_name='service_youtube_test_video'
      elif [ "$url" = 'https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=M7lc1UVf-VE&format=json' ]; then
        capture_name='service_youtube_oembed'
      elif [ "$url" = 'https://www.youtube.com/premium?hl=en' ]; then
        capture_name='service_youtube_premium'
      fi
      ;;
    chatgpt)
      [ "$url" = 'https://chatgpt.com/' ] && capture_name='service_chatgpt_home'
      ;;
    gemini)
      [ "$url" = 'https://gemini.google.com/app?hl=en' ] && capture_name='service_gemini_app'
      ;;
    grok)
      [ "$url" = 'https://grok.com/chat' ] && capture_name='service_grok_chat'
      ;;
    claude)
      if [ "$url" = 'https://claude.ai/' ]; then
        capture_name='service_claude_home'
      elif [ "$url" = 'https://claude.ai/login' ]; then
        capture_name='service_claude_login'
      fi
      ;;
    *) service_failed_result "$service_name" 000 "$url" 'unsupported service'; return 0 ;;
  esac
  if [ -z "$capture_name" ]; then
    service_failed_result "$service_name" 000 "$url" 'unsupported service endpoint'
    return 0
  fi

  service_body_limit=$(safe_positive_integer "${SERVICE_HTTP_MAX_BODY_BYTES:-}" "$SERVICE_HTTP_MAX_BODY_BYTES_DEFAULT" "$HTTP_MAX_BODY_BYTES_CEILING")
  saved_http_max_body_bytes=${HTTP_MAX_BODY_BYTES:-}
  saved_user_agent=${USER_AGENT:-}
  saved_browser_profile=${HTTP_BROWSER_PROFILE:-0}
  HTTP_MAX_BODY_BYTES=$service_body_limit
  USER_AGENT=${SERVICE_USER_AGENT:-$USER_AGENT}
  HTTP_BROWSER_PROFILE=1
  meta_json=$(http_capture "$capture_name" "$url" 2>/dev/null)
  HTTP_MAX_BODY_BYTES=$saved_http_max_body_bytes
  USER_AGENT=$saved_user_agent
  HTTP_BROWSER_PROFILE=$saved_browser_profile
  if ! json_text_is_single_object "$meta_json" ||
     ! printf '%s' "$meta_json" | jq -e '
       type == "object" and
       (.curl_status | type == "number" and . >= 0 and . <= 255 and . == floor) and
       (.http_code | type == "string" and test("^[0-9][0-9][0-9]$")) and
       (.final_url | type == "string" and length > 0) and
       (.headers_file | type == "string" and length > 0) and
       (.body_file | type == "string" and length > 0) and
       (.body_status | type == "string") and
       (.body_writer_status | type == "number" and . == floor) and
       (.body_bytes | type == "number" and . >= 0 and . == floor) and
       (.body_limit | type == "number" and . > 0 and . == floor)' >/dev/null 2>&1; then
    service_failed_result "$service_name" 000 "$url" 'invalid HTTP capture metadata'
    return 0
  fi
  if ! printf '%s' "$meta_json" | jq -e '
        (.body_status == "ok" and .body_writer_status == 0 and .body_bytes <= .body_limit) or
        (.body_status == "too_large" and .body_writer_status == 3 and .body_bytes >= 0)' >/dev/null 2>&1; then
    http_code=$(printf '%s' "$meta_json" | jq -r '.http_code')
    final_url=$(printf '%s' "$meta_json" | jq -r '.final_url')
    service_failed_result "$service_name" "$http_code" "$final_url" 'HTTP body capture failed'
    return 0
  fi
  curl_status=$(printf '%s' "$meta_json" | jq -r '.curl_status')
  http_code=$(printf '%s' "$meta_json" | jq -r '.http_code')
  final_url=$(printf '%s' "$meta_json" | jq -r '.final_url')
  headers_file=$(printf '%s' "$meta_json" | jq -r '.headers_file')
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  if dir_exists "${SERVICE_META_DIR:-}"; then
    extracted_region=''
    case "$service_name" in
      netflix) extracted_region=$(extract_netflix_region "$headers_file" "$body_file") ;;
      youtube) extracted_region=$(extract_youtube_region "$body_file") ;;
    esac
    if [ -n "$extracted_region" ]; then
      printf '%s\n' "$extracted_region" > "$SERVICE_META_DIR/$capture_name.region" 2>/dev/null || true
    fi
  fi
  classification_result=$(classify_service_response "$service_name" "$curl_status" "$http_code" "$final_url" "$headers_file" "$body_file")
  normalize_service_result "$service_name" "$classification_result"
}

normalize_service_result() {
  local expected_service raw_result result_status http_code final_url reason safe_url
  expected_service=${1:-unknown}
  raw_result=${2:-}
  if ! json_text_is_single_object "$raw_result" ||
     ! printf '%s' "$raw_result" | jq -e --arg expected "$expected_service" '
       type == "object" and
       keys == ["final_url","http_code","reason","service","status"] and
       .service == $expected and
       (.status == "normal_flow" or .status == "region_blocked" or .status == "risk_blocked" or .status == "reachable_only" or .status == "failed") and
       (.http_code | type == "number" and . == floor and (. == 0 or (. >= 100 and . <= 599))) and
       (.final_url | type == "string") and
       (.reason | type == "string") and
       (if .status == "failed" then true else (.http_code >= 100 and .final_url != "") end)' >/dev/null 2>&1; then
    service_failed_result "$expected_service" 000 '' 'invalid service result'
    return 0
  fi
  result_status=$(printf '%s' "$raw_result" | jq -r '.status')
  http_code=$(printf '%s' "$raw_result" | jq -r '.http_code')
  final_url=$(printf '%s' "$raw_result" | jq -r '.final_url')
  reason=$(printf '%s' "$raw_result" | jq -r '.reason')
  if [ -n "$final_url" ]; then
    safe_url=$(sanitize_service_final_url "$final_url" 2>/dev/null) || safe_url=''
    if [ -z "$safe_url" ]; then
      service_failed_result "$expected_service" 000 '' 'invalid service result'
      return 0
    fi
  elif [ "$result_status" != 'failed' ]; then
    service_failed_result "$expected_service" 000 '' 'invalid service result'
    return 0
  fi
  service_classification_result "$expected_service" "$result_status" "$http_code" "$final_url" "$reason"
}

service_result_status() {
  local normalized_result
  normalized_result=$(normalize_service_result "$1" "$2")
  printf '%s' "$normalized_result" | jq -r '.status' 2>/dev/null
}

select_service_fallback_result() {
  local expected_service primary_result fallback_result primary_status fallback_status
  expected_service=$1
  primary_result=$(normalize_service_result "$expected_service" "$2")
  fallback_result=$(normalize_service_result "$expected_service" "$3")
  primary_status=$(service_result_status "$expected_service" "$primary_result")
  fallback_status=$(service_result_status "$expected_service" "$fallback_result")
  case "$primary_status" in
    normal_flow|region_blocked|risk_blocked) printf '%s\n' "$primary_result" ;;
    reachable_only)
      case "$fallback_status" in
        normal_flow|region_blocked|risk_blocked) printf '%s\n' "$fallback_result" ;;
        *) printf '%s\n' "$primary_result" ;;
      esac
      ;;
    failed)
      case "$fallback_status" in
        failed) printf '%s\n' "$primary_result" ;;
        *) printf '%s\n' "$fallback_result" ;;
      esac
      ;;
    *) service_failed_result "$expected_service" 000 '' 'invalid service result' ;;
  esac
}

read_service_region_meta() {
  local meta_dir name candidate value
  meta_dir=$1
  shift
  dir_exists "$meta_dir" || return 0
  for name in "$@"; do
    candidate="$meta_dir/$name.region"
    if [ -s "$candidate" ]; then
      value=$(sed -n '1p' "$candidate" 2>/dev/null)
      case "$value" in
        [A-Z][A-Z]) printf '%s\n' "$value"; return 0 ;;
      esac
    fi
  done
}

collect_netflix_streaming() {
  local meta_dir netflix netflix_status netflix_fallback original_proved catalog_access
  local nonorig1 nonorig1_status nonorig1_reason nonorig2 nonorig2_status nonorig2_reason orig_probe orig_status netflix_region
  meta_dir=${1:-}
  original_proved=0
  catalog_access=''
  netflix=$(SERVICE_META_DIR=$meta_dir check_service netflix 'https://www.netflix.com/')
  netflix=$(normalize_service_result netflix "$netflix")
  netflix_status=$(service_result_status netflix "$netflix")
  case "$netflix_status" in
    reachable_only|failed)
      netflix_fallback=$(SERVICE_META_DIR=$meta_dir check_service netflix 'https://www.netflix.com/title/80018499')
      netflix_fallback=$(normalize_service_result netflix "$netflix_fallback")
      if [ "$(service_result_status netflix "$netflix_fallback")" = 'normal_flow' ]; then
        original_proved=1
      fi
      netflix=$(select_service_fallback_result netflix "$netflix" "$netflix_fallback")
      netflix_status=$(service_result_status netflix "$netflix")
      ;;
  esac
  if [ "$netflix_status" = 'region_blocked' ]; then
    catalog_access='none'
  elif [ "$netflix_status" = 'normal_flow' ]; then
    nonorig1=$(SERVICE_META_DIR=$meta_dir check_service netflix 'https://www.netflix.com/title/70143836')
    nonorig1=$(normalize_service_result netflix "$nonorig1")
    nonorig1_status=$(service_result_status netflix "$nonorig1")
    nonorig1_reason=$(printf '%s' "$nonorig1" | jq -r '.reason // empty' 2>/dev/null)
    if [ "$nonorig1_status" = 'normal_flow' ]; then
      catalog_access='full'
    else
      nonorig2=$(SERVICE_META_DIR=$meta_dir check_service netflix 'https://www.netflix.com/title/81280792')
      nonorig2=$(normalize_service_result netflix "$nonorig2")
      nonorig2_status=$(service_result_status netflix "$nonorig2")
      nonorig2_reason=$(printf '%s' "$nonorig2" | jq -r '.reason // empty' 2>/dev/null)
      if [ "$nonorig2_status" = 'normal_flow' ]; then
        catalog_access='full'
      elif [ "$nonorig1_reason" = 'Netflix non-original title unavailable in this region' ] ||
           [ "$nonorig2_reason" = 'Netflix non-original title unavailable in this region' ]; then
        if [ "$original_proved" -eq 0 ]; then
          orig_probe=$(SERVICE_META_DIR=$meta_dir check_service netflix 'https://www.netflix.com/title/80018499')
          orig_probe=$(normalize_service_result netflix "$orig_probe")
          orig_status=$(service_result_status netflix "$orig_probe")
          [ "$orig_status" = 'normal_flow' ] && original_proved=1
        fi
        [ "$original_proved" -eq 1 ] && catalog_access='originals_only'
      fi
    fi
  fi
  netflix_region=$(read_service_region_meta "$meta_dir" service_netflix_title_bb service_netflix_title_ninjago service_netflix_test_patterns service_netflix_home)
  printf '%s' "$netflix" | jq -c \
    --arg region "$netflix_region" \
    --arg catalog "$catalog_access" \
    '. + {region:(if $region == "" then null else $region end),catalog_access:(if $catalog == "" then null else $catalog end)}'
}

collect_youtube_streaming() {
  local meta_dir youtube youtube_status youtube_reason youtube_fallback yt_prem yt_prem_status youtube_premium youtube_region
  meta_dir=${1:-}
  youtube_premium='null'
  youtube=$(SERVICE_META_DIR=$meta_dir check_service youtube 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en')
  youtube=$(normalize_service_result youtube "$youtube")
  youtube_status=$(service_result_status youtube "$youtube")
  youtube_reason=$(printf '%s' "$youtube" | jq -r '.reason // empty' 2>/dev/null)
  case "$youtube_status" in
    reachable_only|failed)
      if [ "$youtube_reason" != 'YouTube requires sign-in to confirm this is not a bot' ]; then
        youtube_fallback=$(SERVICE_META_DIR=$meta_dir check_service youtube 'https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=M7lc1UVf-VE&format=json')
        youtube_fallback=$(normalize_service_result youtube "$youtube_fallback")
        youtube=$(select_service_fallback_result youtube "$youtube" "$youtube_fallback")
        youtube_status=$(service_result_status youtube "$youtube")
      fi
      ;;
  esac
  case "$youtube_status" in
    normal_flow|reachable_only)
      yt_prem=$(SERVICE_META_DIR=$meta_dir check_service youtube 'https://www.youtube.com/premium?hl=en')
      yt_prem=$(normalize_service_result youtube "$yt_prem")
      yt_prem_status=$(service_result_status youtube "$yt_prem")
      case "$yt_prem_status" in
        normal_flow) youtube_premium='true' ;;
        region_blocked) youtube_premium='false' ;;
      esac
      ;;
  esac
  youtube_region=$(read_service_region_meta "$meta_dir" service_youtube_test_video service_youtube_premium)
  printf '%s' "$youtube" | jq -c \
    --arg region "$youtube_region" \
    --argjson premium "$youtube_premium" \
    '. + {region:(if $region == "" then null else $region end),premium_available:$premium}'
}

normalize_streaming_entry() {
  local expected_service raw_result core_result
  expected_service=$1
  raw_result=$2
  if ! json_text_is_single_object "$raw_result"; then
    service_failed_result "$expected_service" 000 '' 'invalid service result'
    return 0
  fi
  core_result=$(printf '%s' "$raw_result" | jq -c '{service,status,http_code,final_url,reason}' 2>/dev/null) || core_result=''
  core_result=$(normalize_service_result "$expected_service" "$core_result")
  if [ "$expected_service" = 'netflix' ]; then
    printf '%s' "$raw_result" | jq -c --argjson core "$core_result" '
      $core + {
        region:(if (.region | type) == "string" and (.region | test("^[A-Z]{2}$")) then .region else null end),
        catalog_access:(if .catalog_access == "full" or .catalog_access == "originals_only" or .catalog_access == "none" then .catalog_access else null end)
      }'
  else
    printf '%s' "$raw_result" | jq -c --argjson core "$core_result" '
      $core + {
        region:(if (.region | type) == "string" and (.region | test("^[A-Z]{2}$")) then .region else null end),
        premium_available:(if (.premium_available | type) == "boolean" then .premium_available else null end)
      }'
  fi
}

check_streaming_services() {
  local svc_dir netflix youtube netflix_pid youtube_pid
  svc_dir=$(service_temp_dir) || svc_dir=''
  if [ -n "$svc_dir" ]; then
    (
      collect_netflix_streaming "$svc_dir" > "$svc_dir/netflix.json"
    ) &
    netflix_pid=$!
    (
      collect_youtube_streaming "$svc_dir" > "$svc_dir/youtube.json"
    ) &
    youtube_pid=$!
    wait "$netflix_pid" 2>/dev/null || true
    wait "$youtube_pid" 2>/dev/null || true
    netflix=$(cat "$svc_dir/netflix.json" 2>/dev/null)
    youtube=$(cat "$svc_dir/youtube.json" 2>/dev/null)
    rm -rf "$svc_dir" 2>/dev/null || true
    netflix=$(normalize_streaming_entry netflix "$netflix")
    youtube=$(normalize_streaming_entry youtube "$youtube")
  else
    netflix=$(normalize_streaming_entry netflix "$(collect_netflix_streaming '')")
    youtube=$(normalize_streaming_entry youtube "$(collect_youtube_streaming '')")
  fi
  jq -cn --argjson netflix "$netflix" --argjson youtube "$youtube" '{netflix:$netflix,youtube:$youtube}'
}

check_ai_services() {
  local svc_dir chatgpt gemini grok claude chatgpt_pid gemini_pid grok_pid claude_pid claude_status claude_fallback
  svc_dir=$(service_temp_dir) || svc_dir=''
  if [ -n "$svc_dir" ]; then
    (
      chatgpt=$(check_service chatgpt 'https://chatgpt.com/')
      chatgpt=$(normalize_service_result chatgpt "$chatgpt")
      printf '%s\n' "$chatgpt" > "$svc_dir/chatgpt.json"
    ) &
    chatgpt_pid=$!
    (
      gemini=$(check_service gemini 'https://gemini.google.com/app?hl=en')
      gemini=$(normalize_service_result gemini "$gemini")
      printf '%s\n' "$gemini" > "$svc_dir/gemini.json"
    ) &
    gemini_pid=$!
    (
      grok=$(check_service grok 'https://grok.com/chat')
      grok=$(normalize_service_result grok "$grok")
      printf '%s\n' "$grok" > "$svc_dir/grok.json"
    ) &
    grok_pid=$!
    (
      claude=$(check_service claude 'https://claude.ai/')
      claude=$(normalize_service_result claude "$claude")
      claude_status=$(service_result_status claude "$claude")
      case "$claude_status" in
        reachable_only|failed)
          claude_fallback=$(check_service claude 'https://claude.ai/login')
          claude_fallback=$(normalize_service_result claude "$claude_fallback")
          claude=$(select_service_fallback_result claude "$claude" "$claude_fallback")
          ;;
      esac
      printf '%s\n' "$claude" > "$svc_dir/claude.json"
    ) &
    claude_pid=$!
    wait "$chatgpt_pid" 2>/dev/null || true
    wait "$gemini_pid" 2>/dev/null || true
    wait "$grok_pid" 2>/dev/null || true
    wait "$claude_pid" 2>/dev/null || true
    chatgpt=$(normalize_service_result chatgpt "$(cat "$svc_dir/chatgpt.json" 2>/dev/null)")
    gemini=$(normalize_service_result gemini "$(cat "$svc_dir/gemini.json" 2>/dev/null)")
    grok=$(normalize_service_result grok "$(cat "$svc_dir/grok.json" 2>/dev/null)")
    claude=$(normalize_service_result claude "$(cat "$svc_dir/claude.json" 2>/dev/null)")
    rm -rf "$svc_dir" 2>/dev/null || true
  else
    chatgpt=$(check_service chatgpt 'https://chatgpt.com/')
    chatgpt=$(normalize_service_result chatgpt "$chatgpt")
    gemini=$(check_service gemini 'https://gemini.google.com/app?hl=en')
    gemini=$(normalize_service_result gemini "$gemini")
    grok=$(check_service grok 'https://grok.com/chat')
    grok=$(normalize_service_result grok "$grok")
    claude=$(check_service claude 'https://claude.ai/')
    claude=$(normalize_service_result claude "$claude")
    claude_status=$(service_result_status claude "$claude")
    case "$claude_status" in
      reachable_only|failed)
        claude_fallback=$(check_service claude 'https://claude.ai/login')
        claude_fallback=$(normalize_service_result claude "$claude_fallback")
        claude=$(select_service_fallback_result claude "$claude" "$claude_fallback")
        ;;
    esac
  fi
  jq -cn \
    --argjson chatgpt "$chatgpt" \
    --argjson gemini "$gemini" \
    --argjson grok "$grok" \
    --argjson claude "$claude" \
    '{chatgpt:$chatgpt,gemini:$gemini,grok:$grok,claude:$claude}'
}

discover_ipv4() {
  local meta_json body_file parsed ip
  meta_json=$(http_capture cloudflare_trace 'https://www.cloudflare.com/cdn-cgi/trace')
  if is_http_success "$meta_json"; then
    body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
    parsed=$(parse_cloudflare_trace "$body_file" 2>/dev/null) || parsed=''
    ip=$(printf '%s' "$parsed" | jq -r '.ip // empty' 2>/dev/null)
    if is_ipv4 "$ip"; then
      printf '%s\n' "$parsed"
      return 0
    fi
  fi

  meta_json=$(http_capture ipify_ipv4 'https://api.ipify.org?format=json')
  if ! is_http_success "$meta_json"; then
    json_error 'ipify' 'error' 'unable to discover a valid public IPv4'
    return 0
  fi
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  if ! json_file_is_single_object "$body_file"; then
    json_error 'ipify' 'error' 'ipify response must contain exactly one JSON object'
    return 0
  fi
  ip=$(jq -r '.ip // empty' "$body_file" 2>/dev/null) || ip=''
  if ! is_ipv4 "$ip"; then
    json_error 'ipify' 'error' 'ipify returned an invalid IPv4 address'
    return 0
  fi
  jq -n --arg ip "$ip" '{source:"ipify",status:"ok",ip:$ip}'
}

discover_ipv6() {
  local meta_json body_file ip
  meta_json=$(http_capture ipify_ipv6 'https://api6.ipify.org?format=json' 6)
  if ! json_text_is_single_object "$meta_json"; then
    json_error 'ipify_ipv6' 'error' 'invalid HTTP metadata'
    return 0
  fi
  if ! is_http_success "$meta_json"; then
    if [ -n "${PROXY_URL:-}" ] && printf '%s' "$meta_json" | jq -e '
      type == "object" and
      (.curl_status == 6 or .curl_status == 7 or .curl_status == 52 or .curl_status == 56 or .curl_status == 97 or
       .http_code == "502" or .http_code == "503" or .http_code == "504")' >/dev/null 2>&1; then
      json_error 'ipify_ipv6' 'unavailable' 'public IPv6 path is unavailable via proxy'
    elif printf '%s' "$meta_json" | jq -e '
      type == "object" and
      has("curl_status") and has("http_code") and
      has("body_status") and has("body_writer_status") and
      has("body_bytes") and has("body_limit") and
      has("final_url") and has("content_type") and
      has("headers_file") and has("body_file") and has("error") and
      (.curl_status == 6 or .curl_status == 7) and
      .http_code == "000" and
      .body_status == "ok" and
      .body_writer_status == 0 and
      .body_bytes == 0 and
      (.body_limit | type == "number" and . > 0) and
      (.final_url | type == "string") and
      (.content_type | type == "string") and
      (.headers_file | type == "string") and
      (.body_file | type == "string") and
      ((.error | type) == "string" or .error == null)' >/dev/null 2>&1; then
      json_error 'ipify_ipv6' 'unavailable' 'public IPv6 path is unavailable'
    else
      json_error 'ipify_ipv6' 'error' 'IPv6 discovery request failed'
    fi
    return 0
  fi
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  if ! json_file_is_single_object "$body_file"; then
    json_error 'ipify_ipv6' 'error' 'ipify response must contain exactly one JSON object'
    return 0
  fi
  ip=$(jq -r '.ip // empty' "$body_file" 2>/dev/null) || ip=''
  if is_ipv6 "$ip"; then
    jq -n --arg ip "$ip" '{source:"ipify_ipv6",status:"ok",ip:$ip}'
  else
    json_error 'ipify_ipv6' 'error' 'ipify returned an invalid IPv6 address'
  fi
}

collect_ipwho() {
  local ip url meta_json body_file
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'ipwho.is' 'error' 'invalid IPv4 address'
    return 0
  fi
  url="https://ipwho.is/$ip"
  meta_json=$(http_capture ipwho "$url")
  if ! is_http_success "$meta_json"; then
    json_error 'ipwho.is' 'error' 'HTTP request failed'
    return 0
  fi
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  parse_single_object 'ipwho.is' parse_ipwho "$body_file"
}

collect_ripestat() {
  local ip url meta_json body_file
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'ripestat' 'error' 'invalid IPv4 address'
    return 0
  fi
  url="https://stat.ripe.net/data/network-info/data.json?resource=$ip&sourceapp=ip_quality_check"
  meta_json=$(http_capture ripestat "$url")
  if ! is_http_success "$meta_json"; then
    json_error 'ripestat' 'error' 'HTTP request failed'
    return 0
  fi
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  parse_single_object 'ripestat' parse_ripe_network "$body_file"
}

is_ipv4_cidr() {
  local cidr prefix_ip prefix_length
  cidr=$1
  case "$cidr" in
    */*) prefix_ip=${cidr%/*}; prefix_length=${cidr#*/} ;;
    *) return 1 ;;
  esac
  is_ipv4 "$prefix_ip" || return 1
  case "$prefix_length" in ''|*[!0-9]*) return 1 ;; esac
  [ "$prefix_length" -ge 0 ] 2>/dev/null && [ "$prefix_length" -le 32 ] 2>/dev/null
}

validate_cymru_txt() {
  local raw_line field_count normalized old_ifs cymru_asns cymru_prefix cymru_country cymru_registry cymru_allocated cymru_asn
  raw_line=$1
  field_count=$(printf '%s\n' "$raw_line" | awk -F '|' '{print NF}')
  [ "$field_count" -eq 5 ] || return 1
  normalized=$(printf '%s\n' "$raw_line" | awk -F '|' '{for(i=1;i<=NF;i++){gsub(/^[[:space:]]+|[[:space:]]+$/, "", $i)}; printf "%s\t%s\t%s\t%s\t%s\n",$1,$2,$3,$4,$5}')
  old_ifs=$IFS
  IFS="$(printf '\t')"
  read -r cymru_asns cymru_prefix cymru_country cymru_registry cymru_allocated <<EOF
$normalized
EOF
  IFS=$old_ifs
  [ -n "$cymru_asns" ] && [ -n "$cymru_prefix" ] && [ -n "$cymru_country" ] && [ -n "$cymru_registry" ] || return 1
  case "$cymru_asns" in
    ''|*[!0-9\ ]*) return 1 ;;
  esac
  for cymru_asn in $cymru_asns; do
    case "$cymru_asn" in ''|*[!0-9]*) return 1 ;; esac
  done
  is_ipv4_cidr "$cymru_prefix"
}

collect_cymru() {
  local ip old_ifs query raw dig_status raw_line line best_line best_prefix_len current_prefix current_len invalid_found parsed
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'team_cymru' 'error' 'invalid IPv4 address'
    return 0
  fi
  old_ifs=$IFS
  IFS=.
  set -- $ip
  IFS=$old_ifs
  query="$4.$3.$2.$1.origin.asn.cymru.com"
  raw=$(dig +time="$DNS_WAIT_TIMEOUT" +tries="$DNS_TRIES" +short TXT "$query" 2>/dev/null)
  dig_status=$?
  if [ "$dig_status" -ne 0 ] || [ -z "$raw" ]; then
    json_error 'team_cymru' 'error' 'DNS query failed or returned no TXT data'
    return 0
  fi
  best_line=''
  best_prefix_len=-1
  invalid_found=0
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    case "$raw_line" in
      *[[:graph:]]*) ;;
      *) continue ;;
    esac
    line=$(printf '%s\n' "$raw_line" | sed 's/^"//;s/"$//')
    if ! validate_cymru_txt "$line"; then
      invalid_found=1
      break
    fi
    current_prefix=$(printf '%s\n' "$line" | awk -F '|' '{gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2}')
    current_len=${current_prefix#*/}
    if [ "$current_len" -gt "$best_prefix_len" ] 2>/dev/null; then
      best_prefix_len=$current_len
      best_line=$line
    fi
  done <<EOF
$raw
EOF
  if [ "$invalid_found" -ne 0 ] || [ -z "$best_line" ]; then
    json_error 'team_cymru' 'error' 'invalid TXT response'
    return 0
  fi
  parsed=$(parse_cymru_txt "$best_line" 2>/dev/null)
  if ! json_text_is_single_object "$parsed"; then
    json_error 'team_cymru' 'error' 'parser must return exactly one JSON object'
    return 0
  fi
  printf '%s\n' "$parsed"
}

collect_rdap() {
  local ip url meta_json body_file
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'rdap' 'error' 'invalid IPv4 address'
    return 0
  fi
  url="https://rdap-bootstrap.arin.net/bootstrap/ip/$ip"
  meta_json=$(http_capture rdap "$url")
  if ! is_http_success "$meta_json"; then
    json_error 'rdap' 'error' 'HTTP request failed'
    return 0
  fi
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  parse_single_object 'rdap' parse_rdap "$body_file"
}

collect_proxycheck() {
  local ip url meta_json body_status_present body_status http_code body_file response_status message
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'proxycheck.io' 'error' 'invalid IPv4 address'
    return 0
  fi
  url="https://proxycheck.io/v3/$ip?short=1&p=0&tag=0&ver=24-June-2026"
  meta_json=$(http_capture proxycheck "$url")
  if ! json_text_is_single_object "$meta_json" ||
     ! printf '%s' "$meta_json" | jq -e '
       type == "object" and
       (.curl_status | type == "number" and . >= 0 and . <= 255 and . == floor) and
       (.http_code | type == "string" and test("^[0-9][0-9][0-9]$")) and
       ((has("body_status") | not) or (.body_status | type == "string")) and
       (.body_file | type == "string" and length > 0)' >/dev/null 2>&1; then
    json_error 'proxycheck.io' 'error' 'invalid HTTP metadata'
    return 0
  fi
  body_status_present=$(printf '%s' "$meta_json" | jq -r 'has("body_status")')
  body_status=$(printf '%s' "$meta_json" | jq -r '.body_status // empty')
  if [ "$body_status_present" = 'true' ] && [ "$body_status" != 'ok' ]; then
    json_error 'proxycheck.io' 'error' 'HTTP body capture failed'
    return 0
  fi
  if ! printf '%s' "$meta_json" | jq -e '.curl_status == 0' >/dev/null 2>&1; then
    json_error 'proxycheck.io' 'error' 'HTTP request failed'
    return 0
  fi
  http_code=$(printf '%s' "$meta_json" | jq -r '.http_code')
  case "$http_code" in
    429) json_error 'proxycheck.io' 'limited' 'HTTP 429 quota or rate limit'; return 0 ;;
    401|403) json_error 'proxycheck.io' 'error' "HTTP $http_code denied"; return 0 ;;
    2??)
      if [ "$body_status_present" != 'true' ]; then
        json_error 'proxycheck.io' 'error' 'invalid HTTP metadata'
        return 0
      fi
      ;;
    *) json_error 'proxycheck.io' 'error' "HTTP $http_code"; return 0 ;;
  esac

  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  if ! json_file_is_single_object "$body_file"; then
    json_error 'proxycheck.io' 'error' 'response must contain exactly one JSON object'
    return 0
  fi
  response_status=$(jq -r '.status // empty' "$body_file" 2>/dev/null) || response_status=''
  message=$(jq -r '(.message // .warning // .denied // "") | tostring' "$body_file" 2>/dev/null) || message=''
  case "$response_status" in
    ok) parse_single_object 'proxycheck.io' parse_proxycheck "$body_file" "$ip" ;;
    warning)
      case "$message" in
        *[Qq]uota*|*[Ll]imit*|*[Rr]ate*) json_error 'proxycheck.io' 'limited' "${message:-proxycheck warning}" ;;
        *) json_error 'proxycheck.io' 'error' "${message:-proxycheck warning}" ;;
      esac
      ;;
    denied) json_error 'proxycheck.io' 'error' "${message:-request denied}" ;;
    *) json_error 'proxycheck.io' 'error' "${message:-unknown proxycheck response}" ;;
  esac
}

validate_tor_exit_list() {
  local file
  file=$1
  [ -s "$file" ] || return 1
  grep -Eqi '<!doctype|<html|<body' "$file" && return 1
  awk '
    BEGIN { valid = 0; invalid = 0 }
    /^[[:space:]]*$/ { next }
    {
      if ($0 !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) { invalid = 1; next }
      count = split($0, octets, ".")
      if (count != 4) { invalid = 1; next }
      for (i = 1; i <= 4; i++) {
        if (octets[i] < 0 || octets[i] > 255) invalid = 1
      }
      valid++
    }
    END { exit !(valid > 0 && invalid == 0) }
  ' "$file"
}

collect_tor() {
  local ip url meta_json body_file
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'tor_project' 'error' 'invalid IPv4 address'
    return 0
  fi
  url='https://check.torproject.org/torbulkexitlist'
  meta_json=$(http_capture tor_bulk_exit_list "$url")
  if ! is_http_success "$meta_json"; then
    json_error 'tor_project' 'error' 'HTTP request failed'
    return 0
  fi
  body_file=$(printf '%s' "$meta_json" | jq -r '.body_file')
  if ! validate_tor_exit_list "$body_file"; then
    json_error 'tor_project' 'error' 'invalid Tor exit list content'
    return 0
  fi
  parse_tor_exit_list "$ip" "$body_file"
}

reverse_ipv4() {
  local value old_ifs
  value=$1
  is_ipv4 "$value" || return 1
  old_ifs=$IFS
  IFS=.
  set -- $value
  IFS=$old_ifs
  printf '%s.%s.%s.%s\n' "$4" "$3" "$2" "$1"
}

normalize_dns_name() {
  local name
  name=$1
  name=${name%.}
  printf '%s\n' "$name" | tr '[:upper:]' '[:lower:]'
}

is_dns_hostname() {
  local name old_ifs label LC_ALL
  name=$1
  LC_ALL=C
  [ -n "$name" ] && [ "${#name}" -le 253 ] || return 1
  case "$name" in
    .*|*.|*..*|*[!A-Za-z0-9.-]*) return 1 ;;
  esac
  old_ifs=$IFS
  IFS=.
  set -- $name
  IFS=$old_ifs
  for label in "$@"; do
    [ -n "$label" ] && [ "${#label}" -le 63 ] || return 1
    case "$label" in
      -*|*-) return 1 ;;
    esac
  done
}

parse_dig_response() {
  local file status records answers answer_count a_record_count valid_count invalid_count
  file=$1
  if [ ! -r "$file" ]; then
    jq -n '{status:"UNKNOWN",answers:[],records:[],answer_record_count:0,a_record_count:0,valid_record_count:0,invalid_record_count:0}'
    return 0
  fi
  status=$(sed -n 's/.*status: \([A-Z][A-Z0-9]*\),.*/\1/p' "$file" | head -n 1)
  case "$status" in
    ''|*[!A-Z0-9]*) status='UNKNOWN' ;;
  esac
  answer_count=$(awk 'NF && $1 !~ /^;/ {count++} END {print count + 0}' "$file")
  a_record_count=$(awk 'NF && $1 !~ /^;/ && $4 == "A" {count++} END {print count + 0}' "$file")
  records=$(LC_ALL=C awk '
    function valid_ipv4(value, count, octets, i) {
      if (value !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
      count = split(value, octets, ".")
      if (count != 4) return 0
      for (i = 1; i <= 4; i++) {
        if (octets[i] !~ /^[0-9]+$/ || octets[i] < 0 || octets[i] > 255) return 0
      }
      return 1
    }
    function normalize_name(value) {
      sub(/\.$/, "", value)
      return tolower(value)
    }
    function valid_name(value, count, labels, i) {
      if (length(value) < 1 || length(value) > 253) return 0
      if (value ~ /^\./ || value ~ /\.$/ || value ~ /\.\./ || value ~ /[^a-z0-9.-]/) return 0
      count = split(value, labels, ".")
      for (i = 1; i <= count; i++) {
        if (length(labels[i]) < 1 || length(labels[i]) > 63) return 0
        if (labels[i] !~ /^[a-z0-9-]+$/ || labels[i] ~ /^-/ || labels[i] ~ /-$/) return 0
      }
      return 1
    }
    NF && $1 !~ /^;/ {
      if (NF != 5 || $2 !~ /^[0-9]+$/ || $3 != "IN" || $4 != "A") next
      owner = normalize_name($1)
      if (valid_name(owner) && valid_ipv4($5)) print owner "\t" $5
    }
  ' "$file" | jq -Rsc 'split("\n") | map(select(length > 0) | split("\t") | {owner:.[0],address:.[1]})')
  valid_count=$(printf '%s' "$records" | jq -r 'length')
  invalid_count=$((answer_count - valid_count))
  if [ "$invalid_count" -ne 0 ] 2>/dev/null ||
     { [ "$status" = 'NXDOMAIN' ] && [ "$answer_count" -ne 0 ] 2>/dev/null; }; then
    status='UNKNOWN'
    records='[]'
  fi
  answers=$(printf '%s' "$records" | jq -c 'map(.address)')
  jq -n \
    --arg status "$status" \
    --argjson answers "$answers" \
    --argjson records "$records" \
    --argjson answer_record_count "$answer_count" \
    --argjson a_record_count "$a_record_count" \
    --argjson valid_record_count "$valid_count" \
    --argjson invalid_record_count "$invalid_count" \
    '{status:$status,answers:$answers,records:$records,answer_record_count:$answer_record_count,a_record_count:$a_record_count,valid_record_count:$valid_record_count,invalid_record_count:$invalid_record_count}'
}

dns_temp_file() {
  local base_dir template
  base_dir=${RUN_DIR:-${TMPDIR:-/tmp}}
  [ -d "$base_dir" ] || base_dir=${TMPDIR:-/tmp}
  template="$base_dir/ip-quality-dns.XXXXXX"
  mktemp "$template"
}

query_dns_a() {
  local query normalized_query file dig_status parsed raw_count valid_count owner_mismatch parsed_status query_error
  query=$1
  normalized_query=$(normalize_dns_name "$query")
  if ! is_dns_hostname "$normalized_query"; then
    jq -n '{status:"UNKNOWN",answers:[],records:[],answer_record_count:0,a_record_count:0,valid_record_count:0,invalid_record_count:0,query_exit:1,query_error:"invalid query name"}'
    return 0
  fi
  file=$(dns_temp_file) || {
    jq -n '{status:"UNKNOWN",answers:[],records:[],answer_record_count:0,a_record_count:0,valid_record_count:0,invalid_record_count:0,query_exit:1,query_error:"cannot create DNS capture file"}'
    return 0
  }
  if dig +time="$DNS_WAIT_TIMEOUT" +tries="$DNS_TRIES" +noall +comments +answer A "$query" > "$file" 2>/dev/null; then
    dig_status=0
  else
    dig_status=$?
  fi
  parsed=$(parse_dig_response "$file")
  rm -f "$file"
  raw_count=$(printf '%s' "$parsed" | jq -r '.answer_record_count // 0' 2>/dev/null) || raw_count=0
  valid_count=$(printf '%s' "$parsed" | jq -r '.valid_record_count // 0' 2>/dev/null) || valid_count=0
  owner_mismatch=$(printf '%s' "$parsed" | jq -r --arg query "$normalized_query" '[.records[]? | select(.owner != $query)] | length' 2>/dev/null) || owner_mismatch=1
  parsed_status=$(printf '%s' "$parsed" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || parsed_status='UNKNOWN'
  query_error=''
  if [ "$dig_status" -ne 0 ]; then
    query_error='DNS query command failed'
  elif [ "$raw_count" -ne "$valid_count" ]; then
    query_error='malformed DNS A answer layout'
  elif [ "$owner_mismatch" -ne 0 ]; then
    query_error='A owner does not match queried name'
  elif [ "$parsed_status" = 'UNKNOWN' ] && [ "$raw_count" -ne 0 ]; then
    query_error='contradictory or invalid DNS answer response'
  fi
  if [ -n "$query_error" ]; then
    printf '%s' "$parsed" | jq -c \
      --argjson query_exit "$dig_status" \
      --arg query_error "$query_error" \
      '. + {status:"UNKNOWN",answers:[],query_exit:$query_exit,query_error:$query_error}'
  else
    printf '%s' "$parsed" | jq -c --argjson query_exit "$dig_status" '. + {query_exit:$query_exit,query_error:null}'
  fi
}

parse_dig_forward_response() {
  local file status records cnames answers answer_count a_record_count valid_count ignorable_count invalid_count
  file=$1
  if [ ! -r "$file" ]; then
    jq -n '{status:"UNKNOWN",answers:[],records:[],cnames:[],answer_record_count:0,a_record_count:0,valid_record_count:0,ignorable_record_count:0,invalid_record_count:0}'
    return 0
  fi
  status=$(sed -n 's/.*status: \([A-Z][A-Z0-9]*\),.*/\1/p' "$file" | head -n 1)
  case "$status" in
    ''|*[!A-Z0-9]*) status='UNKNOWN' ;;
  esac
  answer_count=$(awk 'NF && $1 !~ /^;/ {count++} END {print count + 0}' "$file")
  a_record_count=$(awk 'NF && $1 !~ /^;/ && $4 == "A" {count++} END {print count + 0}' "$file")
  records=$(LC_ALL=C awk '
    function valid_ipv4(value, count, octets, i) {
      if (value !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
      count = split(value, octets, ".")
      if (count != 4) return 0
      for (i = 1; i <= 4; i++) {
        if (octets[i] !~ /^[0-9]+$/ || octets[i] < 0 || octets[i] > 255) return 0
      }
      return 1
    }
    function normalize_name(value) {
      sub(/\.$/, "", value)
      return tolower(value)
    }
    function valid_name(value, count, labels, i) {
      if (length(value) < 1 || length(value) > 253) return 0
      if (value ~ /^\./ || value ~ /\.$/ || value ~ /\.\./ || value ~ /[^a-z0-9.-]/) return 0
      count = split(value, labels, ".")
      for (i = 1; i <= count; i++) {
        if (length(labels[i]) < 1 || length(labels[i]) > 63) return 0
        if (labels[i] !~ /^[a-z0-9-]+$/ || labels[i] ~ /^-/ || labels[i] ~ /-$/) return 0
      }
      return 1
    }
    NF && $1 !~ /^;/ {
      if (NF == 5 && $2 ~ /^[0-9]+$/ && $3 == "IN" && ($4 == "CNAME" || $4 == "DNAME")) {
        owner = normalize_name($1)
        target = normalize_name($5)
        if (valid_name(owner) && valid_name(target)) print "CNAME\t" owner "\t" target
        else print "BAD"
        next
      }
      if (NF == 5 && $2 ~ /^[0-9]+$/ && $3 == "IN" && $4 == "AAAA") {
        print "IGNORE"
        next
      }
      if (NF != 5 || $2 !~ /^[0-9]+$/ || $3 != "IN" || $4 != "A") {
        print "BAD"
        next
      }
      owner = normalize_name($1)
      if (valid_name(owner) && valid_ipv4($5)) print "A\t" owner "\t" $5
      else print "BAD"
    }
  ' "$file")
  valid_count=$(printf '%s\n' "$records" | awk -F '\t' '$1 == "A" {count++} END {print count + 0}')
  ignorable_count=$(printf '%s\n' "$records" | awk '$1 == "CNAME" || $1 == "IGNORE" {count++} END {print count + 0}')
  invalid_count=$(printf '%s\n' "$records" | awk '$1 == "BAD" {count++} END {print count + 0}')
  answers='[]'
  cnames='[]'
  if [ "$invalid_count" -ne 0 ] 2>/dev/null ||
     { [ "$status" = 'NXDOMAIN' ] && [ "$answer_count" -ne 0 ] 2>/dev/null; }; then
    status='UNKNOWN'
    records='[]'
  else
    cnames=$(printf '%s\n' "$records" | awk -F '\t' '$1 == "CNAME" && NF >= 3 {print $2 "\t" $3}' | jq -Rsc 'split("\n") | map(select(length > 0) | split("\t") | select(length == 2) | {owner:.[0],target:.[1]})')
    [ -n "$cnames" ] || cnames='[]'
    records=$(printf '%s\n' "$records" | awk -F '\t' '$1 == "A" && NF >= 3 {print $2 "\t" $3}' | jq -Rsc 'split("\n") | map(select(length > 0) | split("\t") | select(length == 2) | {owner:.[0],address:.[1]})')
    [ -n "$records" ] || records='[]'
    answers=$(printf '%s' "$records" | jq -c 'map(.address)' 2>/dev/null) || answers='[]'
    [ -n "$answers" ] || answers='[]'
  fi
  jq -n \
    --arg status "$status" \
    --argjson answers "$answers" \
    --argjson records "$records" \
    --argjson cnames "$cnames" \
    --argjson answer_record_count "$answer_count" \
    --argjson a_record_count "$a_record_count" \
    --argjson valid_record_count "$valid_count" \
    --argjson ignorable_record_count "$ignorable_count" \
    --argjson invalid_record_count "$invalid_count" \
    '{status:$status,answers:$answers,records:$records,cnames:$cnames,answer_record_count:$answer_record_count,a_record_count:$a_record_count,valid_record_count:$valid_record_count,ignorable_record_count:$ignorable_record_count,invalid_record_count:$invalid_record_count}'
}

query_forward_a() {
  local query normalized_query file dig_status parsed parsed_status query_error accepted
  query=$1
  normalized_query=$(normalize_dns_name "$query")
  if ! is_dns_hostname "$normalized_query"; then
    jq -n '{status:"UNKNOWN",answers:[],records:[],cnames:[],answer_record_count:0,a_record_count:0,valid_record_count:0,ignorable_record_count:0,invalid_record_count:0,query_exit:1,query_error:"invalid query name"}'
    return 0
  fi
  file=$(dns_temp_file) || {
    jq -n '{status:"UNKNOWN",answers:[],records:[],cnames:[],answer_record_count:0,a_record_count:0,valid_record_count:0,ignorable_record_count:0,invalid_record_count:0,query_exit:1,query_error:"cannot create DNS capture file"}'
    return 0
  }
  if dig +time="$DNS_WAIT_TIMEOUT" +tries="$DNS_TRIES" +noall +comments +answer A "$query" > "$file" 2>/dev/null; then
    dig_status=0
  else
    dig_status=$?
  fi
  parsed=$(parse_dig_forward_response "$file")
  rm -f "$file"
  parsed_status=$(printf '%s' "$parsed" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || parsed_status='UNKNOWN'
  accepted=$(printf '%s' "$parsed" | jq -c --arg query "$normalized_query" '
    def norm($name):
      if ($name | type) != "string" then ""
      else ($name | ascii_downcase | rtrimstr("."))
      end;
    (norm($query)) as $q |
    ([((.cnames // [])[] | {owner: norm(.owner), target: norm(.target)})]) as $cn |
    ([$q] + [$cn[].owner] + [$cn[].target] | unique) as $allowed |
    {
      answers: [((.records // [])[]) | . as $rec | select(($allowed | index(norm($rec.owner))) != null) | $rec.address],
      outsider_count: [((.records // [])[]) | . as $rec | select(($allowed | index(norm($rec.owner))) == null)] | length,
      invalid_count: (.invalid_record_count // 0)
    }
  ' 2>/dev/null) || accepted=''
  query_error=''
  if [ "$dig_status" -ne 0 ]; then
    query_error='DNS query command failed'
  elif ! json_text_is_single_object "$accepted"; then
    query_error='forward DNS parse failed'
  elif [ "$(printf '%s' "$accepted" | jq -r '.invalid_count // 1')" -ne 0 ] 2>/dev/null; then
    query_error='malformed DNS A answer layout'
  elif [ "$(printf '%s' "$accepted" | jq -r '.outsider_count // 1')" -ne 0 ] 2>/dev/null; then
    query_error='A owner is outside the CNAME chain'
  elif [ "$parsed_status" = 'UNKNOWN' ]; then
    query_error='contradictory or invalid DNS answer response'
  fi
  if [ -n "$query_error" ]; then
    printf '%s' "$parsed" | jq -c \
      --argjson query_exit "$dig_status" \
      --arg query_error "$query_error" \
      '. + {status:"UNKNOWN",answers:[],query_exit:$query_exit,query_error:$query_error}'
  else
    printf '%s' "$parsed" | jq -c \
      --argjson query_exit "$dig_status" \
      --argjson accepted "$accepted" \
      '. + {answers:$accepted.answers,query_exit:$query_exit,query_error:null}'
  fi
}

dnsbl_health_code_supported() {
  local zone code suffix
  zone=$1
  code=$2
  case "$zone:$code" in
    zen.spamhaus.org:127.0.0.2|zen.spamhaus.org:127.0.0.3|zen.spamhaus.org:127.0.0.4|zen.spamhaus.org:127.0.0.9|zen.spamhaus.org:127.0.0.10|zen.spamhaus.org:127.0.0.11|zen.spamhaus.org:127.0.0.30) return 0 ;;
    truncate.gbudb.net:127.0.0.2|bl.spamcop.net:127.0.0.2|psbl.surriel.com:127.0.0.2) return 0 ;;
    z.mailspike.net:127.0.0.2|z.mailspike.net:127.0.0.10|z.mailspike.net:127.0.0.11|z.mailspike.net:127.0.0.12|z.mailspike.net:127.0.0.16|z.mailspike.net:127.0.0.17|z.mailspike.net:127.0.0.18|z.mailspike.net:127.0.0.19|z.mailspike.net:127.0.0.20) return 0 ;;
    bl.blocklist.de:127.0.0.*)
      suffix=${code##*.}
      [ "$suffix" -ge 2 ] 2>/dev/null && [ "$suffix" -le 22 ] 2>/dev/null
      return
      ;;
  esac
  return 1
}

dnsbl_zone_healthy() {
  local zone positive negative positive_status negative_status code positive_count negative_count negative_record_count has_listing_code
  zone=$1
  positive=$2
  negative=$3
  positive_status=$(printf '%s' "$positive" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || return 1
  negative_status=$(printf '%s' "$negative" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || return 1
  [ "$positive_status" = 'NOERROR' ] || return 1
  positive_count=$(printf '%s' "$positive" | jq -r '.answers | length' 2>/dev/null) || return 1
  [ "$positive_count" -gt 0 ] 2>/dev/null || return 1
  has_listing_code=0
  while IFS= read -r code; do
    [ -n "$code" ] || continue
    dnsbl_health_code_supported "$zone" "$code" || return 1
    case "$zone:$code" in
      zen.spamhaus.org:127.0.0.10|zen.spamhaus.org:127.0.0.11) ;;
      z.mailspike.net:127.0.0.16|z.mailspike.net:127.0.0.17|z.mailspike.net:127.0.0.18|z.mailspike.net:127.0.0.19|z.mailspike.net:127.0.0.20) ;;
      *) has_listing_code=1 ;;
    esac
  done <<EOF
$(printf '%s' "$positive" | jq -r '.answers[]' 2>/dev/null)
EOF
  [ "$has_listing_code" -eq 1 ] || return 1
  case "$negative_status" in
    NXDOMAIN|NOERROR) ;;
    *) return 1 ;;
  esac
  negative_count=$(printf '%s' "$negative" | jq -r '.answers | length' 2>/dev/null) || return 1
  negative_record_count=$(printf '%s' "$negative" | jq -r '.answer_record_count // .a_record_count // 0' 2>/dev/null) || return 1
  [ "$negative_count" -eq 0 ] 2>/dev/null && [ "$negative_record_count" -eq 0 ] 2>/dev/null
}

dnsbl_result() {
  local name operator zone result_status weight codes reason
  name=$1
  operator=$2
  zone=$3
  result_status=$4
  weight=$5
  codes=$6
  reason=$7
  jq -n \
    --arg name "$name" \
    --arg operator "$operator" \
    --arg zone "$zone" \
    --arg status "$result_status" \
    --argjson weight "$weight" \
    --argjson codes "$codes" \
    --arg reason "$reason" \
    '{name:$name,operator:$operator,zone:$zone,status:$status,weight:$weight,codes:$codes,reason:(if $reason == "" then null else $reason end)}'
}

dnsbl_emit_spamhaus() {
  local output_file result_status codes reason
  output_file=$1
  result_status=$2
  codes=$3
  reason=$4
  dnsbl_result 'SBL' 'Spamhaus' 'zen.spamhaus.org' "$result_status" 5 "$codes" "$reason" >> "$output_file"
  dnsbl_result 'CSS' 'Spamhaus' 'zen.spamhaus.org' "$result_status" 4 "$codes" "$reason" >> "$output_file"
  dnsbl_result 'XBL' 'Spamhaus' 'zen.spamhaus.org' "$result_status" 4 "$codes" "$reason" >> "$output_file"
}

dnsbl_classify_spamhaus() {
  local response output_file status all_codes all_code_count record_count error_count unexpected_count component_codes component_status reason
  response=$1
  output_file=$2
  status=$(printf '%s' "$response" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || status='UNKNOWN'
  all_codes=$(printf '%s' "$response" | jq -c '.answers // []' 2>/dev/null) || all_codes='[]'
  all_code_count=$(printf '%s' "$all_codes" | jq -r 'length' 2>/dev/null) || all_code_count=0
  record_count=$(printf '%s' "$response" | jq -r '.answer_record_count // .a_record_count // 0' 2>/dev/null) || record_count=0
  case "$status" in
    NXDOMAIN)
      if [ "$all_code_count" -eq 0 ] 2>/dev/null && [ "$record_count" -eq 0 ] 2>/dev/null; then
        dnsbl_emit_spamhaus "$output_file" clean '[]' ''
      else
        dnsbl_emit_spamhaus "$output_file" unknown "$all_codes" 'contradictory NXDOMAIN response'
      fi
      return 0
      ;;
    NOERROR) ;;
    *)
      dnsbl_emit_spamhaus "$output_file" unknown "$all_codes" "DNS query status $status"
      return 0
      ;;
  esac

  error_count=$(printf '%s' "$response" | jq -r '[.answers[]? | select(. == "127.255.255.252" or . == "127.255.255.254" or . == "127.255.255.255")] | length' 2>/dev/null) || error_count=1
  if [ "$error_count" -gt 0 ] 2>/dev/null; then
    dnsbl_emit_spamhaus "$output_file" unknown "$all_codes" 'Spamhaus query-error response code'
    return 0
  fi
  unexpected_count=$(printf '%s' "$response" | jq -r '[.answers[]? | select(. != "127.0.0.2" and . != "127.0.0.3" and . != "127.0.0.4" and . != "127.0.0.9" and . != "127.0.0.10" and . != "127.0.0.11" and . != "127.0.0.30")] | length' 2>/dev/null) || unexpected_count=1
  if [ "$unexpected_count" -gt 0 ] 2>/dev/null; then
    dnsbl_emit_spamhaus "$output_file" unknown "$all_codes" 'unexpected Spamhaus response code'
    return 0
  fi

  component_codes=$(printf '%s' "$response" | jq -c '[.answers[]? | select(. == "127.0.0.2" or . == "127.0.0.9" or . == "127.0.0.30")]' 2>/dev/null) || component_codes='[]'
  if [ "$(printf '%s' "$component_codes" | jq -r 'length')" -gt 0 ]; then component_status=listed; reason='listed by Spamhaus SBL'; else component_status=clean; reason=''; fi
  dnsbl_result 'SBL' 'Spamhaus' 'zen.spamhaus.org' "$component_status" 5 "$component_codes" "$reason" >> "$output_file"

  component_codes=$(printf '%s' "$response" | jq -c '[.answers[]? | select(. == "127.0.0.3")]' 2>/dev/null) || component_codes='[]'
  if [ "$(printf '%s' "$component_codes" | jq -r 'length')" -gt 0 ]; then component_status=listed; reason='listed by Spamhaus CSS'; else component_status=clean; reason=''; fi
  dnsbl_result 'CSS' 'Spamhaus' 'zen.spamhaus.org' "$component_status" 4 "$component_codes" "$reason" >> "$output_file"

  component_codes=$(printf '%s' "$response" | jq -c '[.answers[]? | select(. == "127.0.0.4")]' 2>/dev/null) || component_codes='[]'
  if [ "$(printf '%s' "$component_codes" | jq -r 'length')" -gt 0 ]; then component_status=listed; reason='listed by Spamhaus XBL'; else component_status=clean; reason=''; fi
  dnsbl_result 'XBL' 'Spamhaus' 'zen.spamhaus.org' "$component_status" 4 "$component_codes" "$reason" >> "$output_file"
}

dnsbl_classify_single() {
  local name operator zone weight response output_file status codes answer_count record_count code unsupported listed_codes listed_count
  name=$1
  operator=$2
  zone=$3
  weight=$4
  response=$5
  output_file=$6
  status=$(printf '%s' "$response" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || status='UNKNOWN'
  codes=$(printf '%s' "$response" | jq -c '.answers // []' 2>/dev/null) || codes='[]'
  answer_count=$(printf '%s' "$codes" | jq -r 'length' 2>/dev/null) || answer_count=0
  record_count=$(printf '%s' "$response" | jq -r '.answer_record_count // .a_record_count // 0' 2>/dev/null) || record_count=0
  case "$status" in
    NXDOMAIN)
      if [ "$answer_count" -eq 0 ] 2>/dev/null && [ "$record_count" -eq 0 ] 2>/dev/null; then
        dnsbl_result "$name" "$operator" "$zone" clean "$weight" '[]' '' >> "$output_file"
      else
        dnsbl_result "$name" "$operator" "$zone" unknown "$weight" "$codes" 'contradictory NXDOMAIN response' >> "$output_file"
      fi
      return 0
      ;;
    NOERROR) ;;
    *)
      dnsbl_result "$name" "$operator" "$zone" unknown "$weight" "$codes" "DNS query status $status" >> "$output_file"
      return 0
      ;;
  esac
  answer_count=$(printf '%s' "$codes" | jq -r 'length' 2>/dev/null) || answer_count=0
  if [ "$answer_count" -eq 0 ] 2>/dev/null; then
    dnsbl_result "$name" "$operator" "$zone" clean "$weight" '[]' '' >> "$output_file"
    return 0
  fi
  unsupported=false
  while IFS= read -r code; do
    [ -n "$code" ] || continue
    dnsbl_health_code_supported "$zone" "$code" || unsupported=true
  done <<EOF
$(printf '%s' "$codes" | jq -r '.[]' 2>/dev/null)
EOF
  if [ "$unsupported" = true ]; then
    dnsbl_result "$name" "$operator" "$zone" unknown "$weight" "$codes" 'unexpected DNSBL response code' >> "$output_file"
  elif [ "$zone" = 'z.mailspike.net' ]; then
    listed_codes=$(printf '%s' "$codes" | jq -c '[.[] | select(. == "127.0.0.2" or . == "127.0.0.10" or . == "127.0.0.11" or . == "127.0.0.12")]' 2>/dev/null) || listed_codes='[]'
    listed_count=$(printf '%s' "$listed_codes" | jq -r 'length' 2>/dev/null) || listed_count=0
    if [ "$listed_count" -gt 0 ] 2>/dev/null; then
      dnsbl_result "$name" "$operator" "$zone" listed "$weight" "$listed_codes" "listed by $name" >> "$output_file"
    else
      dnsbl_result "$name" "$operator" "$zone" clean "$weight" '[]' '' >> "$output_file"
    fi
  else
    dnsbl_result "$name" "$operator" "$zone" listed "$weight" "$codes" "listed by $name" >> "$output_file"
  fi
}

dnsbl_unknown_results() {
  local reason
  reason=$1
  jq -n --arg reason "$reason" '[
    {name:"SBL",operator:"Spamhaus",zone:"zen.spamhaus.org",status:"unknown",weight:5,codes:[],reason:$reason},
    {name:"CSS",operator:"Spamhaus",zone:"zen.spamhaus.org",status:"unknown",weight:4,codes:[],reason:$reason},
    {name:"XBL",operator:"Spamhaus",zone:"zen.spamhaus.org",status:"unknown",weight:4,codes:[],reason:$reason},
    {name:"GBUdb Truncate",operator:"GBUdb",zone:"truncate.gbudb.net",status:"unknown",weight:5,codes:[],reason:$reason},
    {name:"Mailspike",operator:"Mailspike",zone:"z.mailspike.net",status:"unknown",weight:4,codes:[],reason:$reason},
    {name:"SpamCop",operator:"SpamCop",zone:"bl.spamcop.net",status:"unknown",weight:3,codes:[],reason:$reason},
    {name:"PSBL",operator:"PSBL",zone:"psbl.surriel.com",status:"unknown",weight:2,codes:[],reason:$reason},
    {name:"blocklist.de",operator:"blocklist.de",zone:"bl.blocklist.de",status:"unknown",weight:1,codes:[],reason:$reason}
  ]'
}

check_dnsbl_zone() {
  local zone reversed zone_output name operator weight positive negative response spamhaus_error_codes spamhaus_error_count
  zone=$1
  reversed=$2
  zone_output=$3
  case "$zone" in
    zen.spamhaus.org) name=''; operator='Spamhaus'; weight=0 ;;
    truncate.gbudb.net) name='GBUdb Truncate'; operator='GBUdb'; weight=5 ;;
    z.mailspike.net) name='Mailspike'; operator='Mailspike'; weight=4 ;;
    bl.spamcop.net) name='SpamCop'; operator='SpamCop'; weight=3 ;;
    psbl.surriel.com) name='PSBL'; operator='PSBL'; weight=2 ;;
    bl.blocklist.de) name='blocklist.de'; operator='blocklist.de'; weight=1 ;;
    *) return 1 ;;
  esac
  positive=$(query_dns_a "2.0.0.127.$zone")
  negative=$(query_dns_a "1.0.0.127.$zone")
  if ! dnsbl_zone_healthy "$zone" "$positive" "$negative"; then
    if [ "$zone" = 'zen.spamhaus.org' ]; then
      spamhaus_error_codes=$(jq -cn --argjson pos "$positive" --argjson neg "$negative" '[($pos.answers // [])[], ($neg.answers // [])[] | select(. == "127.255.255.252" or . == "127.255.255.254" or . == "127.255.255.255")] | unique' 2>/dev/null) || spamhaus_error_codes='[]'
      spamhaus_error_count=$(printf '%s' "$spamhaus_error_codes" | jq -r 'length' 2>/dev/null) || spamhaus_error_count=0
      if [ "$spamhaus_error_count" -gt 0 ] 2>/dev/null; then
        dnsbl_emit_spamhaus "$zone_output" unknown "$spamhaus_error_codes" 'Spamhaus query-error response code'
      else
        dnsbl_emit_spamhaus "$zone_output" unknown '[]' 'DNSBL zone health check failed'
      fi
    else
      dnsbl_result "$name" "$operator" "$zone" unknown "$weight" '[]' 'DNSBL zone health check failed' >> "$zone_output"
    fi
    return 0
  fi
  response=$(query_dns_a "$reversed.$zone")
  if [ "$zone" = 'zen.spamhaus.org' ]; then
    dnsbl_classify_spamhaus "$response" "$zone_output"
  else
    dnsbl_classify_single "$name" "$operator" "$zone" "$weight" "$response" "$zone_output"
  fi
}

check_dnsbl() {
  local ip reversed output_file zone_dir base_dir zone idx pid pids
  ip=$1
  output_file=$(dns_temp_file) || {
    dnsbl_unknown_results 'cannot create DNSBL output temp capture file'
    return 0
  }
  : > "$output_file"
  if ! is_ipv4 "$ip"; then
    dnsbl_emit_spamhaus "$output_file" unknown '[]' 'invalid IPv4 address'
    dnsbl_result 'GBUdb Truncate' 'GBUdb' 'truncate.gbudb.net' unknown 5 '[]' 'invalid IPv4 address' >> "$output_file"
    dnsbl_result 'Mailspike' 'Mailspike' 'z.mailspike.net' unknown 4 '[]' 'invalid IPv4 address' >> "$output_file"
    dnsbl_result 'SpamCop' 'SpamCop' 'bl.spamcop.net' unknown 3 '[]' 'invalid IPv4 address' >> "$output_file"
    dnsbl_result 'PSBL' 'PSBL' 'psbl.surriel.com' unknown 2 '[]' 'invalid IPv4 address' >> "$output_file"
    dnsbl_result 'blocklist.de' 'blocklist.de' 'bl.blocklist.de' unknown 1 '[]' 'invalid IPv4 address' >> "$output_file"
    jq -s . "$output_file"
    rm -f "$output_file"
    return 0
  fi
  reversed=$(reverse_ipv4 "$ip")
  base_dir=${RUN_DIR:-${TMPDIR:-/tmp}}
  [ -d "$base_dir" ] || base_dir=${TMPDIR:-/tmp}
  zone_dir=$(mktemp -d "$base_dir/ip-quality-dnsbl.XXXXXX" 2>/dev/null) || zone_dir=''

  if [ -n "$zone_dir" ]; then
    idx=0
    pids=''
    for zone in zen.spamhaus.org truncate.gbudb.net z.mailspike.net bl.spamcop.net psbl.surriel.com bl.blocklist.de; do
      idx=$((idx + 1))
      : > "$zone_dir/$idx.jsonl"
      check_dnsbl_zone "$zone" "$reversed" "$zone_dir/$idx.jsonl" &
      pids="$pids $!"
    done
    for pid in $pids; do
      wait "$pid" 2>/dev/null || true
    done
    for idx in 1 2 3 4 5 6; do
      cat "$zone_dir/$idx.jsonl" >> "$output_file" 2>/dev/null || true
    done
    rm -rf "$zone_dir" 2>/dev/null || true
  else
    for zone in zen.spamhaus.org truncate.gbudb.net z.mailspike.net bl.spamcop.net psbl.surriel.com bl.blocklist.de; do
      check_dnsbl_zone "$zone" "$reversed" "$output_file"
    done
  fi
  jq -s . "$output_file"
  rm -f "$output_file"
}

neighbor_sample_size() {
  if [ "${NEIGHBORS_MODE:-auto}" = 'off' ]; then
    printf '0\n'
    return 0
  fi
  safe_nonnegative_integer "${NEIGHBOR_SAMPLE_SIZE:-}" "$NEIGHBOR_SAMPLE_SIZE_DEFAULT" "$NEIGHBOR_SAMPLE_SIZE_CEILING"
}

ipv4_subnet24() {
  local ip old_ifs
  ip=$1
  is_ipv4 "$ip" || return 1
  old_ifs=$IFS; IFS=.; set -- $ip; IFS=$old_ifs
  printf '%s.%s.%s.0/24\n' "$1" "$2" "$3"
}

select_neighbor_ipv4s() {
  local ip count old_ifs a b c h
  ip=$1
  count=${2:-$NEIGHBOR_SAMPLE_SIZE_DEFAULT}
  is_ipv4 "$ip" || return 1
  [ "$count" -gt 0 ] 2>/dev/null || return 0
  old_ifs=$IFS; IFS=.; set -- $ip; IFS=$old_ifs
  a=$1; b=$2; c=$3; h=$4
  LC_ALL=C awk -v prefix="$a.$b.$c." -v self="$h" -v limit="$count" '
    BEGIN {
      emitted = 0
      seen[self + 0] = 1
      adj[1] = self - 1
      adj[2] = self + 1
      adj[3] = self - 2
      adj[4] = self + 2
      for (i = 1; i <= 4 && emitted < limit; i++) {
        cand = adj[i]
        if (cand >= 1 && cand <= 254 && !(cand in seen)) {
          seen[cand] = 1
          printf "%s%d\tadjacent\n", prefix, cand
          emitted++
        }
      }
      n_spread = split("16 48 80 112 144 176 208 240 32 64 96 128 160 192 224 1 254 8 24 40 56 72 88 104 120 136 152 168 184 200 216 232 248 4 12 20 28 36 44 52 60", spread, " ")
      for (i = 1; i <= n_spread && emitted < limit; i++) {
        cand = spread[i] + 0
        if (cand >= 1 && cand <= 254 && !(cand in seen)) {
          seen[cand] = 1
          printf "%s%d\tsubnet\n", prefix, cand
          emitted++
        }
      }
      for (cand = 1; cand <= 254 && emitted < limit; cand++) {
        if (!(cand in seen)) {
          seen[cand] = 1
          printf "%s%d\tsubnet\n", prefix, cand
          emitted++
        }
      }
    }
  '
}

scan_tor_subnet_neighbors() {
  local ip tor_file old_ifs prefix matches total sample_ips
  ip=$1
  is_ipv4 "$ip" || {
    jq -cn '{status:"unavailable",other_exits_count:0,sample_ips:[]}'
    return 0
  }
  tor_file=''
  if [ -n "${TOR_EXIT_LIST_FILE:-}" ] && [ -f "$TOR_EXIT_LIST_FILE" ] && [ ! -L "$TOR_EXIT_LIST_FILE" ]; then
    tor_file=$TOR_EXIT_LIST_FILE
  elif [ -n "${RUN_DIR:-}" ] && [ -f "$RUN_DIR/http/tor_bulk_exit_list.body" ] && [ ! -L "$RUN_DIR/http/tor_bulk_exit_list.body" ]; then
    tor_file="$RUN_DIR/http/tor_bulk_exit_list.body"
  fi
  if [ -z "$tor_file" ] || ! validate_tor_exit_list "$tor_file"; then
    jq -cn '{status:"unavailable",other_exits_count:0,sample_ips:[]}'
    return 0
  fi
  old_ifs=$IFS; IFS=.; set -- $ip; IFS=$old_ifs
  prefix="$1.$2.$3."
  matches=$(LC_ALL=C awk -v prefix="$prefix" -v self="$ip" '
    index($0, prefix) == 1 && $0 != self && !seen[$0]++ { print $0 }
  ' "$tor_file")
  if [ -z "$matches" ]; then
    jq -cn '{status:"ok",other_exits_count:0,sample_ips:[]}'
    return 0
  fi
  total=$(printf '%s\n' "$matches" | awk 'NF {count++} END {print count + 0}')
  sample_ips=$(printf '%s\n' "$matches" | head -n 10 | jq -Rsc 'split("\n") | map(select(length > 0))')
  jq -cn \
    --argjson total "$total" \
    --argjson sample_ips "$sample_ips" \
    '{status:"ok",other_exits_count:$total,sample_ips:$sample_ips}'
}

probe_neighbor_dnsbl() {
  local neighbor_ip relation healthy_zones out_file reversed zone_file zone name operator weight response dnsbl_array score_json neighbor_timeout saved_dns_timeout
  neighbor_ip=$1
  relation=$2
  healthy_zones=$3
  out_file=$4
  reversed=$(reverse_ipv4 "$neighbor_ip") || return 0
  zone_file="$out_file.zones"
  : > "$zone_file"

  saved_dns_timeout=${DNS_WAIT_TIMEOUT:-3}
  neighbor_timeout=$(safe_positive_integer "$saved_dns_timeout" 2 2)
  DNS_WAIT_TIMEOUT=$neighbor_timeout
  for zone in $healthy_zones; do
    case "$zone" in
      zen.spamhaus.org) name=''; operator='Spamhaus'; weight=0 ;;
      truncate.gbudb.net) name='GBUdb Truncate'; operator='GBUdb'; weight=5 ;;
      z.mailspike.net) name='Mailspike'; operator='Mailspike'; weight=4 ;;
      bl.spamcop.net) name='SpamCop'; operator='SpamCop'; weight=3 ;;
      psbl.surriel.com) name='PSBL'; operator='PSBL'; weight=2 ;;
      bl.blocklist.de) name='blocklist.de'; operator='blocklist.de'; weight=1 ;;
      *) continue ;;
    esac
    response=$(query_dns_a "$reversed.$zone")
    if [ "$zone" = 'zen.spamhaus.org' ]; then
      dnsbl_classify_spamhaus "$response" "$zone_file"
    else
      dnsbl_classify_single "$name" "$operator" "$zone" "$weight" "$response" "$zone_file"
    fi
  done
  DNS_WAIT_TIMEOUT=$saved_dns_timeout

  dnsbl_array=$(jq -sc '.' "$zone_file" 2>/dev/null) || dnsbl_array='[]'
  rm -f "$zone_file"
  score_json=$(score_dnsbl "$dnsbl_array" 2>/dev/null) || score_json='{"score":0,"listed_count":0,"unknown_count":0,"reasons":[]}'
  printf '%s' "$dnsbl_array" | jq -c \
    --arg ip "$neighbor_ip" \
    --arg relation "$relation" \
    --argjson score_obj "$score_json" '
    ([.[] | select(.status == "clean" or .status == "listed")] | length > 0) as $checked |
    ([.[] | select(.status == "listed") | .name]) as $lists |
    ($score_obj.score // 0) as $score |
    {
      ip:$ip,
      relation:$relation,
      checked:$checked,
      listed:(($lists | length) > 0),
      high_risk:($score >= 4),
      lists:$lists,
      score:$score
    }' > "$out_file"
}

check_neighbors() {
  local ip subnet sample_size tor_json work_dir base_dir zone idx pid pids healthy_zones healthy_zones_json
  local sample_list neighbor_ip relation batch_pids batch_count neighbor_idx neighbor_rows
  local saved_dns_timeout neighbor_timeout
  ip=$1
  if ! is_ipv4 "$ip"; then
    jq -cn '{source:"neighbors",subnet:null,status:"unknown",reason:"invalid IPv4 address",tor:{status:"unavailable",other_exits_count:0,sample_ips:[]},dnsbl:{status:"unavailable",healthy_zones:[],sampled_count:0,checked_count:0,listed_count:0,high_risk_listed_count:0,clean_count:0,unknown_count:0,listed_ratio:0,by_dataset:{},listed_neighbors:[]}}'
    return 0
  fi
  subnet=$(ipv4_subnet24 "$ip")
  sample_size=$(neighbor_sample_size)
  if [ "$sample_size" -eq 0 ] 2>/dev/null; then
    jq -cn --arg subnet "$subnet" '
      {
        source:"neighbors",
        subnet:$subnet,
        status:"skipped",
        reason:"neighbor check disabled",
        tor:{status:"skipped",other_exits_count:0,sample_ips:[]},
        dnsbl:{status:"skipped",healthy_zones:[],sampled_count:0,checked_count:0,listed_count:0,high_risk_listed_count:0,clean_count:0,unknown_count:0,listed_ratio:0,by_dataset:{},listed_neighbors:[]}
      }'
    return 0
  fi

  tor_json=$(scan_tor_subnet_neighbors "$ip")
  base_dir=${RUN_DIR:-${TMPDIR:-/tmp}}
  [ -d "$base_dir" ] || base_dir=${TMPDIR:-/tmp}
  work_dir=$(mktemp -d "$base_dir/ip-quality-neighbors.XXXXXX" 2>/dev/null) || {
    jq -cn --arg subnet "$subnet" --argjson tor "$tor_json" '
      {
        source:"neighbors",
        subnet:$subnet,
        status:(if $tor.status == "ok" and $tor.other_exits_count >= 2 then "bad" elif $tor.status == "ok" and $tor.other_exits_count >= 1 then "noisy" else "unknown" end),
        reason:"cannot create neighbor probe workspace",
        tor:$tor,
        dnsbl:{status:"unavailable",healthy_zones:[],sampled_count:0,checked_count:0,listed_count:0,high_risk_listed_count:0,clean_count:0,unknown_count:0,listed_ratio:0,by_dataset:{},listed_neighbors:[]}
      }'
    return 0
  }

  # Discover healthy DNSBL zones in parallel so neighbor probes never hammer blocked zones.
  saved_dns_timeout=${DNS_WAIT_TIMEOUT:-3}
  neighbor_timeout=$(safe_positive_integer "$saved_dns_timeout" 2 2)
  idx=0
  pids=''
  for zone in zen.spamhaus.org truncate.gbudb.net z.mailspike.net bl.spamcop.net psbl.surriel.com bl.blocklist.de; do
    idx=$((idx + 1))
    (
      DNS_WAIT_TIMEOUT=$neighbor_timeout
      pos=$(query_dns_a "2.0.0.127.$zone")
      neg=$(query_dns_a "1.0.0.127.$zone")
      if dnsbl_zone_healthy "$zone" "$pos" "$neg"; then
        printf '%s\n' "$zone" > "$work_dir/health-$idx"
      fi
    ) &
    pids="$pids $!"
  done
  for pid in $pids; do
    wait "$pid" 2>/dev/null || true
  done

  healthy_zones=''
  for idx in 1 2 3 4 5 6; do
    if [ -s "$work_dir/health-$idx" ]; then
      zone=$(sed -n '1p' "$work_dir/health-$idx")
      if [ -n "$zone" ]; then
        healthy_zones="$healthy_zones $zone"
      fi
    fi
  done
  healthy_zones=${healthy_zones# }

  if [ -z "$healthy_zones" ]; then
    healthy_zones_json='[]'
    neighbor_rows='[]'
  else
    healthy_zones_json=$(printf '%s\n' $healthy_zones | jq -Rsc 'split("\n") | map(select(length > 0))')
    sample_list=$(select_neighbor_ipv4s "$ip" "$sample_size")
    neighbor_idx=0
    batch_count=0
    batch_pids=''
    while IFS="$(printf '\t')" read -r neighbor_ip relation; do
      [ -n "$neighbor_ip" ] || continue
      if cancellation_requested; then
        break
      fi
      neighbor_idx=$((neighbor_idx + 1))
      probe_neighbor_dnsbl "$neighbor_ip" "$relation" "$healthy_zones" "$work_dir/n-$neighbor_idx.json" &
      batch_pids="$batch_pids $!"
      batch_count=$((batch_count + 1))
      if [ "$batch_count" -ge 6 ]; then
        for pid in $batch_pids; do
          wait "$pid" 2>/dev/null || true
        done
        batch_pids=''
        batch_count=0
      fi
    done <<EOF
$sample_list
EOF
    for pid in $batch_pids; do
      wait "$pid" 2>/dev/null || true
    done
    : > "$work_dir/all-neighbors.jsonl"
    idx=1
    while [ "$idx" -le "$neighbor_idx" ]; do
      if [ -s "$work_dir/n-$idx.json" ]; then
        cat "$work_dir/n-$idx.json" >> "$work_dir/all-neighbors.jsonl"
      fi
      idx=$((idx + 1))
    done
    neighbor_rows=$(jq -sc '.' "$work_dir/all-neighbors.jsonl" 2>/dev/null) || neighbor_rows='[]'
  fi
  rm -rf "$work_dir" 2>/dev/null || true

  jq -cn \
    --arg subnet "$subnet" \
    --argjson sample_size "$sample_size" \
    --argjson tor "$tor_json" \
    --argjson healthy_zones "$healthy_zones_json" \
    --argjson rows "$neighbor_rows" '
    ($rows | length) as $observed |
    (if ($healthy_zones | length) == 0 then 0 else $sample_size end) as $sampled_count |
    ([$rows[] | select(.checked == true)] | length) as $checked_count |
    ([$rows[] | select(.listed == true)] | length) as $listed_count |
    ([$rows[] | select(.high_risk == true)] | length) as $high_risk_count |
    ([$rows[] | select(.checked == true and .listed == false)] | length) as $clean_count |
    (if $sampled_count > $checked_count then ($sampled_count - $checked_count) else 0 end) as $unknown_count |
    (if $checked_count == 0 then 0 else ((($listed_count * 1000 / $checked_count) | round) / 1000) end) as $listed_ratio |
    (
      reduce ($rows[] | select(.listed == true) | .lists[]) as $ds ({}; .[$ds] = ((.[$ds] // 0) + 1))
    ) as $by_dataset |
    (
      [$rows[] | select(.listed == true) | {ip, relation, lists, score}] |
      sort_by([(-.score), (if .relation == "adjacent" then 0 else 1 end), .ip])
    ) as $listed_neighbors |
    ($tor.status == "ok") as $tor_ok |
    ($tor.other_exits_count // 0) as $tor_count |
    (if ($healthy_zones | length) > 0 and $checked_count > 0 then "ok" else "unavailable" end) as $dnsbl_status |
    (
      if ($tor_ok and $tor_count >= 2) or
         ($checked_count > 0 and $listed_count >= 2 and ($listed_count * 4) >= $checked_count) or
         ($high_risk_count >= 2) then
        {
          status:"bad",
          reason:(
            [
              (if $tor_ok and $tor_count >= 2 then ("同 /24 存在 " + ($tor_count | tostring) + " 个其他 Tor 出口") else empty end),
              (if $checked_count > 0 and $listed_count >= 2 and ($listed_count * 4) >= $checked_count then ("抽样邻居 DNSBL 命中率较高（" + ($listed_count | tostring) + "/" + ($checked_count | tostring) + "）") else empty end),
              (if $high_risk_count >= 2 then (($high_risk_count | tostring) + " 个邻居命中高权重 DNSBL") else empty end)
            ] | join("；")
          )
        }
      elif ($tor_ok and $tor_count >= 1) or ($listed_count >= 1) then
        {
          status:"noisy",
          reason:(
            [
              (if $tor_ok and $tor_count >= 1 then ("同 /24 存在 " + ($tor_count | tostring) + " 个其他 Tor 出口") else empty end),
              (if $listed_count >= 1 then ("抽样邻居中有 " + ($listed_count | tostring) + "/" + ($checked_count | tostring) + " 个命中 DNSBL") else empty end)
            ] | join("；")
          )
        }
      elif $checked_count > 0 and ($checked_count * 2) >= $sampled_count then
        {
          status:"clean",
          reason:(if $tor_ok then "同 /24 未发现其他 Tor 出口且抽样邻居 DNSBL 干净" else "抽样邻居 DNSBL 干净（Tor 出口列表不可用）" end)
        }
      else
        {
          status:"unknown",
          reason:"缺少足够健康的 DNSBL 邻居抽样结果"
        }
      end
    ) as $verdict |
    {
      source:"neighbors",
      subnet:$subnet,
      status:$verdict.status,
      reason:$verdict.reason,
      tor:$tor,
      dnsbl:{
        status:$dnsbl_status,
        healthy_zones:$healthy_zones,
        sampled_count:$sampled_count,
        checked_count:$checked_count,
        listed_count:$listed_count,
        high_risk_listed_count:$high_risk_count,
        clean_count:$clean_count,
        unknown_count:$unknown_count,
        listed_ratio:$listed_ratio,
        by_dataset:$by_dataset,
        listed_neighbors:$listed_neighbors
      }
    }'
}

score_dnsbl() {
  local dnsbl_json
  dnsbl_json=$1
  if ! printf '%s' "$dnsbl_json" | jq -e 'type == "array"' >/dev/null 2>&1; then
    jq -n '{score:0,listed_count:0,unknown_count:0,reasons:[]}'
    return 0
  fi
  printf '%s' "$dnsbl_json" | jq -c '
    def safe_weight:
      (.weight // 0) as $weight |
      if ($weight | type) == "number" and $weight >= 0 then ($weight | floor) else 0 end;
    [.[] | select(type == "object")] as $items |
    [$items[] | select(.status? == "listed")] as $listed |
    [$items[] | select(.status? == "unknown")] as $unknown |
    ($listed | map(select(.operator? == "Spamhaus") | safe_weight) | sort | reverse) as $spamhaus_weights |
    ($listed | map(select(.operator? != "Spamhaus") | safe_weight) | add // 0) as $other_score |
    (if ($spamhaus_weights | length) == 0 then 0
     else [($spamhaus_weights[0] + (($spamhaus_weights | length) - 1)), 7] | min
     end) as $spamhaus_score |
    [($spamhaus_score + $other_score), 10] | min as $score |
    {
      score:$score,
      listed_count:($listed | length),
      unknown_count:($unknown | length),
      reasons:($listed | map(.name? // .operator? // "unnamed DNSBL listing"))
    }'
}

is_reverse_zone_name() {
  local name old_ifs label LC_ALL
  name=$1
  LC_ALL=C
  [ -n "$name" ] && [ "${#name}" -le 253 ] || return 1
  case "$name" in
    .*|*.|*..*|*[!A-Za-z0-9./-]*) return 1 ;;
  esac
  old_ifs=$IFS
  IFS=.
  set -- $name
  IFS=$old_ifs
  for label in "$@"; do
    [ -n "$label" ] && [ "${#label}" -le 63 ] || return 1
    case "$label" in
      -*|*-|/*|*/) return 1 ;;
    esac
  done
}

check_ptr() {
  local ip file dig_status status raw_ptr_count observed_ptr_count valid_ptr_count host_file record_file answer_line old_ifs raw_owner owner ttl rr_class rr_type raw_hostname extra_field hostname cname_target expected_owner hostnames confirmed forward_unknown response malformed_ptr
  ip=$1
  if ! is_ipv4 "$ip"; then
    json_error 'ptr' 'error' 'invalid IPv4 address'
    return 0
  fi
  file=$(dns_temp_file) || {
    json_error 'ptr' 'unknown' 'cannot create DNS capture file'
    return 0
  }
  if dig +time="$DNS_WAIT_TIMEOUT" +tries="$DNS_TRIES" +noall +comments +answer -x "$ip" > "$file" 2>/dev/null; then
    dig_status=0
  else
    dig_status=$?
  fi
  status=$(sed -n 's/.*status: \([A-Z][A-Z0-9]*\),.*/\1/p' "$file" | head -n 1)
  [ -n "$status" ] || status='UNKNOWN'
  if [ "$dig_status" -ne 0 ]; then status='UNKNOWN'; fi
  raw_ptr_count=$(awk 'NF && $1 !~ /^;/ {count++} END {print count + 0}' "$file")
  case "$status" in
    NXDOMAIN)
      rm -f "$file"
      if [ "$raw_ptr_count" -eq 0 ] 2>/dev/null; then
        jq -n --arg ip "$ip" '{source:"ptr",status:"none",ip:$ip,hostnames:[],forward_confirmed:false}'
      else
        jq -n --arg ip "$ip" '{source:"ptr",status:"unknown",ip:$ip,hostnames:[],forward_confirmed:false,error:"contradictory NXDOMAIN response with PTR records"}'
      fi
      return 0
      ;;
    NOERROR) ;;
    *)
      rm -f "$file"
      jq -n --arg ip "$ip" --arg dns_status "$status" '{source:"ptr",status:"unknown",ip:$ip,hostnames:[],forward_confirmed:false,error:("PTR query status " + $dns_status)}'
      return 0
      ;;
  esac

  host_file=$(dns_temp_file) || {
    rm -f "$file"
    json_error 'ptr' 'unknown' 'cannot create PTR hostname file'
    return 0
  }
  record_file=$(dns_temp_file) || {
    rm -f "$file" "$host_file"
    json_error 'ptr' 'unknown' 'cannot create PTR record capture file'
    return 0
  }
  : > "$host_file"
  : > "$record_file"
  malformed_ptr=false
  observed_ptr_count=0
  valid_ptr_count=0
  expected_owner="$(reverse_ipv4 "$ip").in-addr.arpa"
  while IFS= read -r answer_line || [ -n "$answer_line" ]; do
    raw_owner=''
    ttl=''
    rr_class=''
    rr_type=''
    raw_hostname=''
    extra_field=''
    old_ifs=$IFS
    IFS="$(printf ' \t')"
    read -r raw_owner ttl rr_class rr_type raw_hostname extra_field <<EOF
$answer_line
EOF
    IFS=$old_ifs
    [ -n "$raw_owner" ] || continue
    case "$raw_owner" in ';'*) continue ;; esac
    observed_ptr_count=$((observed_ptr_count + 1))
    if [ -z "$ttl" ] || [ -z "$rr_class" ] || [ -z "$rr_type" ] ||
       [ -z "$raw_hostname" ] || [ -n "$extra_field" ]; then
      malformed_ptr=true
      continue
    fi
    case "$ttl" in ''|*[!0-9]*) malformed_ptr=true; continue ;; esac
    if [ "$rr_class" != 'IN' ]; then
      malformed_ptr=true
      continue
    fi
    owner=$(normalize_dns_name "$raw_owner")
    if [ "$rr_type" = 'CNAME' ]; then
      cname_target=$(normalize_dns_name "$raw_hostname")
      if ! is_reverse_zone_name "$owner" || ! is_reverse_zone_name "$cname_target"; then
        malformed_ptr=true
        continue
      fi
      valid_ptr_count=$((valid_ptr_count + 1))
      printf 'CNAME\t%s\t%s\n' "$owner" "$cname_target" >> "$record_file"
    elif [ "$rr_type" = 'PTR' ]; then
      hostname=$(normalize_dns_name "$raw_hostname")
      if ! is_reverse_zone_name "$owner" || ! is_dns_hostname "$hostname"; then
        malformed_ptr=true
        continue
      fi
      valid_ptr_count=$((valid_ptr_count + 1))
      printf 'PTR\t%s\t%s\n' "$owner" "$hostname" >> "$record_file"
    else
      malformed_ptr=true
      continue
    fi
  done < "$file"
  rm -f "$file"
  if [ "$observed_ptr_count" -ne "$raw_ptr_count" ] 2>/dev/null ||
     [ "$valid_ptr_count" -ne "$raw_ptr_count" ] 2>/dev/null; then
    malformed_ptr=true
  fi
  if [ "$malformed_ptr" = false ]; then
    if ! LC_ALL=C awk -F '\t' -v expected="$expected_owner" '
      $1 == "CNAME" {
        cname_count++
        cname_owner[cname_count] = $2
        cname_target[cname_count] = $3
        next
      }
      $1 == "PTR" {
        ptr_count++
        ptr_owner[ptr_count] = $2
        ptr_host[ptr_count] = $3
      }
      END {
        allowed[expected] = 1
        changed = 1
        while (changed) {
          changed = 0
          for (i = 1; i <= cname_count; i++) {
            if ((cname_owner[i] in allowed) && !(cname_target[i] in allowed)) {
              allowed[cname_target[i]] = 1
              changed = 1
            }
          }
        }
        for (i = 1; i <= cname_count; i++) {
          if (!(cname_owner[i] in allowed)) exit 1
        }
        for (i = 1; i <= ptr_count; i++) {
          if (!(ptr_owner[i] in allowed)) exit 1
          print ptr_host[i]
        }
      }
    ' "$record_file" > "$host_file"; then
      malformed_ptr=true
    fi
  fi
  rm -f "$record_file"
  if [ "$malformed_ptr" = true ]; then
    rm -f "$host_file"
    jq -n --arg ip "$ip" '{source:"ptr",status:"unknown",ip:$ip,hostnames:[],forward_confirmed:false,error:"malformed PTR answer record"}'
    return 0
  fi
  awk '!seen[$0]++' "$host_file" > "$host_file.unique"
  mv "$host_file.unique" "$host_file"
  if [ ! -s "$host_file" ]; then
    rm -f "$host_file"
    jq -n --arg ip "$ip" '{source:"ptr",status:"none",ip:$ip,hostnames:[],forward_confirmed:false}'
    return 0
  fi

  confirmed=false
  forward_unknown=false
  while IFS= read -r hostname; do
    response=$(query_forward_a "$hostname")
    status=$(printf '%s' "$response" | jq -r '.status // "UNKNOWN"' 2>/dev/null) || status='UNKNOWN'
    case "$status" in
      NOERROR)
        if printf '%s' "$response" | jq -e --arg ip "$ip" '.answers | index($ip) != null' >/dev/null 2>&1; then
          confirmed=true
        fi
        ;;
      NXDOMAIN) ;;
      *) forward_unknown=true ;;
    esac
  done < "$host_file"
  hostnames=$(jq -Rsc 'split("\n") | map(select(length > 0))' < "$host_file")
  rm -f "$host_file"
  jq -n \
    --arg ip "$ip" \
    --argjson hostnames "$hostnames" \
    --argjson forward_confirmed "$confirmed" \
    --argjson forward_unknown "$forward_unknown" \
    '{source:"ptr",status:"ok",ip:$ip,hostnames:$hostnames,forward_confirmed:$forward_confirmed,forward_status:(if $forward_confirmed then "confirmed" elif $forward_unknown then "unknown" else "not_confirmed" end)}'
}

classify_smtp_transcript() {
  local file exit_status transcript_state result_status reason
  file=$1
  exit_status=$2
  case "$exit_status" in
    ''|*[!0-9]*) exit_status=1 ;;
    *)
      if [ "$exit_status" -gt 255 ] 2>/dev/null; then exit_status=1; fi
      ;;
  esac
  if [ -r "$file" ]; then
    transcript_state=$(awk '
      BEGIN {
        state = 0
        bad = 0
        rejection_code = ""
      }
      {
        sub(/\r$/, "", $0)
        code = substr($0, 1, 3)
        separator = substr($0, 4, 1)
        if (bad) next
        if (state == 4) {
          bad = 1
          next
        }
        if (rejection_code != "") {
          if (code == rejection_code && separator == "-") next
          if (code == rejection_code && separator == " ") {
            rejection_code = ""
            state = 4
            next
          }
          bad = 1
          next
        }
        if (code == "421" || code == "450" || code == "451" || code == "550" || code == "554") {
          if (separator == "-") {
            rejection_code = code
            next
          }
          if (separator == " ") {
            state = 4
            next
          }
          bad = 1
          next
        }
        if (state == 0) {
          if (code == "220" && separator == "-") next
          if (code == "220" && separator == " ") {
            state = 1
            next
          }
          bad = 1
          next
        }
        if (state == 1) {
          if (code == "250" && separator == "-") next
          if (code == "250" && separator == " ") {
            state = 2
            next
          }
          bad = 1
          next
        }
        if (state == 2) {
          if (code == "221" && separator == "-") {
            state = 5
            next
          }
          if (code == "221" && separator == " ") {
            state = 3
            next
          }
          bad = 1
          next
        }
        if (state == 5) {
          if (code == "221" && separator == "-") next
          if (code == "221" && separator == " ") {
            state = 3
            next
          }
          bad = 1
          next
        }
        bad = 1
      }
      END {
        if (!bad && state == 4 && rejection_code == "") print "remote_rejected"
        else if (!bad && state == 3) print "complete"
        else print "incomplete"
      }
    ' "$file")
  else
    transcript_state='incomplete'
  fi
  if [ "$transcript_state" = 'remote_rejected' ]; then
    result_status='remote_rejected'
    reason='test server returned a complete SMTP rejection (421/450/451/550/554)'
  elif [ "$transcript_state" = 'complete' ] && [ "$exit_status" -eq 0 ]; then
    result_status='available'
    reason='completed ordered banner, EHLO, and QUIT handshake'
  else
    result_status='blocked_or_unreachable'
    reason='connection failed, timed out, or did not complete the ordered safe handshake'
  fi
  jq -n \
    --arg source 'smtp25' \
    --arg host 'smtp.freesmtpservers.com' \
    --argjson port 25 \
    --arg status "$result_status" \
    --arg reason "$reason" \
    --argjson exit_status "$exit_status" \
    '{source:$source,host:$host,port:$port,status:$status,reason:$reason,exit_status:$exit_status}'
}

smtp_timeout_command() {
  if command -v timeout >/dev/null 2>&1; then
    printf 'timeout\n'
  elif command -v gtimeout >/dev/null 2>&1; then
    printf 'gtimeout\n'
  else
    return 1
  fi
}

smtp_optional_support_available() {
  smtp_timeout_command >/dev/null 2>&1 && command -v bash >/dev/null 2>&1
}

run_smtp25_handshake() {
  local transcript_file stderr_file timeout_cmd smtp_ipv4 smtp_timeout smtp_program
  transcript_file=$1
  stderr_file=$2
  timeout_cmd=$(smtp_timeout_command) || return 127
  smtp_timeout=$(safe_positive_integer "${SMTP_TIMEOUT:-}" "$SMTP_TIMEOUT_DEFAULT" "$SMTP_TIMEOUT_CEILING")
  smtp_ipv4=$(dig +time="$DNS_WAIT_TIMEOUT" +tries="$DNS_TRIES" +short A smtp.freesmtpservers.com 2>/dev/null | head -n 1)
  is_ipv4 "${smtp_ipv4:-}" || smtp_ipv4=''
  smtp_program='transcript_file=$1
smtp_ipv4=$2
if [ -n "$smtp_ipv4" ]; then
  exec 3<>"/dev/tcp/$smtp_ipv4/25" || exit 70
else
  exec 3<>/dev/tcp/smtp.freesmtpservers.com/25 || exit 70
fi
carriage_return=$(printf "\r")
banner_complete=false
rejection_code=
while IFS= read -r -t 5 line <&3; do
  line=${line%"$carriage_return"}
  printf "%s\n" "$line" >> "$transcript_file"
  if [ -n "$rejection_code" ]; then
    case "$rejection_code:$line" in
      421:421-*|450:450-*|451:451-*|550:550-*|554:554-*) continue ;;
      421:421\ *|450:450\ *|451:451\ *|550:550\ *|554:554\ *) exit 72 ;;
      *) exit 73 ;;
    esac
  fi
  case "$line" in
    220-*) continue ;;
    220\ *) banner_complete=true; break ;;
    421-*) rejection_code=421; continue ;;
    421\ *) exit 72 ;;
    450-*) rejection_code=450; continue ;;
    450\ *) exit 72 ;;
    451-*) rejection_code=451; continue ;;
    451\ *) exit 72 ;;
    550-*) rejection_code=550; continue ;;
    550\ *) exit 72 ;;
    554-*) rejection_code=554; continue ;;
    554\ *) exit 72 ;;
    *) exit 73 ;;
  esac
done
[ "$banner_complete" = true ] || exit 71
printf "EHLO ip-quality-check.invalid\r\n" >&3 || exit 74
ehlo_complete=false
rejection_code=
while IFS= read -r -t 4 line <&3; do
  line=${line%"$carriage_return"}
  printf "%s\n" "$line" >> "$transcript_file"
  if [ -n "$rejection_code" ]; then
    case "$rejection_code:$line" in
      421:421-*|450:450-*|451:451-*|550:550-*|554:554-*) continue ;;
      421:421\ *|450:450\ *|451:451\ *|550:550\ *|554:554\ *) exit 72 ;;
      *) exit 75 ;;
    esac
  fi
  case "$line" in
    250-*) continue ;;
    250\ *) ehlo_complete=true; break ;;
    421-*) rejection_code=421; continue ;;
    421\ *) exit 72 ;;
    450-*) rejection_code=450; continue ;;
    450\ *) exit 72 ;;
    451-*) rejection_code=451; continue ;;
    451\ *) exit 72 ;;
    550-*) rejection_code=550; continue ;;
    550\ *) exit 72 ;;
    554-*) rejection_code=554; continue ;;
    554\ *) exit 72 ;;
    *) exit 75 ;;
  esac
done
[ "$ehlo_complete" = true ] || exit 76
printf "QUIT\r\n" >&3 || exit 77
quit_complete=false
rejection_code=
while IFS= read -r -t 3 line <&3; do
  line=${line%"$carriage_return"}
  printf "%s\n" "$line" >> "$transcript_file"
  if [ -n "$rejection_code" ]; then
    case "$rejection_code:$line" in
      421:421-*|450:450-*|451:451-*|550:550-*|554:554-*) continue ;;
      421:421\ *|450:450\ *|451:451\ *|550:550\ *|554:554\ *) exit 72 ;;
      *) exit 79 ;;
    esac
  fi
  case "$line" in
    221-*) continue ;;
    221\ *) quit_complete=true; break ;;
    421-*) rejection_code=421; continue ;;
    421\ *) exit 72 ;;
    450-*) rejection_code=450; continue ;;
    450\ *) exit 72 ;;
    451-*) rejection_code=451; continue ;;
    451\ *) exit 72 ;;
    550-*) rejection_code=550; continue ;;
    550\ *) exit 72 ;;
    554-*) rejection_code=554; continue ;;
    554\ *) exit 72 ;;
    *) exit 79 ;;
  esac
done
[ "$quit_complete" = true ] || exit 78
exit 0'
  "$timeout_cmd" "$smtp_timeout" bash -c "$smtp_program" bash "$transcript_file" "$smtp_ipv4" 2> "$stderr_file"
}

check_smtp25() {
  local transcript_file stderr_file handshake_status result error_text base_dir
  if [ -n "${PROXY_URL:-}" ]; then
    jq -n '{source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"untested",reason:"SMTP port 25 probe is skipped in proxy mode"}'
    return 0
  fi
  if ! smtp_optional_support_available; then
    jq -n '{source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"untested",reason:"optional timeout or Bash support is unavailable"}'
    return 0
  fi
  transcript_file=$(dns_temp_file) || {
    jq -n '{source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"untested",reason:"cannot create SMTP transcript file"}'
    return 0
  }
  stderr_file="$transcript_file.stderr"
  : > "$transcript_file"
  : > "$stderr_file"
  if run_smtp25_handshake "$transcript_file" "$stderr_file"; then
    handshake_status=0
  else
    handshake_status=$?
  fi
  error_text=$(tr -d '\000-\010\013\014\016-\037\177' < "$stderr_file")
  case "$error_text" in
    *'/dev/tcp/'*'No such file or directory'*|*'/dev/tcp/'*'not supported'*|*'invalid redirection target'*)
      result=$(jq -n '{source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"untested",reason:"Bash /dev/tcp support is unavailable"}')
      ;;
    *) result=$(classify_smtp_transcript "$transcript_file" "$handshake_status") ;;
  esac
  rm -f "$transcript_file" "$stderr_file"
  printf '%s\n' "$result"
}

assess_ownership_consistency() {
  printf '%s' "$1" | jq -c '
    def asn_norm:
      tostring | sub("^AS"; "") | gsub("^[[:space:]]+|[[:space:]]+$"; "");
    def asn_set:
      if . == null then []
      elif type == "array" then [.[] | asn_norm | select(test("^[0-9]+$"))] | unique
      else [tostring | split(" ")[] | asn_norm | select(test("^[0-9]+$"))] | unique
      end;
    def source_asn($status; $value):
      if $status == "ok" then ($value | asn_set) else [] end;
    def concrete_country($status; $value):
      if $status == "ok" and ($value | type) == "string" and ($value | length) > 0 then
        ($value | ascii_upcase) as $cc |
        if ($cc == "EU" or $cc == "AP" or $cc == "ZZ") then empty else $cc end
      else empty end;

    [
      source_asn(.ipwho.status?; .ipwho.asn?),
      source_asn(.ripe.status?; (if ((.ripe.asns | type) == "array") and ((.ripe.asns | length) > 0) then .ripe.asns else .ripe.asn? end)),
      source_asn(.cymru.status?; (if ((.cymru.asns | type) == "array") and ((.cymru.asns | length) > 0) then .cymru.asns else .cymru.asn? end)),
      source_asn(.proxycheck.status?; .proxycheck.network.asn?)
    ] as $sets |
    [$sets[] | select(length > 0)] as $present |
    (if ($present | length) == 0 then []
     else reduce ($present[1:] | .[]) as $set ($present[0]; . - (. - $set))
     end) as $intersection |
    ([$present[][]] | unique) as $asns |
    [
      concrete_country(.ipwho.status?; .ipwho.country_code?),
      concrete_country(.proxycheck.status?; .proxycheck.location.country_code?)
    ] as $geo_list |
    ($geo_list | unique) as $geo_countries |
    [
      concrete_country(.rdap.status?; .rdap.country?)
    ] as $rdap_countries |
    ([
      concrete_country(.rdap.status?; .rdap.country?),
      concrete_country(.cymru.status?; .cymru.country?)
    ] | unique) as $registration_countries |
    (if ($geo_list | length) >= 2 then $geo_countries
     else (($geo_countries + $rdap_countries) | unique)
     end) as $countries |
    {
      asns:$asns,
      agreed_asns:(if ($present | length) <= 1 or ($intersection | length) > 0 then $intersection else [] end),
      countries:$countries,
      geo_countries:$geo_countries,
      registration_countries:$registration_countries,
      asn_consistent:(($present | length) <= 1 or ($intersection | length) > 0),
      country_consistent:($countries | length <= 1)
    }'
}

invalid_summary() {
  jq -cn \
    --arg grade 'average' \
    --arg label '一般' \
    --arg reason '评分输入不完整或格式无效，无法确认低风险' \
    --arg limitation '匿名检测不保证登录后服务功能' \
    '{grade:$grade,label:$label,reasons:[$reason],limitations:[$limitation]}'
}

build_summary() {
  local aggregate_file
  aggregate_file=${1:-}
  if [ -z "$aggregate_file" ] || ! json_file_is_single_object "$aggregate_file"; then
    invalid_summary
    return 0
  fi

  jq -c \
    --arg good_grade 'good' \
    --arg average_grade 'average' \
    --arg poor_grade 'poor' \
    --arg good_label '良好' \
    --arg average_label '一般' \
    --arg poor_label '较差' \
    --arg good_reason '未发现强代理、Tor 或 DNSBL 风险信号' \
    --arg invalid_reason '评分输入不完整或格式无效，无法确认低风险' \
    --arg limitation '匿名检测不保证登录后服务功能' '
    def object_or_empty($value):
      if ($value | type) == "object" then $value else {} end;
    def valid_boolean($value):
      ($value | type) == "boolean";
    def valid_integer($value; $minimum; $maximum):
      if ($value | type) != "number" then false
      else $value >= $minimum and $value <= $maximum and $value == ($value | floor)
      end;
    def expected_dnsbl:
      {
        "SBL":{operator:"Spamhaus",zone:"zen.spamhaus.org",weight:5},
        "CSS":{operator:"Spamhaus",zone:"zen.spamhaus.org",weight:4},
        "XBL":{operator:"Spamhaus",zone:"zen.spamhaus.org",weight:4},
        "GBUdb Truncate":{operator:"GBUdb",zone:"truncate.gbudb.net",weight:5},
        "Mailspike":{operator:"Mailspike",zone:"z.mailspike.net",weight:4},
        "SpamCop":{operator:"SpamCop",zone:"bl.spamcop.net",weight:3},
        "PSBL":{operator:"PSBL",zone:"psbl.surriel.com",weight:2},
        "blocklist.de":{operator:"blocklist.de",zone:"bl.blocklist.de",weight:1}
      };
    def safe_dnsbl_weight:
      (.weight // 0) as $weight |
      if ($weight | type) == "number" and $weight >= 0 then ($weight | floor) else 0 end;
    def recompute_dnsbl($items):
      [$items[] | select(.status == "listed")] as $listed |
      [$items[] | select(.status == "unknown")] as $unknown |
      ($listed | map(select(.operator == "Spamhaus") | safe_dnsbl_weight) | sort | reverse) as $spamhaus_weights |
      ($listed | map(select(.operator != "Spamhaus") | safe_dnsbl_weight) | add // 0) as $other_score |
      (if ($spamhaus_weights | length) == 0 then 0
       else [($spamhaus_weights[0] + (($spamhaus_weights | length) - 1)), 7] | min
       end) as $spamhaus_score |
      {
        score:([($spamhaus_score + $other_score), 10] | min),
        listed_count:($listed | length),
        unknown_count:($unknown | length)
      };

    object_or_empty(.sources) as $sources |
    object_or_empty($sources.consistency) as $consistency |
    object_or_empty($sources.proxycheck) as $proxycheck |
    object_or_empty($proxycheck.detections) as $detections |
    object_or_empty($sources.tor_project) as $tor_project |
    (if (.dnsbl | type) == "array" then .dnsbl else [] end) as $dnsbl |
    ((.dnsbl | type) == "array") as $dnsbl_is_array |
    expected_dnsbl as $expected_dnsbl |
    ($dnsbl_is_array and
     (($dnsbl | length) == 8) and
     (($dnsbl | map(if type == "object" and (.name | type) == "string" then .name else null end) | unique | length) == 8) and
     all($dnsbl[];
       . as $item |
       if ($item | type) != "object" or ($item.name | type) != "string" then false
       else
         ($expected_dnsbl[$item.name] // null) as $expected |
         $expected != null and
         ($item.status == "clean" or $item.status == "listed" or $item.status == "unknown") and
         $item.operator == $expected.operator and
         $item.zone == $expected.zone and
         $item.weight == $expected.weight
       end
     )) as $dnsbl_coverage_valid |
    (if $dnsbl_coverage_valid then recompute_dnsbl($dnsbl)
     else {score:null,listed_count:null,unknown_count:null}
     end) as $dnsbl_score |

    ($tor_project.status == "ok" and valid_boolean($tor_project.is_tor_exit)) as $official_tor_valid |
    (if $official_tor_valid then $tor_project.is_tor_exit else false end) as $official_tor_positive |
    (if $dnsbl_coverage_valid then $dnsbl_score.score else null end) as $dnsbl_value |

    ($proxycheck.status == "ok") as $proxycheck_available |
    ($proxycheck_available and valid_boolean($detections.proxy)) as $proxy_valid |
    ($proxycheck_available and valid_boolean($detections.vpn)) as $vpn_valid |
    ($proxycheck_available and valid_boolean($detections.tor)) as $proxy_tor_valid |
    ($proxycheck_available and valid_boolean($detections.compromised)) as $compromised_valid |
    ($proxycheck_available and valid_boolean($detections.anonymous)) as $anonymous_valid |
    ($proxycheck_available and valid_integer($detections.risk; 0; 100)) as $risk_valid |
    ($proxycheck_available and valid_integer($detections.confidence; 0; 100)) as $confidence_valid |

    valid_boolean($consistency.asn_consistent) as $asn_consistency_valid |
    valid_boolean($consistency.country_consistent) as $country_consistency_valid |

    (($proxy_valid and $detections.proxy == true) or
     ($proxy_tor_valid and $detections.tor == true) or
     ($compromised_valid and $detections.compromised == true)) as $proxy_poor_flag_positive |
    (($vpn_valid and $detections.vpn == true) or
     ($proxy_valid and $detections.proxy == true) or
     ($proxy_tor_valid and $detections.tor == true) or
     ($compromised_valid and $detections.compromised == true) or
     ($anonymous_valid and $detections.anonymous == true)) as $proxy_average_flag_positive |
    ($official_tor_positive or ($dnsbl_coverage_valid and $dnsbl_value >= 3)) as $independent_corroboration |
    ($proxy_poor_flag_positive and
     $confidence_valid and $detections.confidence >= 70 and
     $independent_corroboration) as $corroborated_proxy_risk |

    ($official_tor_valid and
     $dnsbl_coverage_valid and
     $proxy_valid and $vpn_valid and $proxy_tor_valid and $compromised_valid and
     $anonymous_valid and $risk_valid and $confidence_valid and
     $asn_consistency_valid and $country_consistency_valid) as $scoring_complete |
    ([
      if ($proxycheck.status == "limited") then "proxycheck.io 触发限流"
      elif ($proxy_valid and $vpn_valid and $proxy_tor_valid and $compromised_valid and $anonymous_valid and $risk_valid and $confidence_valid | not) then "proxycheck.io 不可用或字段无效"
      else empty end,
      if ($official_tor_valid | not) then "Tor Project 列表不可用" else empty end,
      if ($dnsbl_coverage_valid | not) then "DNSBL 数据不完整" else empty end,
      if ($asn_consistency_valid and $country_consistency_valid | not) then "归属一致性数据无效" else empty end
    ]) as $missing_sources |
    (if ($missing_sources | length) > 0 then
       $invalid_reason + "（" + ($missing_sources | join("，")) + "）"
     else $invalid_reason end) as $incomplete_reason |
    object_or_empty(.meta) as $meta |
    object_or_empty(.neighbors) as $neighbors |
    ([$limitation] +
     (if $meta.proxy_enabled == true then
        ["代理模式下已跳过 SMTP 25 端口直连检测"]
      else [] end) +
     (if $dnsbl_coverage_valid and $dnsbl_score.unknown_count > 0 then
        [(($dnsbl_score.unknown_count | tostring) + " 个 DNSBL 数据集状态未知，未按 clean 处理")]
      else [] end) +
     (if $neighbors.status == "bad" then
        ["同 /24 网段坏邻居密集（" + (($neighbors.reason // "邻居风险较高") | tostring) + "），即使本机 IP 干净也可能受连坐风控影响"]
      elif $neighbors.status == "noisy" then
        ["同 /24 网段存在异常邻居（" + (($neighbors.reason // "存在异常邻居") | tostring) + "），建议关注连坐风险"]
      else [] end)) as $limitations |

    ([
      if $official_tor_positive then "Tor Project 确认该 IP 为 Tor 出口节点" else empty end,
      if $dnsbl_coverage_valid and $dnsbl_value >= 5 then ("DNSBL 风险分数达到较差阈值：" + ($dnsbl_value | tostring)) else empty end,
      if $corroborated_proxy_risk then "proxycheck 高置信代理、Tor 或受控信号获得独立佐证" else empty end
    ]) as $poor_reasons |

    if ($poor_reasons | length) > 0 then
      {grade:$poor_grade,label:$poor_label,reasons:$poor_reasons,limitations:$limitations}
    else
      ([
        if $dnsbl_coverage_valid and $dnsbl_value >= 1 and $dnsbl_value <= 4 then ("DNSBL 风险分数为 " + ($dnsbl_value | tostring)) else empty end,
        if $dnsbl_coverage_valid and $dnsbl_score.unknown_count >= 4 then ("过半 DNSBL 数据集状态未知（" + ($dnsbl_score.unknown_count | tostring) + "/8），无法确认低风险") else empty end,
        if $proxy_average_flag_positive then "proxycheck 检出 VPN、代理、Tor、受控或匿名网络信号，但缺少强佐证" else empty end,
        if $risk_valid and $detections.risk >= 51 then ("proxycheck 风险分数为 " + ($detections.risk | tostring)) else empty end,
        if $asn_consistency_valid and ($consistency.asn_consistent | not) then "ASN 归属来源存在冲突" else empty end,
        if $country_consistency_valid and ($consistency.country_consistent | not) then "国家或地区归属来源存在冲突" else empty end,
        if ($scoring_complete | not) then $incomplete_reason else empty end
      ]) as $average_reasons |
      if ($average_reasons | length) > 0 then
        {grade:$average_grade,label:$average_label,reasons:$average_reasons,limitations:$limitations}
      else
        {grade:$good_grade,label:$good_label,reasons:[$good_reason],limitations:$limitations}
      end
    end
  ' "$aggregate_file"
}

normalize_report_sections() {
  local aggregate_file
  aggregate_file=${1:-}
  if [ -n "$aggregate_file" ] && json_file_is_single_object "$aggregate_file"; then
    jq -c --arg version "$SCRIPT_VERSION" '
      {
        meta:(if (.meta | type) == "object" then .meta else {version:$version} end),
        network:(if (.network | type) == "object" then .network else {ipv4:null,ipv6:null} end),
        sources:(if (.sources | type) == "object" then .sources else {} end),
        reputation:(if (.reputation | type) == "object" then .reputation else {} end),
        dnsbl:(if (.dnsbl | type) == "array" then .dnsbl else [] end),
        mail:(if (.mail | type) == "object" then .mail else {} end),
        streaming:(if (.streaming | type) == "object" then .streaming else {} end),
        ai:(if (.ai | type) == "object" then .ai else {} end),
        neighbors:(if (.neighbors | type) == "object" then .neighbors else {} end)
      }
    ' "$aggregate_file"
  else
    jq -cn --arg version "$SCRIPT_VERSION" '
      {meta:{version:$version},network:{ipv4:null,ipv6:null},sources:{},reputation:{},dnsbl:[],mail:{},streaming:{},ai:{},neighbors:{}}'
  fi
}

assemble_report() {
  local aggregate_file aggregate summary
  aggregate_file=${1:-}
  aggregate=$(normalize_report_sections "$aggregate_file") || return 1
  summary=$(build_summary "$aggregate_file") || return 1
  if ! json_text_is_single_object "$aggregate" || ! json_text_is_single_object "$summary"; then
    return 1
  fi
  jq -cn \
    --argjson aggregate "$aggregate" \
    --argjson summary "$summary" '
    {
      meta:$aggregate.meta,
      network:$aggregate.network,
      sources:$aggregate.sources,
      reputation:$aggregate.reputation,
      dnsbl:$aggregate.dnsbl,
      mail:$aggregate.mail,
      streaming:$aggregate.streaming,
      ai:$aggregate.ai,
      neighbors:$aggregate.neighbors,
      summary:$summary
    }'
}

render_json() {
  local report_file
  report_file=${1:-}
  [ -n "$report_file" ] && json_file_is_single_object "$report_file" || return 1
  jq -c '.' "$report_file"
}

render_text() {
  local report_file heading_color good_color average_color poor_color reset_color use_color full_ip_flag
  report_file=${1:-}
  [ -n "$report_file" ] && json_file_is_single_object "$report_file" || return 1

  if [ "${FULL_IP:-0}" = '1' ]; then
    full_ip_flag=1
  else
    full_ip_flag=0
  fi

  heading_color=''
  good_color=''
  average_color=''
  poor_color=''
  reset_color=''
  use_color=0
  if [ "${OUTPUT_MODE:-text}" != 'json' ]; then
    if [ "${COLOR_MODE:-auto}" = 'always' ]; then
      use_color=1
    elif [ "${COLOR_MODE:-auto}" = 'auto' ] && [ -t 1 ]; then
      use_color=1
    fi
  fi
  if [ "$use_color" -eq 1 ]; then
    heading_color=$(printf '\033[1;36m')
    good_color=$(printf '\033[1;32m')
    average_color=$(printf '\033[1;33m')
    poor_color=$(printf '\033[1;31m')
    reset_color=$(printf '\033[0m')
  fi

  jq -r \
    --arg heading_color "$heading_color" \
    --arg good_color "$good_color" \
    --arg average_color "$average_color" \
    --arg poor_color "$poor_color" \
    --arg reset_color "$reset_color" \
    --argjson full_ip "$full_ip_flag" '
    def object_or_empty($value): if ($value | type) == "object" then $value else {} end;
    def clean_text:
      tostring |
      gsub("\\x1b\\[[0-9;?]*[ -/]*[@-~]"; "") |
      gsub("\\x1b\\][^\\x07\\x1b]*(\\x07|\\x1b\\\\)"; "") |
      gsub("[\\x00-\\x1f\\x7f]"; " ") |
      gsub("  +"; " ") |
      gsub("^ +| +$"; "");
    def mask_ipv4($ip):
      if $full_ip == 1 then $ip
      elif ($ip | type) == "string" and ($ip | test("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$")) then
        ($ip | split(".") | .[0] + "." + .[1] + ".*.*")
      else $ip end;
    def mask_cidr($cidr):
      if $full_ip == 1 then $cidr
      elif ($cidr | type) == "string" and ($cidr | test("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+/[0-9]+$")) then
        ($cidr | split("/") | (.[0] | split(".") | .[0] + "." + .[1] + ".*.*") + "/" + .[1])
      else $cidr end;
    def mask_ipv6($ip):
      if $full_ip == 1 then $ip
      elif ($ip | type) == "string" and ($ip | contains(":")) then
        ($ip | split(":") |
         if (.[0] | length) > 0 and (.[1] | length) > 0 then .[0] + ":" + .[1] + ":*:*"
         elif (.[0] | length) > 0 then .[0] + ":*:*"
         else "*:*" end)
      else $ip end;
    def mask_ptr_host($host; $ipv4):
      if $full_ip == 1 then $host
      elif ($host | type) == "string" and ($ipv4 | type) == "string" and ($ipv4 | test("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$")) then
        ($ipv4 | split(".")) as $o |
        ($o[0] + "." + $o[1] + "." + $o[2] + "." + $o[3]) as $dot |
        ($o[0] + "-" + $o[1] + "-" + $o[2] + "-" + $o[3]) as $dash |
        ($o[3] + "." + $o[2] + "." + $o[1] + "." + $o[0]) as $rdot |
        ($o[3] + "-" + $o[2] + "-" + $o[1] + "-" + $o[0]) as $rdash |
        ($host |
          split($dot) | join($o[0] + "." + $o[1] + ".*.*") |
          split($dash) | join($o[0] + "-" + $o[1] + "-*-*") |
          split($rdot) | join("*.*." + $o[1] + "." + $o[0]) |
          split($rdash) | join("*-*-" + $o[1] + "-" + $o[0]))
      else $host end;
    def scalar_text($value):
      if $value == null then "未知"
      elif ($value | type) == "string" then
        ($value | clean_text) as $cleaned |
        if $cleaned == "" then "未知" else $cleaned end
      elif (($value | type) == "number" or ($value | type) == "boolean") then ($value | tostring)
      else "未知"
      end;
    def boolean_text($value):
      if $value == true then "是" elif $value == false then "否" else "未知" end;
    def service_status_text($entry):
      ($entry | if type == "object" then .status else null end) as $service_status |
      if $service_status == "normal_flow" then "正常匿名流程"
      elif $service_status == "region_blocked" then "明确地区限制"
      elif $service_status == "risk_blocked" then "CDN/风控阻断"
      elif $service_status == "reachable_only" then "仅可达，无法确认完整功能"
      elif $service_status == "failed" then "检测失败"
      else "未检测"
      end;
    def streaming_status_text($service; $entry):
      service_status_text($entry) as $base |
      if ($entry | type) != "object" then $base
      else
        (if $service == "netflix" then
           [
             (if $entry.catalog_access == "full" then "全片库"
              elif $entry.catalog_access == "originals_only" then "仅自制剧"
              else empty end),
             (if ($entry.region | type) == "string" and ($entry.region | test("^[A-Z]{2}$")) then ("地区：" + $entry.region) else empty end)
           ]
         elif $service == "youtube" then
           [
             (if $entry.region == "CN" then "地区：CN/疑似送中"
              elif ($entry.region | type) == "string" and ($entry.region | test("^[A-Z]{2}$")) then ("地区：" + $entry.region)
              else empty end),
             (if $entry.premium_available == true then "Premium 可用"
              elif $entry.premium_available == false then "Premium 不可用"
              else empty end)
           ]
         else [] end) as $details |
        if ($details | length) > 0 then $base + "（" + ($details | join("，")) + "）"
        else $base end
      end;
    def ptr_status_text($ptr):
      if ($ptr | type) != "object" then "未检测"
      elif $ptr.status == "ok" and $ptr.forward_confirmed == true then "存在，正向确认"
      elif $ptr.status == "ok" then "存在，未正向确认"
      elif $ptr.status == "none" then "无 PTR"
      elif $ptr.status == "unknown" then "未知"
      elif $ptr.status == "error" then "检测失败"
      else "未检测"
      end;
    def mail_status_text($mail):
      if ($mail | type) != "object" then "未检测"
      elif $mail.status == "available" then "可用"
      elif $mail.status == "remote_rejected" then "远端明确拒绝"
      elif $mail.status == "blocked_or_unreachable" then "受阻或不可达"
      elif $mail.status == "untested" then
        if (($mail.reason // "") | tostring | contains("proxy mode")) then "未测试（代理模式跳过）"
        else "未测试" end
      else "未检测"
      end;
    def string_array($value):
      if ($value | type) == "array" then [$value[] | select(type == "string") | clean_text | select(length > 0)] else [] end;
    def source_ok($value):
      ($value | type) == "object" and $value.status == "ok";
    def display_text($value):
      if $value == null then empty
      elif ($value | type) == "number" then ($value | tostring)
      elif ($value | type) == "string" then
        ($value | clean_text) as $cleaned |
        if $cleaned == "" then empty else $cleaned end
      else empty end;
    def asn_display($value):
      if $value == null then empty
      elif ($value | type) == "array" then
        ([ $value[] | asn_display(.) ] | unique | join(" "))
      else
        ($value | clean_text | sub("^AS"; "") | gsub("[[:space:]]+"; " ")) as $text |
        if $text == "" then empty else $text end
      end;
    def field_line($label; $pairs):
      [$pairs[] | select((.value | type) == "string" and (.value | length) > 0)] as $items |
      ([$items[].value] | unique) as $uniq |
      if ($items | length) == 0 then "  " + $label + "：未知"
      elif ($uniq | length) == 1 then "  " + $label + "：" + $uniq[0]
      else "  " + $label + "：不一致（" + ($items | map(.source + "=" + .value) | join("，")) + "）"
      end;
    def field_line_ci($label; $pairs):
      [$pairs[] | select((.value | type) == "string" and (.value | length) > 0)] as $items |
      ([$items[].value | ascii_downcase] | unique) as $uniq_lower |
      if ($items | length) == 0 then "  " + $label + "：未知"
      elif ($uniq_lower | length) == 1 then
        ($items | group_by(.value) |
          sort_by([-(length), (if .[0].source == "rdap" then 0 elif .[0].source == "proxycheck.io" then 1 else 2 end), .[0].value]) |
          .[0][0].value) as $preferred |
        "  " + $label + "：" + $preferred
      else "  " + $label + "：不一致（" + ($items | map(.source + "=" + .value) | join("，")) + "）"
      end;
    def ptr_line($ptr; $ipv4):
      ptr_status_text($ptr) as $status_text |
      (if ($ptr | type) == "object" and $ptr.status == "ok" then (string_array($ptr.hostnames) | map(mask_ptr_host(.; $ipv4))) else [] end) as $hosts |
      if ($hosts | length) > 0 then "  PTR：" + $status_text + "（" + ($hosts | join("、")) + "）"
      else "  PTR：" + $status_text
      end;
    def neighbor_status_text($neighbors):
      if ($neighbors | type) != "object" then "未检测"
      elif $neighbors.status == "clean" then "干净"
      elif $neighbors.status == "noisy" then "偏脏（存在坏邻居）"
      elif $neighbors.status == "bad" then "较差（坏邻居密集）"
      elif $neighbors.status == "skipped" then "已跳过"
      elif $neighbors.status == "unknown" then "未知"
      else "未检测"
      end;
    def neighbor_lines($neighbors):
      object_or_empty($neighbors) as $n |
      object_or_empty($n.tor) as $ntor |
      object_or_empty($n.dnsbl) as $ndnsbl |
      neighbor_status_text($n) as $status_text |
      (if ($n.subnet | type) == "string" then mask_cidr($n.subnet | clean_text) else scalar_text($n.subnet) end) as $subnet_text |
      if ($n.status == null) then
        ["  邻居评价：未检测"]
      elif $n.status == "skipped" then
        [
          ("  网段：" + $subnet_text),
          ("  邻居评价：" + $status_text)
        ]
      else
        (if $ntor.status == "ok" then
           (($ntor.other_exits_count // 0 | tostring) + " 个（不含本机）" +
            (if (($ntor.sample_ips | type) == "array") and (($ntor.sample_ips | length) > 0) then
               "：" + (string_array($ntor.sample_ips) | .[:5] | map(mask_ipv4(.)) | join("、"))
             else "" end))
         else "未知" end) as $tor_text |
        (if $ndnsbl.status == "ok" then
           ("已检 " + (($ndnsbl.checked_count // 0) | tostring) + "/" + (($ndnsbl.sampled_count // 0) | tostring) +
            "，命中 " + (($ndnsbl.listed_count // 0) | tostring) + " 个（" +
            ((((($ndnsbl.listed_ratio // 0) * 1000) | round) / 10) | tostring) + "%）" +
            (if (($ndnsbl.high_risk_listed_count // 0) > 0) then
               "，高风险 " + (($ndnsbl.high_risk_listed_count // 0) | tostring) + " 个"
             else "" end))
         else "不可用" end) as $dnsbl_summary |
        (if ($ndnsbl.by_dataset | type) == "object" and (($ndnsbl.by_dataset | length) > 0) then
           ($ndnsbl.by_dataset | to_entries | sort_by([(-.value), .key]) | map((.key | clean_text) + "(" + (.value | tostring) + ")") | join("、"))
         else "" end) as $dataset_summary |
        (if ($ndnsbl.listed_neighbors | type) == "array" and (($ndnsbl.listed_neighbors | length) > 0) then
           ($ndnsbl.listed_neighbors | .[:6] | map(
             (if type == "object" then
                ((.ip // "" | clean_text | mask_ipv4(.)) + " [" +
                 (if .relation == "adjacent" then "相邻" else "同段" end) + ": " +
                 (string_array(.lists) | join("/")) + "]")
              else empty end)
           ) | join("、"))
         else "" end) as $listed_text |
        [
          ("  网段：" + $subnet_text),
          ("  邻居评价：" + $status_text),
          ("  同段 Tor 出口：" + $tor_text),
          ("  DNSBL 抽样：" + $dnsbl_summary)
        ] +
        (if $dataset_summary != "" then [("  命中分布：" + $dataset_summary)] else [] end) +
        (if $listed_text != "" then [("  异常邻居：" + $listed_text)]
         elif $ndnsbl.status == "ok" then ["  异常邻居：无"]
         else [] end)
      end;

    . as $report |
    object_or_empty($report.meta) as $meta |
    object_or_empty($report.network) as $network |
    object_or_empty($report.sources) as $sources |
    object_or_empty($sources.consistency) as $consistency |
    object_or_empty($sources.ipwho) as $ipwho |
    object_or_empty($sources.ripe) as $ripe |
    object_or_empty($sources.cymru) as $cymru |
    object_or_empty($sources.rdap) as $rdap |
    object_or_empty($sources.proxycheck) as $proxycheck |
    object_or_empty($proxycheck.detections) as $detections |
    object_or_empty($proxycheck.network) as $proxy_network |
    object_or_empty($proxycheck.location) as $proxy_location |
    object_or_empty($sources.tor_project) as $tor_project |
    object_or_empty($report.reputation) as $reputation |
    object_or_empty($reputation.dnsbl_score) as $dnsbl_score |
    object_or_empty($report.mail) as $mail |
    object_or_empty($report.streaming) as $streaming |
    object_or_empty($report.ai) as $ai |
    object_or_empty($report.neighbors) as $neighbors |
    object_or_empty($report.summary) as $summary |
    (if $summary.grade == "good" then $good_color
     elif $summary.grade == "average" then $average_color
     elif $summary.grade == "poor" then $poor_color
     else $heading_color end) as $summary_color |
    string_array($dnsbl_score.reasons) as $dnsbl_reasons |
    string_array($summary.reasons) as $summary_reasons |
    string_array($summary.limitations) as $summary_limitations |
    (if ($consistency.asn_consistent == true) and (($consistency.agreed_asns | type) == "array") and (($consistency.agreed_asns | length) > 0) then
      "  ASN：" + ($consistency.agreed_asns | map(clean_text) | join(" "))
     else
      field_line("ASN"; [
        (if source_ok($ipwho) then {source:"ipwho.is", value:(asn_display($ipwho.asn) // empty)} else empty end),
        (if source_ok($ripe) then {source:"ripestat", value:(asn_display(if (($ripe.asns | type) == "array") and (($ripe.asns | length) > 0) then $ripe.asns else $ripe.asn end) // empty)} else empty end),
        (if source_ok($cymru) then {source:"team_cymru", value:(asn_display(if (($cymru.asns | type) == "array") and (($cymru.asns | length) > 0) then $cymru.asns else $cymru.asn end) // empty)} else empty end),
        (if source_ok($proxycheck) then {source:"proxycheck.io", value:(asn_display($proxy_network.asn) // empty)} else empty end)
      ])
     end) as $asn_line |
    field_line("前缀"; [
      (if source_ok($ripe) then {source:"ripestat", value:((display_text($ripe.prefix) | mask_cidr(.)) // empty)} else empty end),
      (if source_ok($cymru) then {source:"team_cymru", value:((display_text($cymru.prefix) | mask_cidr(.)) // empty)} else empty end),
      (if source_ok($proxycheck) then {source:"proxycheck.io", value:((display_text($proxy_network.range) | mask_cidr(.)) // empty)} else empty end)
    ]) as $prefix_line |
    field_line_ci("组织"; [
      (if source_ok($ipwho) then {source:"ipwho.is", value:(display_text($ipwho.organization) // display_text($ipwho.isp) // empty)} else empty end),
      (if source_ok($rdap) then {source:"rdap", value:(display_text($rdap.registrant) // display_text($rdap.network_name) // empty)} else empty end),
      (if source_ok($proxycheck) then {source:"proxycheck.io", value:(display_text($proxy_network.organisation) // display_text($proxy_network.provider) // empty)} else empty end)
    ]) as $org_line |
    (if ($consistency.country_consistent == true) then
      if source_ok($ipwho) and (display_text($ipwho.country) // "") != "" then
        "  国家：" + (display_text($ipwho.country)) + (if (display_text($ipwho.country_code) // "") != "" then "（" + (display_text($ipwho.country_code) | ascii_upcase) + "）" else "" end)
      elif source_ok($proxycheck) and (display_text($proxy_location.country_name) // "") != "" then
        "  国家：" + (display_text($proxy_location.country_name)) + (if (display_text($proxy_location.country_code) // "") != "" then "（" + (display_text($proxy_location.country_code) | ascii_upcase) + "）" else "" end)
      elif (($consistency.countries | type) == "array") and (($consistency.countries | length) == 1) then
        "  国家：" + ($consistency.countries[0] | clean_text | ascii_upcase)
      else
        field_line("国家"; [
          (if source_ok($ipwho) then {source:"ipwho.is", value:(((display_text($ipwho.country_code) // display_text($ipwho.country) // "") | ascii_upcase) | if . == "" then empty else . end)} else empty end),
          (if source_ok($rdap) then {source:"rdap", value:(((display_text($rdap.country) // "") | ascii_upcase) | if . == "" then empty else . end)} else empty end),
          (if source_ok($proxycheck) then {source:"proxycheck.io", value:(((display_text($proxy_location.country_code) // "") | ascii_upcase) | if . == "" then empty else . end)} else empty end)
        ])
      end
     else
      field_line("国家"; [
        (if source_ok($ipwho) then {source:"ipwho.is", value:(((display_text($ipwho.country_code) // display_text($ipwho.country) // "") | ascii_upcase) | if . == "" then empty else . end)} else empty end),
        (if source_ok($proxycheck) then {source:"proxycheck.io", value:(((display_text($proxy_location.country_code) // "") | ascii_upcase) | if . == "" then empty else . end)} else empty end),
        (if source_ok($rdap) then {source:"rdap", value:(((display_text($rdap.country) // "") | ascii_upcase) | if . == "" then empty else . end)} else empty end)
      ])
     end) as $country_line |
    (if ($network.ipv4 | type) == "string" then mask_ipv4($network.ipv4 | clean_text) else scalar_text($network.ipv4) end) as $ipv4_text |
    (if $network.ipv6 == null and $network.ipv6_status == "unavailable" then "不可用"
     elif ($network.ipv6 | type) == "string" then mask_ipv6($network.ipv6 | clean_text)
     else scalar_text($network.ipv6) end) as $ipv6_text |
    ([
      ($heading_color + "IP 质量检测报告" + $reset_color),
      "1. 网络与归属"
    ] +
    (if $meta.proxy_enabled == true then ["  探测模式：代理出口"] else [] end) +
    [
      ("  IPv4：" + $ipv4_text),
      ("  IPv6：" + $ipv6_text),
      $asn_line,
      $prefix_line,
      $org_line,
      $country_line,
      ("  ASN 一致：" + boolean_text($consistency.asn_consistent)),
      ("  国家归属一致：" + boolean_text($consistency.country_consistent)),
      "2. 风险属性",
      ("  托管网络：" + boolean_text($detections.hosting)),
      ("  代理：" + boolean_text($detections.proxy)),
      ("  VPN：" + boolean_text($detections.vpn)),
      ("  proxycheck Tor：" + boolean_text($detections.tor)),
      ("  受控主机：" + boolean_text($detections.compromised)),
      ("  匿名网络：" + boolean_text($detections.anonymous)),
      ("  风险分数：" + scalar_text($detections.risk)),
      ("  置信度：" + scalar_text($detections.confidence)),
      ("  Tor Project 出口：" + boolean_text($tor_project.is_tor_exit)),
      "3. PTR 与 DNSBL",
      ptr_line($reputation.ptr; $network.ipv4),
      ("  DNSBL 分数：" + scalar_text($dnsbl_score.score)),
      ("  DNSBL 命中数：" + scalar_text($dnsbl_score.listed_count)),
      ("  DNSBL 未知数：" + scalar_text($dnsbl_score.unknown_count)),
      ("  DNSBL 原因：" + (if ($dnsbl_reasons | length) > 0 then ($dnsbl_reasons | join("、")) else "无" end)),
      "4. 邮件端口",
      ("  SMTP 25：" + mail_status_text($mail)),
      "5. 流媒体",
      ("  Netflix：" + streaming_status_text("netflix"; $streaming.netflix)),
      ("  YouTube：" + streaming_status_text("youtube"; $streaming.youtube)),
      "6. AI 服务",
      ("  ChatGPT：" + service_status_text($ai.chatgpt)),
      ("  Gemini：" + service_status_text($ai.gemini)),
      ("  Grok：" + service_status_text($ai.grok)),
      ("  Claude：" + service_status_text($ai.claude)),
      "7. 同段邻居质量（/24）"
    ] +
    neighbor_lines($neighbors) +
    [
      "8. 综合结论与限制",
      ($summary_color + "  综合评级：" + scalar_text($summary.label) + $reset_color)
    ] +
    (if ($summary_reasons | length) > 0 then ($summary_reasons | map("  评级依据：" + .)) else ["  评级依据：未提供"] end) +
    (if ($summary_limitations | length) > 0 then ($summary_limitations | map("  限制：" + .)) else ["  限制：未提供"] end)) |
    .[]
  ' "$report_file"
}

result_name_is_allowed() {
  case "${1:-}" in
    ipwho|ripe|cymru|rdap|proxycheck|tor_project|ptr|dnsbl|mail|streaming|ai|neighbors) return 0 ;;
  esac
  return 1
}

result_expected_type() {
  result_name_is_allowed "${1:-}" || return 1
  case "$1" in
    dnsbl) printf 'array\n' ;;
    *) printf 'object\n' ;;
  esac
}

json_text_has_expected_type() {
  local raw_json expected_type
  raw_json=$1
  expected_type=$2
  printf '%s' "$raw_json" | jq -e -s --arg expected "$expected_type" \
    'length == 1 and (.[0] | type) == $expected' >/dev/null 2>&1
}

canonical_collector_error() {
  local result_name error_message source_name
  result_name=$1
  error_message=$2
  case "$result_name" in
    dnsbl)
      jq -cn --arg reason "$error_message" '[{name:"DNSBL collection",operator:"internal",zone:"",status:"unknown",weight:0,codes:[],reason:$reason}]'
      ;;
    ptr)
      jq -cn --arg error "$error_message" '{source:"ptr",status:"unknown",hostnames:[],forward_confirmed:false,error:$error}'
      ;;
    mail)
      jq -cn --arg reason "$error_message" '{source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"untested",reason:$reason}'
      ;;
    streaming)
      jq -cn --arg reason "$error_message" '
        {netflix:{service:"netflix",status:"failed",http_code:0,final_url:"",reason:$reason},
         youtube:{service:"youtube",status:"failed",http_code:0,final_url:"",reason:$reason}}'
      ;;
    ai)
      jq -cn --arg reason "$error_message" '
        {chatgpt:{service:"chatgpt",status:"failed",http_code:0,final_url:"",reason:$reason},
         gemini:{service:"gemini",status:"failed",http_code:0,final_url:"",reason:$reason},
         grok:{service:"grok",status:"failed",http_code:0,final_url:"",reason:$reason},
         claude:{service:"claude",status:"failed",http_code:0,final_url:"",reason:$reason}}'
      ;;
    neighbors)
      jq -cn --arg reason "$error_message" '
        {source:"neighbors",subnet:null,status:"unknown",reason:$reason,
         tor:{status:"unavailable",other_exits_count:0,sample_ips:[]},
         dnsbl:{status:"unavailable",healthy_zones:[],sampled_count:0,checked_count:0,listed_count:0,high_risk_listed_count:0,clean_count:0,unknown_count:0,listed_ratio:0,by_dataset:{},listed_neighbors:[]}}'
      ;;
    *)
      case "$result_name" in
        ipwho) source_name='ipwho.is' ;;
        ripe) source_name='ripestat' ;;
        cymru) source_name='team_cymru' ;;
        rdap) source_name='rdap' ;;
        proxycheck) source_name='proxycheck.io' ;;
        tor_project) source_name='tor_project' ;;
        *) source_name="$result_name" ;;
      esac
      jq -cn --arg source "$source_name" --arg error "$error_message" '{source:$source,status:"error",error:$error}'
      ;;
  esac
}

results_directory_is_safe() {
  local results_dir
  [ -n "${RUN_DIR:-}" ] || return 1
  results_dir="$RUN_DIR/results"
  [ -d "$results_dir" ] && [ ! -L "$results_dir" ]
}

result_path_entry_exists() {
  [ -e "$1" ] || [ -L "$1" ]
}

publish_result_json() {
  local result_name result_json results_dir result_file lock_dir temp_file publish_status
  result_name=$1
  result_json=$2
  result_name_is_allowed "$result_name" || return 2
  results_directory_is_safe || return 1
  results_dir="$RUN_DIR/results"
  result_file="$results_dir/$result_name.json"
  lock_dir="$results_dir/.$result_name.lock"
  temp_file=''

  mkdir "$lock_dir" 2>/dev/null || return 3
  if result_path_entry_exists "$result_file"; then
    rmdir "$lock_dir" 2>/dev/null || true
    return 3
  fi
  temp_file=$(mktemp "$results_dir/.$result_name.tmp.XXXXXX") || {
    rmdir "$lock_dir" 2>/dev/null || true
    return 1
  }
  if ! printf '%s\n' "$result_json" > "$temp_file"; then
    rm -f "$temp_file"
    rmdir "$lock_dir" 2>/dev/null || true
    return 1
  fi
  if [ ! -f "$temp_file" ] || [ -L "$temp_file" ]; then
    rm -f "$temp_file"
    rmdir "$lock_dir" 2>/dev/null || true
    return 1
  fi
  if link "$temp_file" "$result_file" 2>/dev/null; then
    publish_status=0
  else
    publish_status=3
  fi
  rm -f "$temp_file"
  rmdir "$lock_dir" 2>/dev/null || publish_status=1
  return "$publish_status"
}

write_result() {
  local result_name raw_json expected_type result_json
  result_name=${1:-}
  raw_json=${2-}
  result_name_is_allowed "$result_name" || return 2
  expected_type=$(result_expected_type "$result_name") || return 2
  if json_text_has_expected_type "$raw_json" "$expected_type"; then
    result_json=$raw_json
  else
    result_json=$(canonical_collector_error "$result_name" 'invalid collector JSON') || return 1
  fi
  publish_result_json "$result_name" "$result_json"
}

write_result_error() {
  local result_name error_message result_json
  result_name=${1:-}
  error_message=${2:-collector failed}
  result_name_is_allowed "$result_name" || return 2
  result_json=$(canonical_collector_error "$result_name" "$error_message") || return 1
  publish_result_json "$result_name" "$result_json"
}

cleanup_result_publication_state() {
  local result_name results_dir lock_dir temp_entry
  result_name=$1
  result_name_is_allowed "$result_name" || return 1
  results_directory_is_safe || return 1
  results_dir="$RUN_DIR/results"
  lock_dir="$results_dir/.$result_name.lock"

  if [ -L "$lock_dir" ]; then
    rm -f "$lock_dir" || return 1
  elif [ -d "$lock_dir" ]; then
    rmdir "$lock_dir" 2>/dev/null || return 1
  elif [ -e "$lock_dir" ]; then
    rm -f "$lock_dir" || return 1
  fi

  for temp_entry in "$results_dir/.$result_name.tmp."*; do
    result_path_entry_exists "$temp_entry" || continue
    [ -d "$temp_entry" ] && [ ! -L "$temp_entry" ] && return 1
    rm -f "$temp_entry" || return 1
  done
  return 0
}

result_file_is_valid() {
  local result_name expected_type result_file
  result_name=$1
  result_name_is_allowed "$result_name" || return 1
  results_directory_is_safe || return 1
  expected_type=$(result_expected_type "$result_name") || return 1
  result_file="$RUN_DIR/results/$result_name.json"
  [ -f "$result_file" ] && [ ! -L "$result_file" ] || return 1
  jq -e -s --arg expected "$expected_type" \
    'length == 1 and (.[0] | type) == $expected' "$result_file" >/dev/null 2>&1
}

remove_repairable_result_entry() {
  local result_file
  result_file=$1
  if [ -L "$result_file" ]; then
    rm -f "$result_file"
  elif [ -e "$result_file" ]; then
    [ -d "$result_file" ] && return 1
    rm -f "$result_file"
  fi
}

validate_result_file() {
  local result_name result_file result_json
  result_name=$1
  result_name_is_allowed "$result_name" || return 1
  results_directory_is_safe || return 1
  result_file="$RUN_DIR/results/$result_name.json"
  cleanup_result_publication_state "$result_name" || return 1
  result_file_is_valid "$result_name" && return 0
  remove_repairable_result_entry "$result_file" || return 1
  cleanup_result_publication_state "$result_name" || return 1
  result_json=$(canonical_collector_error "$result_name" 'invalid collector JSON') || return 1
  publish_result_json "$result_name" "$result_json"
}

validate_all_result_files() {
  local result_name validation_failed
  validation_failed=0
  for result_name in ipwho ripe cymru rdap proxycheck tor_project ptr dnsbl mail streaming ai neighbors; do
    validate_result_file "$result_name" || validation_failed=1
  done
  [ "$validation_failed" -eq 0 ]
}

prepare_collector_authorization() {
  local authorization_file gates_dir
  results_directory_is_safe || return 1
  gates_dir="$RUN_DIR/collector-gates"
  [ ! -L "$gates_dir" ] || return 1
  mkdir -p "$gates_dir" || return 1
  [ -d "$gates_dir" ] && [ ! -L "$gates_dir" ] || return 1
  cancellation_requested && return "$CANCEL_STATUS"
  authorization_file=$(collector_authorization_path) || return 1
  if [ -L "$authorization_file" ]; then
    return 1
  elif [ -e "$authorization_file" ]; then
    [ -f "$authorization_file" ] || return 1
  else
    (umask 077; : > "$authorization_file") || return 1
  fi
  return 0
}

create_collector_gate() {
  local result_name gates_dir
  result_name=$1
  result_name_is_allowed "$result_name" || return 1
  gates_dir="$RUN_DIR/collector-gates"
  [ -d "$gates_dir" ] && [ ! -L "$gates_dir" ] || return 1
  mktemp -d "$gates_dir/$result_name.XXXXXX"
}

wait_for_collector_gate() {
  local gate_dir
  gate_dir=$1
  [ -d "$gate_dir" ] && [ ! -L "$gate_dir" ] || return 1
  : > "$gate_dir/ready" || return 1
  while :; do
    if [ -f "$gate_dir/released" ] && [ ! -L "$gate_dir/released" ]; then
      return 0
    fi
    if [ -e "$gate_dir/aborted" ] || [ -L "$gate_dir/aborted" ]; then
      return 1
    fi
    cancellation_requested && return 1
    sleep 0.01
  done
}

wait_for_collector_wrapper_ready() {
  local child_pid gate_dir
  child_pid=$1
  gate_dir=$2
  while [ ! -e "$gate_dir/ready" ] && [ ! -L "$gate_dir/ready" ]; do
    kill -0 "$child_pid" 2>/dev/null || break
    sleep 0.01
  done
  return 0
}

release_collector_gate() {
  local gate_dir authorization_file
  gate_dir=$1
  authorization_file=$(collector_authorization_path) || return 1
  [ -f "$authorization_file" ] && [ ! -L "$authorization_file" ] || return 1
  link "$authorization_file" "$gate_dir/released" 2>/dev/null
}

abort_collector_gate() {
  local gate_dir
  gate_dir=$1
  : > "$gate_dir/aborted" 2>/dev/null || true
}

run_collector_job() {
  local result_name collector_name ip capture_file collector_output collector_status
  result_name=$1
  collector_name=$2
  ip=$3
  capture_file=$(mktemp "$RUN_DIR/collector-$result_name.XXXXXX") || {
    write_result_error "$result_name" 'collector failed'
    return
  }
  "$collector_name" "$ip" > "$capture_file" 2>/dev/null
  collector_status=$?
  if [ "$collector_status" -eq 0 ]; then
    collector_output=$(cat "$capture_file")
    rm -f "$capture_file"
    write_result "$result_name" "$collector_output"
  else
    rm -f "$capture_file"
    write_result_error "$result_name" 'collector failed'
  fi
}

run_collector_job_gated() {
  local result_name collector_name ip gate_dir
  result_name=$1
  collector_name=$2
  ip=$3
  gate_dir=$4
  wait_for_collector_gate "$gate_dir" || return 0
  run_collector_job "$result_name" "$collector_name" "$ip"
}

wait_for_collector_pid() {
  local child_pid wait_status signal_retry_without_live timeout_signalled
  child_pid=$1
  signal_retry_without_live=0
  timeout_signalled=0
  while :; do
    if run_timed_out && [ "$timeout_signalled" -eq 0 ]; then
      timeout_signalled=1
      terminate_process_tree "$child_pid"
    fi
    wait "$child_pid"
    wait_status=$?
    if cancellation_requested; then
      if run_timed_out && [ "$timeout_signalled" -eq 0 ]; then
        timeout_signalled=1
        terminate_process_tree "$child_pid"
      fi
      case "$wait_status" in
        129|130|143)
          if kill -0 "$child_pid" 2>/dev/null; then
            continue
          fi
          if [ "$signal_retry_without_live" -eq 0 ]; then
            signal_retry_without_live=1
            continue
          fi
          ;;
      esac
    fi
    break
  done
  remove_active_collector_pid "$child_pid"
  ACCOUNTED_COLLECTOR_PIDS="$ACCOUNTED_COLLECTOR_PIDS $child_pid"
  return 0
}

wait_collector_batch() {
  local batch_pids child_pid
  batch_pids=$1
  for child_pid in $batch_pids; do
    wait_for_collector_pid "$child_pid"
  done
  if cancellation_requested; then
    return "$CANCEL_STATUS"
  fi
  return 0
}

run_parallel_collectors() {
  local ip batch_limit batch_count batch_pids result_name collector_name child_pid batch_status gate_dir
  ip=$1
  is_ipv4 "$ip" || return 1
  results_directory_is_safe || return 1
  ACTIVE_COLLECTOR_PIDS=''
  STARTED_COLLECTOR_PIDS=''
  ACCOUNTED_COLLECTOR_PIDS=''
  if ! prepare_collector_authorization; then
    cancellation_requested && return "$CANCEL_STATUS"
    return 1
  fi
  batch_limit=6
  batch_count=0
  batch_pids=''
  while read -r result_name collector_name; do
    [ -n "$result_name" ] || continue
    if cancellation_requested; then
      [ "$batch_count" -eq 0 ] || wait_collector_batch "$batch_pids"
      return "$CANCEL_STATUS"
    fi
    if ! gate_dir=$(create_collector_gate "$result_name"); then
      [ "$batch_count" -eq 0 ] || wait_collector_batch "$batch_pids"
      if cancellation_requested; then
        return "$CANCEL_STATUS"
      fi
      return 1
    fi
    if cancellation_requested; then
      rmdir "$gate_dir" 2>/dev/null || true
      [ "$batch_count" -eq 0 ] || wait_collector_batch "$batch_pids"
      return "$CANCEL_STATUS"
    fi
    run_collector_job_gated "$result_name" "$collector_name" "$ip" "$gate_dir" &
    child_pid=$!
    wait_for_collector_wrapper_ready "$child_pid" "$gate_dir"
    batch_pids="$batch_pids $child_pid"
    ACTIVE_COLLECTOR_PIDS="$ACTIVE_COLLECTOR_PIDS $child_pid"
    STARTED_COLLECTOR_PIDS="$STARTED_COLLECTOR_PIDS $child_pid"
    batch_count=$((batch_count + 1))
    if cancellation_requested; then
      abort_collector_gate "$gate_dir"
      wait_collector_batch "$batch_pids"
      return "$CANCEL_STATUS"
    fi
    if ! release_collector_gate "$gate_dir"; then
      abort_collector_gate "$gate_dir"
      wait_collector_batch "$batch_pids"
      if cancellation_requested; then
        return "$CANCEL_STATUS"
      fi
      return 1
    fi
    if cancellation_requested; then
      wait_collector_batch "$batch_pids"
      return "$CANCEL_STATUS"
    fi
    if [ "$batch_count" -eq "$batch_limit" ]; then
      wait_collector_batch "$batch_pids"
      batch_status=$?
      if [ "$batch_status" -ne 0 ]; then
        return "$batch_status"
      fi
      batch_count=0
      batch_pids=''
    fi
  done <<'EOF'
ipwho collect_ipwho
ripe collect_ripestat
cymru collect_cymru
rdap collect_rdap
proxycheck collect_proxycheck
tor_project collect_tor
ptr check_ptr
dnsbl check_dnsbl
mail check_smtp25
streaming check_streaming_services
ai check_ai_services
neighbors check_neighbors
EOF
  if [ "$batch_count" -ne 0 ]; then
    wait_collector_batch "$batch_pids"
    batch_status=$?
    [ "$batch_status" -eq 0 ] || return "$batch_status"
  fi
  if cancellation_requested; then
    return "$CANCEL_STATUS"
  fi
  return 0
}

ipv4_discovery_is_valid() {
  local discovery_json discovered_ip
  discovery_json=$1
  json_text_is_single_object "$discovery_json" || return 1
  printf '%s' "$discovery_json" | jq -e '
    type == "object" and .status == "ok" and (.ip | type) == "string"' >/dev/null 2>&1 || return 1
  discovered_ip=$(printf '%s' "$discovery_json" | jq -r '.ip')
  is_ipv4 "$discovered_ip"
}

normalize_ipv6_discovery() {
  local discovery_json discovery_status discovered_ip
  discovery_json=$1
  discovery_status=$2
  if [ "$discovery_status" -ne 0 ] 2>/dev/null || ! json_text_is_single_object "$discovery_json"; then
    json_error 'ipify_ipv6' 'error' 'IPv6 discovery failed'
    return 0
  fi
  case $(printf '%s' "$discovery_json" | jq -r '.status // empty' 2>/dev/null) in
    ok)
      discovered_ip=$(printf '%s' "$discovery_json" | jq -r '.ip // empty' 2>/dev/null)
      if is_ipv6 "$discovered_ip"; then
        printf '%s' "$discovery_json" | jq -c '.'
      else
        json_error 'ipify_ipv6' 'error' 'IPv6 discovery returned an invalid address'
      fi
      ;;
    unavailable|error) printf '%s' "$discovery_json" | jq -c '.' ;;
    *) json_error 'ipify_ipv6' 'error' 'IPv6 discovery returned an invalid status' ;;
  esac
}

emit_fatal_error() {
  local error_code error_message safe_version fatal_json
  safe_version=${SCRIPT_VERSION:-0.1.0}
  case "$safe_version" in
    ''|*[!A-Za-z0-9._+-]*) safe_version='0.1.0' ;;
  esac
  case "${1:-}" in
    dependency_failure)
      error_code='dependency_failure'
      error_message='依赖检查失败'
      ;;
    runtime_init_failure)
      error_code='runtime_init_failure'
      error_message='运行环境初始化失败'
      ;;
    no_public_ipv4)
      error_code='no_public_ipv4'
      error_message='无法取得有效公网 IPv4'
      ;;
    scheduler_failure)
      error_code='scheduler_failure'
      error_message='并发采集调度失败'
      ;;
    result_validation_failure)
      error_code='result_validation_failure'
      error_message='采集结果验证失败'
      ;;
    aggregate_failure)
      error_code='aggregate_failure'
      error_message='综合结果组装失败'
      ;;
    report_assembly_failure)
      error_code='report_assembly_failure'
      error_message='最终报告组装失败'
      ;;
    report_write_failure)
      error_code='report_write_failure'
      error_message='最终报告写入失败'
      ;;
    renderer_failure)
      error_code='renderer_failure'
      error_message='最终报告渲染失败'
      ;;
    run_timeout)
      error_code='run_timeout'
      error_message='整体运行超时'
      ;;
    *) return 2 ;;
  esac
  [ -n "$error_code" ] || return 2
  fatal_json="{\"meta\":{\"version\":\"$safe_version\"},\"error\":{\"code\":\"$error_code\",\"message\":\"$error_message\"}}"
  if [ "${OUTPUT_MODE:-text}" = 'json' ]; then
    printf '%s\n' "$fatal_json"
  fi
  printf '%s\n' "$error_message" >&2
}

emit_no_public_ipv4() {
  emit_fatal_error no_public_ipv4
}

build_aggregate() {
  local ipv4_discovery ipv6_discovery aggregate_file
  local ipv4_address ipv6_address ipv6_status
  local ipwho ripe cymru rdap proxycheck tor_project ptr dnsbl mail streaming ai neighbors
  local ownership_sources consistency dnsbl_score
  ipv4_discovery=$1
  ipv6_discovery=$2
  aggregate_file=$3

  ipv4_address=$(printf '%s' "$ipv4_discovery" | jq -r '.ip') || return 1
  ipv6_address=$(printf '%s' "$ipv6_discovery" | jq -c 'if .status == "ok" then .ip else null end') || return 1
  ipv6_status=$(printf '%s' "$ipv6_discovery" | jq -r '.status // "error"') || return 1
  ipwho=$(jq -c '.' "$RUN_DIR/results/ipwho.json") || return 1
  ripe=$(jq -c '.' "$RUN_DIR/results/ripe.json") || return 1
  cymru=$(jq -c '.' "$RUN_DIR/results/cymru.json") || return 1
  rdap=$(jq -c '.' "$RUN_DIR/results/rdap.json") || return 1
  proxycheck=$(jq -c '.' "$RUN_DIR/results/proxycheck.json") || return 1
  tor_project=$(jq -c '.' "$RUN_DIR/results/tor_project.json") || return 1
  ptr=$(jq -c '.' "$RUN_DIR/results/ptr.json") || return 1
  dnsbl=$(jq -c '.' "$RUN_DIR/results/dnsbl.json") || return 1
  mail=$(jq -c '.' "$RUN_DIR/results/mail.json") || return 1
  streaming=$(jq -c '.' "$RUN_DIR/results/streaming.json") || return 1
  ai=$(jq -c '.' "$RUN_DIR/results/ai.json") || return 1
  neighbors=$(jq -c '.' "$RUN_DIR/results/neighbors.json") || return 1

  ownership_sources=$(jq -cn \
    --argjson ipwho "$ipwho" \
    --argjson ripe "$ripe" \
    --argjson cymru "$cymru" \
    --argjson rdap "$rdap" \
    --argjson proxycheck "$proxycheck" \
    '{ipwho:$ipwho,ripe:$ripe,cymru:$cymru,rdap:$rdap,proxycheck:$proxycheck}') || return 1
  consistency=$(assess_ownership_consistency "$ownership_sources" 2>/dev/null) || consistency=''
  if ! json_text_is_single_object "$consistency"; then
    consistency=$(jq -cn '{asns:[],countries:[],asn_consistent:false,country_consistent:false,error:"consistency assessment failed"}')
  fi
  dnsbl_score=$(score_dnsbl "$dnsbl" 2>/dev/null) || dnsbl_score=''
  if ! json_text_is_single_object "$dnsbl_score"; then
    dnsbl_score=$(jq -cn '{score:0,listed_count:0,unknown_count:1,reasons:[]}')
  fi

  local proxy_enabled
  if [ -n "${PROXY_URL:-}" ]; then proxy_enabled=true; else proxy_enabled=false; fi

  jq -cn \
    --arg version "$SCRIPT_VERSION" \
    --argjson proxy_enabled "$proxy_enabled" \
    --arg ipv4 "$ipv4_address" \
    --argjson ipv6 "$ipv6_address" \
    --arg ipv6_status "$ipv6_status" \
    --argjson public_ipv4 "$ipv4_discovery" \
    --argjson public_ipv6 "$ipv6_discovery" \
    --argjson ipwho "$ipwho" \
    --argjson ripe "$ripe" \
    --argjson cymru "$cymru" \
    --argjson rdap "$rdap" \
    --argjson proxycheck "$proxycheck" \
    --argjson tor_project "$tor_project" \
    --argjson consistency "$consistency" \
    --argjson ptr "$ptr" \
    --argjson dnsbl_score "$dnsbl_score" \
    --argjson dnsbl "$dnsbl" \
    --argjson mail "$mail" \
    --argjson streaming "$streaming" \
    --argjson ai "$ai" \
    --argjson neighbors "$neighbors" '
    {
      meta:(if $proxy_enabled then {version:$version,proxy_enabled:true} else {version:$version} end),
      network:{ipv4:$ipv4,ipv6:$ipv6,ipv4_status:"ok",ipv6_status:$ipv6_status},
      sources:{
        public_ipv4:$public_ipv4,
        public_ipv6:$public_ipv6,
        ipwho:$ipwho,
        ripe:$ripe,
        cymru:$cymru,
        rdap:$rdap,
        proxycheck:$proxycheck,
        tor_project:$tor_project,
        consistency:$consistency
      },
      reputation:{dnsbl_score:$dnsbl_score,ptr:$ptr},
      dnsbl:$dnsbl,
      mail:$mail,
      streaming:$streaming,
      ai:$ai,
      neighbors:$neighbors
    }' > "$aggregate_file" || return 1
  json_file_is_single_object "$aggregate_file"
}

main() {
  local status ipv4_discovery ipv4_status ipv4_address
  local ipv6_raw ipv6_status ipv6_discovery aggregate_file report_file report_json report_status scheduler_status renderer_status rendered_output
  parse_args "$@"; status=$?
  [ "$status" -eq 10 ] && return 0
  [ "$status" -eq 0 ] || return "$status"

  require_commands bash curl jq dig link
  status=$?
  if [ "$status" -ne 0 ]; then
    emit_fatal_error dependency_failure
    return "$status"
  fi
  init_runtime
  status=$?
  if [ "$status" -ne 0 ]; then
    emit_fatal_error runtime_init_failure
    return "$status"
  fi
  start_run_watchdog
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi

  ipv4_discovery=$(discover_ipv4 2>/dev/null)
  ipv4_status=$?
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi
  if [ "$ipv4_status" -ne 0 ] || ! ipv4_discovery_is_valid "$ipv4_discovery"; then
    stop_run_watchdog
    emit_no_public_ipv4
    return 1
  fi
  ipv4_address=$(printf '%s' "$ipv4_discovery" | jq -r '.ip')

  ipv6_raw=$(discover_ipv6 2>/dev/null)
  ipv6_status=$?
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi
  ipv6_discovery=$(normalize_ipv6_discovery "$ipv6_raw" "$ipv6_status")

  run_parallel_collectors "$ipv4_address"
  scheduler_status=$?
  if [ "$scheduler_status" -ne 0 ]; then
    if main_interrupt_return; then
      return "$MAIN_INTERRUPT_STATUS"
    fi
    stop_run_watchdog
    emit_fatal_error scheduler_failure
    return "$scheduler_status"
  fi
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi
  validate_all_result_files
  status=$?
  if [ "$status" -ne 0 ]; then
    if main_interrupt_return; then
      return "$MAIN_INTERRUPT_STATUS"
    fi
    stop_run_watchdog
    emit_fatal_error result_validation_failure
    return "$status"
  fi
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi

  aggregate_file="$RUN_DIR/aggregate.json"
  build_aggregate "$ipv4_discovery" "$ipv6_discovery" "$aggregate_file"
  status=$?
  if [ "$status" -ne 0 ]; then
    if main_interrupt_return; then
      return "$MAIN_INTERRUPT_STATUS"
    fi
    stop_run_watchdog
    emit_fatal_error aggregate_failure
    return "$status"
  fi
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi

  report_file="$RUN_DIR/report.json"
  report_json=$(assemble_report "$aggregate_file" 2>/dev/null)
  report_status=$?
  if [ "$report_status" -ne 0 ] || ! json_text_is_single_object "$report_json"; then
    if main_interrupt_return; then
      return "$MAIN_INTERRUPT_STATUS"
    fi
    stop_run_watchdog
    emit_fatal_error report_assembly_failure
    [ "$report_status" -ne 0 ] || report_status=1
    return "$report_status"
  fi
  if ! printf '%s\n' "$report_json" > "$report_file"; then
    if main_interrupt_return; then
      return "$MAIN_INTERRUPT_STATUS"
    fi
    stop_run_watchdog
    emit_fatal_error report_write_failure
    return 1
  fi
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi

  local effective_color_mode
  effective_color_mode=${COLOR_MODE:-auto}
  if [ "$OUTPUT_MODE" != 'json' ] && [ "$effective_color_mode" = 'auto' ] && [ -t 1 ]; then
    effective_color_mode='always'
  fi
  case "$OUTPUT_MODE" in
    json) rendered_output=$(render_json "$report_file"); renderer_status=$? ;;
    *) rendered_output=$(COLOR_MODE=$effective_color_mode render_text "$report_file"); renderer_status=$? ;;
  esac
  if main_interrupt_return; then
    return "$MAIN_INTERRUPT_STATUS"
  fi
  if [ "$renderer_status" -ne 0 ]; then
    stop_run_watchdog
    emit_fatal_error renderer_failure
    return "$renderer_status"
  fi
  if [ "$OUTPUT_MODE" = 'json' ] && ! json_text_is_single_object "$rendered_output"; then
    stop_run_watchdog
    emit_fatal_error renderer_failure
    return 1
  fi
  stop_run_watchdog
  printf '%s\n' "$rendered_output"
}

if [ "${BASH_SOURCE[0]-$0}" = "$0" ]; then
  main "$@"
fi
