#!/usr/bin/env bash
set -u

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
SCRIPT="$ROOT_DIR/ip-quality.sh"
# shellcheck source=../ip-quality.sh
. "$SCRIPT"
FIXTURES="$ROOT_DIR/tests/fixtures"
PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); printf 'ok - %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf 'not ok - %s\n' "$1" >&2; }
assert_contains() {
  case "$1" in *"$2"*) pass "$3" ;; *) fail "$3: expected <$2> in <$1>" ;; esac
}
assert_not_contains() {
  case "$1" in *"$2"*) fail "$3: did not expect <$2> in <$1>" ;; *) pass "$3" ;; esac
}
assert_status() {
  if [ "$1" -eq "$2" ]; then pass "$3"; else fail "$3: expected $2, got $1"; fi
}

assert_jq() {
  json=$1 filter=$2 expected=$3 name=$4
  actual=$(printf '%s' "$json" | jq -r "$filter")
  if [ "$actual" = "$expected" ]; then pass "$name"; else fail "$name: expected <$expected>, got <$actual>"; fi
}

assert_single_json_object() {
  if printf '%s' "$1" | jq -se 'length == 1 and (.[0] | type) == "object"' >/dev/null 2>&1; then
    pass "$2"
  else
    fail "$2: expected exactly one JSON object, got <$1>"
  fi
}

arg_value() {
  args_file=$1 option=$2
  awk -v option="$option" 'previous == option {print; exit} {previous=$0}' "$args_file"
}

test_help() {
  output=$(bash "$SCRIPT" --help 2>&1); status=$?
  assert_status "$status" 0 '--help exits zero'
  assert_contains "$output" 'Usage:' '--help prints usage'
  assert_contains "$output" '--json' '--help documents json mode'
}

test_stdin_entrypoint() {
  output=$(bash -s -- --help < "$SCRIPT" 2>&1); status=$?
  assert_status "$status" 0 'stdin --help exits zero'
  assert_contains "$output" 'Usage:' 'stdin --help reaches main without network access'
  assert_not_contains "$output" 'unbound variable' 'stdin entrypoint is safe under set -u'
}

test_unknown_option() {
  output=$(bash "$SCRIPT" --definitely-invalid 2>&1); status=$?
  assert_status "$status" 2 'unknown option exits two'
  assert_contains "$output" '未知参数' 'unknown option explains error'
}

test_source_parsers() {
  cf=$(parse_cloudflare_trace "$FIXTURES/sources/cloudflare-trace.txt")
  assert_jq "$cf" '.ip' '203.0.113.109' 'cloudflare parser extracts IP'
  assert_jq "$cf" '.country' 'US' 'cloudflare parser extracts country'

  who=$(parse_ipwho "$FIXTURES/sources/ipwho-success.json")
  assert_jq "$who" '.asn' '64496' 'ipwho parser normalizes ASN'
  assert_jq "$who" '.organization' 'Example Hosting LLC' 'ipwho parser normalizes organization'

  ripe=$(parse_ripe_network "$FIXTURES/sources/ripe-network-success.json")
  assert_jq "$ripe" '.prefix' '203.0.113.0/24' 'RIPE parser extracts prefix'

  cymru=$(parse_cymru_txt '64496 | 203.0.113.0/24 | US | arin | 2013-09-10')
  assert_jq "$cymru" '.asn' '64496' 'Cymru parser extracts ASN'
  assert_jq "$cymru" '.asns | join(",")' '64496' 'Cymru parser emits a single-ASN set'
  cymru_multi=$(parse_cymru_txt '64496 64500 | 203.0.113.0/24 | US | arin | 2013-09-10')
  assert_jq "$cymru_multi" '.asn' '64496' 'Cymru parser keeps the first multi-origin ASN'
  assert_jq "$cymru_multi" '.asns | join(",")' '64496,64500' 'Cymru parser splits multi-origin ASNs into a set'

  rdap=$(parse_rdap "$FIXTURES/sources/rdap-success.json")
  assert_jq "$rdap" '.network_name' 'EXAMPLE-NET' 'RDAP parser extracts network name'

  proxy=$(parse_proxycheck '203.0.113.109' "$FIXTURES/sources/proxycheck-hosting.json")
  assert_jq "$proxy" '.detections.hosting' 'true' 'proxycheck parser keeps hosting'
  assert_jq "$proxy" '.detections.proxy' 'false' 'proxycheck parser keeps proxy false'

  tor=$(parse_tor_exit_list '203.0.113.109' "$FIXTURES/sources/tor-exits.txt")
  assert_jq "$tor" '.is_tor_exit' 'false' 'Tor parser reports clean address'
  tor_hit=$(parse_tor_exit_list '198.51.100.9' "$FIXTURES/sources/tor-exits.txt")
  assert_jq "$tor_hit" '.is_tor_exit' 'true' 'Tor parser reports listed exit'
}

test_ownership_consistency() {
  sources='{"ipwho":{"status":"ok","asn":64496,"country_code":"US"},"ripe":{"status":"ok","asn":"64496","prefix":"203.0.113.0/24"},"cymru":{"status":"ok","asn":"64496","prefix":"203.0.113.0/24"},"rdap":{"status":"ok","country":"US"},"proxycheck":{"status":"ok","network":{"asn":"AS64496"},"location":{"country_code":"US"}}}'
  result=$(assess_ownership_consistency "$sources")
  assert_jq "$result" '.asn_consistent' 'true' 'matching ASN sources are consistent'
  assert_jq "$result" '.country_consistent' 'true' 'matching country sources are consistent'

  conflict='{"ipwho":{"status":"ok","asn":64496,"country_code":"US"},"ripe":{"status":"ok","asn":"64500","prefix":"198.51.100.0/24"},"cymru":{"status":"error"},"rdap":{"status":"ok","country":"CA"},"proxycheck":{"status":"error"}}'
  result=$(assess_ownership_consistency "$conflict")
  assert_jq "$result" '.asn_consistent' 'false' 'different ASN sources conflict'
  assert_jq "$result" '.country_consistent' 'false' 'different countries conflict'

  failed_with_fields='{"ipwho":{"status":"ok","asn":64496,"country_code":"US"},"ripe":{"status":"error","asn":"64500"},"cymru":{"status":"error","asn":"64501"},"rdap":{"status":"error","country":"CA"},"proxycheck":{"status":"error","network":{"asn":"AS64502"},"location":{"country_code":"GB"}}}'
  result=$(assess_ownership_consistency "$failed_with_fields")
  assert_jq "$result" '.asns | join(",")' '64496' 'ownership ignores ASN fields from failed sources'
  assert_jq "$result" '.countries | join(",")' 'US' 'ownership ignores country fields from failed sources'
  assert_jq "$result" '.asn_consistent' 'true' 'failed-source ASN fields do not create conflict'
  assert_jq "$result" '.country_consistent' 'true' 'failed-source country fields do not create conflict'

  multi='{"ipwho":{"status":"ok","asn":64496,"country_code":"US"},"ripe":{"status":"ok","asn":"64496","prefix":"203.0.113.0/24"},"cymru":{"status":"ok","asn":"64496","asns":["64496","64500"],"prefix":"203.0.113.0/24"},"rdap":{"status":"ok","country":"US"},"proxycheck":{"status":"ok","network":{"asn":"AS64496"},"location":{"country_code":"US"}}}'
  result=$(assess_ownership_consistency "$multi")
  assert_jq "$result" '.asn_consistent' 'true' 'Cymru multi-origin ASN set that contains the other sources stays consistent'
  assert_jq "$result" '.agreed_asns | join(",")' '64496' 'Cymru multi-origin intersection keeps the shared ASN'
  assert_jq "$result" '.asns | join(",")' '64496,64500' 'Cymru multi-origin union preserves every observed ASN'

  disjoint='{"ipwho":{"status":"ok","asn":64496},"ripe":{"status":"ok","asn":"64496"},"cymru":{"status":"ok","asn":"64500","asns":["64500","64501"]},"rdap":{"status":"error"},"proxycheck":{"status":"error"}}'
  result=$(assess_ownership_consistency "$disjoint")
  assert_jq "$result" '.asn_consistent' 'false' 'Cymru multi-origin ASN set that shares nothing is a conflict'
  assert_jq "$result" '.agreed_asns | length' '0' 'disjoint Cymru multi-origin ASN sets have no agreed ASN'
}

test_ipv4_validation() {
  is_ipv4 '203.0.113.109' && pass 'valid IPv4 accepted' || fail 'valid IPv4 accepted'
  if is_ipv4 '999.1.2.3'; then fail 'invalid IPv4 rejected'; else pass 'invalid IPv4 rejected'; fi
}

test_ipv6_validation() {
  is_ipv6 '2001:db8::8' && pass 'valid compressed IPv6 accepted' || fail 'valid compressed IPv6 accepted'
  is_ipv6 '2001:db8:0:0:0:0:0:8' && pass 'valid full IPv6 accepted' || fail 'valid full IPv6 accepted'
  if is_ipv6 '2001:db8::gg'; then fail 'invalid IPv6 characters rejected'; else pass 'invalid IPv6 characters rejected'; fi
  if is_ipv6 '2001:db8:0:0:0:0:0:8:9'; then fail 'oversized IPv6 rejected'; else pass 'oversized IPv6 rejected'; fi
}

http_meta_for_body() {
  body_file=$1 final_url=$2
  body_bytes=$(wc -c < "$body_file" | tr -d ' ')
  jq -n --arg body "$body_file" --arg final_url "$final_url" --argjson body_bytes "$body_bytes" '{curl_status:0,http_code:"200",final_url:$final_url,content_type:"application/json",headers_file:"/dev/null",body_file:$body,body_status:"ok",body_bytes:$body_bytes,body_limit:2097152,error:null}'
}

http_meta_error() {
  curl_status=$1 http_code=$2 error_message=$3
  jq -n --argjson curl_status "$curl_status" --arg http_code "$http_code" --arg error "$error_message" '{curl_status:$curl_status,http_code:$http_code,final_url:"https://example.test",content_type:"",headers_file:"/dev/null",body_file:"/dev/null",body_status:"ok",body_writer_status:0,body_bytes:0,body_limit:2097152,error:$error}'
}

service_http_meta() {
  body_file=$1 headers_file=$2 http_code=$3 final_url=$4 curl_status=${5:-0}
  body_bytes=$(wc -c < "$body_file" | tr -d ' ')
  jq -n \
    --argjson curl_status "$curl_status" \
    --arg http_code "$http_code" \
    --arg final_url "$final_url" \
    --arg headers_file "$headers_file" \
    --arg body_file "$body_file" \
    --argjson body_bytes "$body_bytes" \
    '{curl_status:$curl_status,http_code:$http_code,final_url:$final_url,content_type:"text/html",headers_file:$headers_file,body_file:$body_file,body_status:"ok",body_writer_status:0,body_bytes:$body_bytes,body_limit:2097152,error:null}'
}

test_no_mandatory_perl() {
  if grep -Eqi '(^|[^[:alnum:]_])perl([^[:alnum:]_]|$)' "$SCRIPT"; then
    fail 'production script has no mandatory or invoked Perl path'
  else
    pass 'production script has no mandatory or invoked Perl path'
  fi

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-no-perl-test.XXXXXX") || return 1
  (
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=4
    PERL_MARKER="$tmp/perl-invoked"
    perl() { : > "$PERL_MARKER"; return 127; }
    jq() { :; }
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/octet-stream\r\n\r\n' > "$headers_file"
      printf 'a\000b\n' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/octet-stream\n'
    }
    http_capture no_perl 'https://example.test/no-perl' >/dev/null
  )
  if [ -e "$tmp/perl-invoked" ]; then fail 'HTTP capture does not invoke Perl at runtime'; else pass 'HTTP capture does not invoke Perl at runtime'; fi
  body_status=$(sed -n '1p' "$tmp/http/no_perl.body-status")
  if [ "$body_status" = 'ok' ]; then pass 'HTTP capture remains successful when Perl is unavailable'; else fail "HTTP capture remains successful when Perl is unavailable: got $body_status"; fi
  actual_hex=$(od -An -tx1 "$tmp/http/no_perl.body" | tr -d ' \n')
  if [ "$actual_hex" = '6100620a' ]; then pass 'no-Perl HTTP capture remains byte exact'; else fail "no-Perl HTTP capture remains byte exact: got $actual_hex"; fi
  rm -rf "$tmp"
}

test_http_capture_bounds() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-http-test.XXXXXX") || return 1
  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=64
    CURL_ARGS_FILE="$tmp/curl.args"
    curl() {
      printf '%s\n' "$@" > "$CURL_ARGS_FILE"
      headers_file=''
      body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
      printf '{"ip":"203.0.113.109"}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture bounded 'https://example.test/start'
  )
  assert_jq "$result" '.curl_status' '0' 'HTTP capture returns curl status'
  assert_jq "$result" '.body_status' 'ok' 'HTTP capture reports bounded body success'
  assert_jq "$result" '.http_code' '200' 'HTTP capture returns HTTP status'
  assert_jq "$result" '.final_url' 'https://example.test/final' 'HTTP capture returns final URL'
  args=$(cat "$tmp/curl.args")
  assert_contains "$args" '--connect-timeout' 'HTTP capture sets connect timeout'
  assert_contains "$args" '--max-time' 'HTTP capture sets total timeout'
  assert_contains "$args" '--max-redirs' 'HTTP capture bounds redirects'
  assert_contains "$args" '--retry' 'HTTP capture passes explicit curl retry option'
  assert_contains "$args" 'ip-quality-check/0.1 (+https://github.com/gchigoo/ip-quality-check)' 'HTTP capture sends safe user agent'
  assert_jq "$result" '.body_bytes' '22' 'HTTP capture records decompressed stored bytes'

  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=8
    curl() {
      headers_file=''
      body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
      awk 'BEGIN {for (i=0; i<128; i++) printf "x"}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture oversized 'https://example.test/large'
  )
  assert_jq "$result" '.body_status' 'too_large' 'HTTP capture distinguishes decompressed body limit'
  assert_jq "$result" '.body_bytes' '8' 'HTTP capture stores no more than configured decompressed bytes'
  assert_jq "$result" '.curl_status == 0 or .curl_status == 141' 'true' 'HTTP capture treats producer SIGPIPE as size-limit side effect'

  unset RUN_DIR
  result=$(http_capture uninitialized 'https://example.test')
  assert_jq "$result" '.status' 'error' 'HTTP capture reports uninitialized runtime as JSON'
  rm -rf "$tmp"
}

test_http_capture_byte_exact() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-byte-test.XXXXXX") || return 1

  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=1
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/octet-stream\r\n\r\n' > "$headers_file"
      printf 'x\n' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/octet-stream\n'
    }
    http_capture newline_overflow 'https://example.test/newline'
  )
  assert_jq "$result" '.body_status' 'too_large' 'terminal newline beyond limit is detected'
  assert_jq "$result" '.body_bytes' '1' 'terminal newline overflow stores exactly the limit'
  body_file=$(printf '%s' "$result" | jq -r '.body_file')
  actual_hex=$(od -An -tx1 "$body_file" | tr -d ' \n')
  if [ "$actual_hex" = '78' ]; then pass 'terminal newline overflow preserves first byte only'; else fail "terminal newline overflow preserves first byte only: got $actual_hex"; fi

  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=2
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/octet-stream\r\n\r\n' > "$headers_file"
      printf 'x\n' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/octet-stream\n'
    }
    http_capture newline_exact 'https://example.test/newline-exact'
  )
  assert_jq "$result" '.body_status' 'ok' 'exact-limit terminal newline is successful'
  assert_jq "$result" '.body_bytes' '2' 'exact-limit terminal newline stores both bytes'
  body_file=$(printf '%s' "$result" | jq -r '.body_file')
  actual_hex=$(od -An -tx1 "$body_file" | tr -d ' \n')
  if [ "$actual_hex" = '780a' ]; then pass 'exact-limit terminal newline is byte exact'; else fail "exact-limit terminal newline is byte exact: got $actual_hex"; fi

  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=3
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/octet-stream\r\n\r\n' > "$headers_file"
      printf 'a\000b' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/octet-stream\n'
    }
    http_capture nul_exact 'https://example.test/nul'
  )
  assert_jq "$result" '.body_status' 'ok' 'exact-limit NUL payload is successful'
  assert_jq "$result" '.body_bytes' '3' 'exact-limit NUL payload counts bytes'
  body_file=$(printf '%s' "$result" | jq -r '.body_file')
  actual_hex=$(od -An -tx1 "$body_file" | tr -d ' \n')
  if [ "$actual_hex" = '610062' ]; then pass 'NUL payload is stored byte exactly'; else fail "NUL payload is stored byte exactly: got $actual_hex"; fi

  rm -rf "$tmp"
}

test_numeric_limit_canonicalization() {
  huge='999999999999999999999999999999999999999999999999999999999999999999'
  if [ "$(safe_positive_integer "$huge" 4 10)" = '10' ]; then pass 'huge positive integer clamps safely'; else fail 'huge positive integer clamps safely'; fi
  if [ "$(safe_nonnegative_integer "$huge" 1 2)" = '2' ]; then pass 'huge nonnegative integer clamps safely'; else fail 'huge nonnegative integer clamps safely'; fi
  if [ "$(safe_positive_integer 08 4 10)" = '8' ]; then pass 'leading-zero positive integer is canonicalized'; else fail 'leading-zero positive integer is canonicalized'; fi
  if [ "$(safe_nonnegative_integer 000 1 10)" = '0' ]; then pass 'leading-zero zero is canonicalized'; else fail 'leading-zero zero is canonicalized'; fi
  if [ "$(safe_total_timeout "$huge" 9)" = '30' ]; then pass 'huge total timeout clamps safely'; else fail 'huge total timeout clamps safely'; fi

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-numeric-test.XXXXXX") || return 1
  result=$(
    RUN_DIR=$tmp
    HTTP_CONNECT_TIMEOUT=08
    HTTP_MAX_TIME=0009
    HTTP_MAX_REDIRECTS=08
    HTTP_RETRIES=02
    HTTP_MAX_BODY_BYTES=0008
    CURL_ARGS_FILE="$tmp/curl.args"
    curl() {
      printf '%s\n' "$@" > "$CURL_ARGS_FILE"
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
      printf '{}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture numeric_canonical 'https://example.test/numeric'
  )
  assert_single_json_object "$result" 'canonical numeric overrides keep metadata valid JSON'
  if [ "$(arg_value "$tmp/curl.args" '--connect-timeout')" = '8' ]; then pass 'curl connect timeout receives canonical decimal'; else fail 'curl connect timeout receives canonical decimal'; fi
  if [ "$(arg_value "$tmp/curl.args" '--max-time')" = '9' ]; then pass 'curl total timeout receives canonical decimal'; else fail 'curl total timeout receives canonical decimal'; fi
  if [ "$(arg_value "$tmp/curl.args" '--max-redirs')" = '8' ]; then pass 'curl redirects receive canonical decimal'; else fail 'curl redirects receive canonical decimal'; fi
  if [ "$(arg_value "$tmp/curl.args" '--retry')" = '0' ]; then pass 'curl disables internal retry so FIFO bodies never concatenate'; else fail 'curl disables internal retry so FIFO bodies never concatenate'; fi
  assert_jq "$result" '.body_limit' '8' 'metadata body limit is canonical JSON number'
  rm -rf "$tmp"
}

test_http_prebody_failure_returns() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-prebody-test.XXXXXX") || return 1
  result_file="$tmp/result.json"
  (
    RUN_DIR="$tmp/run"
    curl() { return 6; }
    http_capture prebody 'https://does-not-resolve.invalid' > "$result_file"
  ) &
  capture_pid=$!
  completed=false
  attempt=0
  while [ "$attempt" -lt 30 ]; do
    if ! kill -0 "$capture_pid" 2>/dev/null; then completed=true; break; fi
    sleep 0.1
    attempt=$((attempt + 1))
  done
  if [ "$completed" = true ]; then
    wait "$capture_pid" 2>/dev/null || true
    pass 'pre-body curl failure returns promptly without timeout wrapper'
    result=$(cat "$result_file")
    assert_jq "$result" '.curl_status' '6' 'pre-body failure preserves curl status'
    assert_jq "$result" '.body_status' 'ok' 'pre-body failure has normal empty body capture'
    assert_jq "$result" '.body_writer_status' '0' 'pre-body failure body reader exits normally'
    assert_jq "$result" '.body_bytes' '0' 'pre-body failure stores zero bytes'
  else
    kill "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
    fail 'pre-body curl failure returns promptly without timeout wrapper'
  fi
  rm -rf "$tmp"
}

test_http_limit_overrides() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-http-limit-test.XXXXXX") || return 1
  result=$(
    RUN_DIR=$tmp
    HTTP_CONNECT_TIMEOUT=0
    HTTP_MAX_TIME=bogus
    HTTP_MAX_REDIRECTS=999
    HTTP_RETRIES=99
    HTTP_MAX_BODY_BYTES=-4
    CURL_ARGS_FILE="$tmp/curl.args"
    curl() {
      printf '%s\n' "$@" > "$CURL_ARGS_FILE"
      headers_file=''
      body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
      printf '{}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture override_invalid 'https://example.test/start'
  )
  args_file="$tmp/curl.args"
  if [ "$(arg_value "$args_file" '--connect-timeout')" = '4' ]; then pass 'invalid connect timeout reverts to safe default'; else fail 'invalid connect timeout reverts to safe default'; fi
  if [ "$(arg_value "$args_file" '--max-time')" = '12' ]; then pass 'invalid total timeout reverts to safe default'; else fail 'invalid total timeout reverts to safe default'; fi
  if [ "$(arg_value "$args_file" '--max-redirs')" = '10' ]; then pass 'redirect override clamps to ten'; else fail 'redirect override clamps to ten'; fi
  if [ "$(arg_value "$args_file" '--retry')" = '0' ]; then pass 'curl retry flag remains zero while wrapper manages bounded retries'; else fail 'curl retry flag remains zero while wrapper manages bounded retries'; fi
  assert_jq "$result" '.body_limit' '2097152' 'invalid body bound reverts to safe default'

  result=$(
    RUN_DIR=$tmp
    HTTP_CONNECT_TIMEOUT=9
    HTTP_MAX_TIME=30
    HTTP_MAX_REDIRECTS=3
    HTTP_RETRIES=2
    HTTP_MAX_BODY_BYTES=32
    CURL_ARGS_FILE="$tmp/curl-valid.args"
    curl() {
      printf '%s\n' "$@" > "$CURL_ARGS_FILE"
      headers_file=''
      body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
      printf '{}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture override_valid 'https://example.test/start'
  )
  if [ "$(arg_value "$tmp/curl-valid.args" '--connect-timeout')" = '9' ]; then pass 'positive connect timeout override is kept'; else fail 'positive connect timeout override is kept'; fi
  if [ "$(arg_value "$tmp/curl-valid.args" '--max-time')" = '30' ]; then pass 'positive total timeout override is kept'; else fail 'positive total timeout override is kept'; fi
  if [ "$(arg_value "$tmp/curl-valid.args" '--max-redirs')" = '3' ]; then pass 'safe redirect override is kept'; else fail 'safe redirect override is kept'; fi
  if [ "$(arg_value "$tmp/curl-valid.args" '--retry')" = '0' ]; then pass 'valid override keeps curl internal retry disabled'; else fail 'valid override keeps curl internal retry disabled'; fi
  assert_jq "$result" '.body_limit' '32' 'positive body bound override is kept'

  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=8388608
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then headers_file=$2; shift 2
        elif [ "$1" = '-o' ]; then body_file=$2; shift 2
        else shift
        fi
      done
      printf 'HTTP/2 200\r\n\r\n' > "$headers_file"
      printf '{}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture override_service_ceiling 'https://example.test/start'
  )
  assert_jq "$result" '.body_limit' '8388608' 'service-sized body bound is no longer clamped to two mebibytes'

  result=$(
    RUN_DIR=$tmp
    HTTP_MAX_BODY_BYTES=999999999
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then headers_file=$2; shift 2
        elif [ "$1" = '-o' ]; then body_file=$2; shift 2
        else shift
        fi
      done
      printf 'HTTP/2 200\r\n\r\n' > "$headers_file"
      printf '{}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture override_body_ceiling 'https://example.test/start'
  )
  assert_jq "$result" '.body_limit' '16777216' 'huge body bound clamps to the sixteen-mebibyte ceiling'

  result=$(
    RUN_DIR=$tmp
    HTTP_CONNECT_TIMEOUT=9
    HTTP_MAX_TIME=2
    CURL_ARGS_FILE="$tmp/curl-order.args"
    curl() {
      printf '%s\n' "$@" > "$CURL_ARGS_FILE"
      headers_file=''
      body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then
          headers_file=$2
          shift 2
        elif [ "$1" = '-o' ]; then
          body_file=$2
          shift 2
        else
          shift
        fi
      done
      printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
      printf '{}' > "$body_file"
      printf '200\thttps://example.test/final\tapplication/json\n'
    }
    http_capture override_order 'https://example.test/start'
  )
  if [ "$(arg_value "$tmp/curl-order.args" '--max-time')" = '9' ]; then pass 'total timeout is never below connect timeout'; else fail 'total timeout is never below connect timeout'; fi
  rm -rf "$tmp"
}

test_discovery_collectors() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-collect-test.XXXXXX") || return 1
  printf '{"ip":"203.0.113.109"}\n' > "$tmp/ipify-v4.json"
  printf '{"ip":"2001:db8::8"}\n' > "$tmp/ipify-v6.json"

  result=$(
    HTTP_LOG="$tmp/discover-v4.log"
    http_capture() {
      printf '%s|%s|%s\n' "$1" "$2" "${3:-4}" >> "$HTTP_LOG"
      http_meta_for_body "$FIXTURES/sources/cloudflare-trace.txt" "$2"
    }
    discover_ipv4
  )
  assert_jq "$result" '.ip' '203.0.113.109' 'IPv4 discovery accepts Cloudflare trace'
  assert_contains "$(cat "$tmp/discover-v4.log")" 'https://www.cloudflare.com/cdn-cgi/trace' 'IPv4 discovery uses exact Cloudflare endpoint'

  result=$(
    HTTP_LOG="$tmp/discover-fallback.log"
    http_capture() {
      printf '%s|%s|%s\n' "$1" "$2" "${3:-4}" >> "$HTTP_LOG"
      if [ "$1" = 'cloudflare_trace' ]; then
        jq -n --arg url "$2" '{curl_status:28,http_code:"000",final_url:$url,content_type:"",headers_file:"/dev/null",body_file:"/dev/null"}'
      else
        http_meta_for_body "$tmp/ipify-v4.json" "$2"
      fi
    }
    discover_ipv4
  )
  assert_jq "$result" '.source' 'ipify' 'IPv4 discovery falls back to ipify'
  assert_contains "$(cat "$tmp/discover-fallback.log")" 'https://api.ipify.org?format=json' 'IPv4 fallback uses exact ipify endpoint'

  result=$(
    HTTP_LOG="$tmp/discover-v6.log"
    http_capture() {
      printf '%s|%s|%s\n' "$1" "$2" "${3:-4}" >> "$HTTP_LOG"
      http_meta_for_body "$tmp/ipify-v6.json" "$2"
    }
    discover_ipv6
  )
  assert_jq "$result" '.ip' '2001:db8::8' 'IPv6 discovery accepts a valid IPv6 address'
  assert_contains "$(cat "$tmp/discover-v6.log")" 'ipify_ipv6|https://api6.ipify.org?format=json|6' 'IPv6 discovery forces curl IPv6 on exact endpoint'

  result=$(
    http_capture() { http_meta_error 6 000 'Could not resolve host: api6.ipify.org'; }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'unavailable' 'IPv6 DNS/path absence is unavailable'

  result=$(
    http_capture() { http_meta_error 7 000 'Failed to connect'; }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'unavailable' 'IPv6 connect-path absence is unavailable'

  result=$(
    http_capture() {
      jq -n '{curl_status:6,http_code:"000",final_url:"https://api6.ipify.org?format=json",content_type:"",headers_file:"/dev/null",body_file:"/dev/null",body_status:"too_large",body_writer_status:3,body_bytes:8,body_limit:8,error:"response body exceeded limit"}'
    }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 DNS failure with body-limit state is an error'

  result=$(
    http_capture() {
      jq -n '{curl_status:7,http_code:"000",final_url:"https://api6.ipify.org?format=json",content_type:"",headers_file:"/dev/null",body_file:"/dev/null",body_status:"error",body_writer_status:74,body_bytes:0,body_limit:2097152,error:"body writer failed"}'
    }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 connect failure with body-writer error is an error'

  result=$(
    http_capture() {
      jq -n '{curl_status:6,http_code:"000",final_url:"https://api6.ipify.org?format=json",content_type:"",headers_file:"/dev/null",body_file:"/dev/null",body_status:"ok",body_writer_status:0,body_bytes:1,body_limit:2097152,error:"Could not resolve host"}'
    }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 DNS failure with captured body bytes is an error'

  result=$(
    http_capture() {
      jq -n '{curl_status:6,http_code:"000",final_url:"https://api6.ipify.org?format=json",content_type:"",headers_file:"/dev/null",body_file:"/dev/null",body_status:"ok",body_bytes:0,body_limit:2097152,error:"Could not resolve host"}'
    }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 DNS failure with incomplete capture metadata is an error'

  result=$(
    http_capture() {
      jq -n '{curl_status:0,http_code:"503",final_url:"https://api6.ipify.org?format=json",content_type:"application/json",headers_file:"/dev/null",body_file:"/dev/null",body_status:"ok",body_bytes:0,body_limit:2097152,error:null}'
    }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 HTTP error is not reported unavailable'

  result=$(
    http_capture() {
      jq -n '{curl_status:23,http_code:"200",final_url:"https://api6.ipify.org?format=json",content_type:"application/json",headers_file:"/dev/null",body_file:"/dev/null",body_status:"too_large",body_bytes:8,body_limit:8,error:"response body exceeded limit"}'
    }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 size-limit failure is not reported unavailable'

  result=$(
    http_capture() { printf 'not-json\n'; }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 internal metadata failure is not reported unavailable'

  result=$(
    HTTP_LOG="$tmp/ipwho.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" > "$HTTP_LOG"
      http_meta_for_body "$FIXTURES/sources/ipwho-success.json" "$2"
    }
    collect_ipwho '203.0.113.109'
  )
  assert_jq "$result" '.asn' '64496' 'ipwho collector parses a bounded response'
  assert_contains "$(cat "$tmp/ipwho.log")" 'https://ipwho.is/203.0.113.109' 'ipwho collector uses exact endpoint'

  result=$(
    HTTP_LOG="$tmp/ripe.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" > "$HTTP_LOG"
      http_meta_for_body "$FIXTURES/sources/ripe-network-success.json" "$2"
    }
    collect_ripestat '203.0.113.109'
  )
  assert_jq "$result" '.prefix' '203.0.113.0/24' 'RIPEstat collector parses network data'
  assert_contains "$(cat "$tmp/ripe.log")" 'https://stat.ripe.net/data/network-info/data.json?resource=203.0.113.109&sourceapp=ip_quality_check' 'RIPEstat collector uses exact endpoint'

  result=$(
    HTTP_LOG="$tmp/rdap.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" > "$HTTP_LOG"
      http_meta_for_body "$FIXTURES/sources/rdap-success.json" "$2"
    }
    collect_rdap '203.0.113.109'
  )
  assert_jq "$result" '.network_name' 'EXAMPLE-NET' 'RDAP collector parses bootstrap response'
  assert_contains "$(cat "$tmp/rdap.log")" 'https://rdap-bootstrap.arin.net/bootstrap/ip/203.0.113.109' 'RDAP collector uses exact bootstrap endpoint'

  result=$(
    HTTP_LOG="$tmp/proxycheck.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" > "$HTTP_LOG"
      http_meta_for_body "$FIXTURES/sources/proxycheck-hosting.json" "$2"
    }
    collect_proxycheck '203.0.113.109'
  )
  assert_jq "$result" '.detections.hosting' 'true' 'proxycheck collector preserves hosting boolean'
  assert_contains "$(cat "$tmp/proxycheck.log")" 'https://proxycheck.io/v3/203.0.113.109?short=1&p=0&tag=0&ver=24-June-2026' 'proxycheck collector uses pinned no-key endpoint once'

  result=$(
    HTTP_LOG="$tmp/tor.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" > "$HTTP_LOG"
      http_meta_for_body "$FIXTURES/sources/tor-exits.txt" "$2"
    }
    collect_tor '198.51.100.9'
  )
  assert_jq "$result" '.is_tor_exit' 'true' 'Tor collector checks validated bulk list'
  assert_contains "$(cat "$tmp/tor.log")" 'https://check.torproject.org/torbulkexitlist' 'Tor collector uses exact bulk-list endpoint'

  rm -rf "$tmp"
}

test_cymru_collector() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-cymru-test.XXXXXX") || return 1
  result=$(
    DIG_LOG="$tmp/dig.args"
    dig() {
      printf '%s\n' "$@" > "$DIG_LOG"
      printf '"64496 | 203.0.113.0/24 | US | arin | 2013-09-10"\n'
    }
    collect_cymru '203.0.113.109'
  )
  assert_jq "$result" '.asn' '64496' 'Cymru collector parses bounded TXT result'
  args=$(cat "$tmp/dig.args")
  assert_contains "$args" '+time=3' 'Cymru DNS query sets wait timeout'
  assert_contains "$args" '+tries=1' 'Cymru DNS query sets finite attempts'
  assert_contains "$args" '109.113.0.203.origin.asn.cymru.com' 'Cymru collector reverses IPv4 in exact query name'
  assert_contains "$args" 'TXT' 'Cymru collector requests TXT data'

  for garbage in \
    'garbage' \
    '64496 | 203.0.113.0/24 | US | arin' \
    'AS64496 | 203.0.113.0/24 | US | arin | 2013-09-10' \
    '64496 | not-a-prefix | US | arin | 2013-09-10' \
    '64496 | 999.1.2.3/24 | US | arin | 2013-09-10'; do
    result=$(
      CYMRU_GARBAGE="$garbage"
      dig() { printf '"%s"\n' "$CYMRU_GARBAGE"; }
      collect_cymru '203.0.113.109'
    )
    assert_jq "$result" '.status' 'error' "Cymru collector rejects garbage TXT: $garbage"
  done

  result=$(
    dig() { printf '"64496 64500 | 203.0.113.0/24 | US | arin | 2013-09-10"\n'; }
    collect_cymru '203.0.113.109'
  )
  assert_jq "$result" '.status' 'ok' 'Cymru collector accepts numeric multi-origin ASN list'
  assert_jq "$result" '.asns | join(",")' '64496,64500' 'Cymru collector preserves the multi-origin ASN set'
  rm -rf "$tmp"
}

test_collector_failures() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-error-test.XXXXXX") || return 1
  : > "$tmp/empty.txt"
  printf '<!doctype html><html><body>error</body></html>\n' > "$tmp/html.txt"
  printf '198.51.100.9\nnot-an-ip\n' > "$tmp/non-ip.txt"
  printf '{"status":"warning","message":"Daily query limit reached"}\n' > "$tmp/proxy-warning.json"
  printf '{"status":"denied","message":"Access denied"}\n' > "$tmp/proxy-denied.json"
  printf '{"status":"ok","address":"203.0.113.109","network":{"asn":"AS64496"},"location":{"country_code":"US"}}\n' > "$tmp/proxy-missing.json"
  printf '{"ip":"not-an-ip"}\n' > "$tmp/ipify-invalid.json"
  printf '{"ip":"2001:db8::gg"}\n' > "$tmp/ipify-v6-invalid.json"

  result=$(
    http_capture() {
      jq -n --arg url "$2" '{curl_status:28,http_code:"000",final_url:$url,content_type:"",headers_file:"/dev/null",body_file:"/dev/null"}'
    }
    collect_ipwho '203.0.113.109'
  )
  assert_jq "$result" '.status' 'error' 'collector converts HTTP transport failure to JSON error'

  result=$(
    http_capture() {
      if [ "$1" = 'cloudflare_trace' ]; then
        jq -n --arg url "$2" '{curl_status:28,http_code:"000",final_url:$url,content_type:"",headers_file:"/dev/null",body_file:"/dev/null"}'
      else
        http_meta_for_body "$tmp/ipify-invalid.json" "$2"
      fi
    }
    discover_ipv4
  )
  assert_jq "$result" '.status' 'error' 'IPv4 discovery rejects invalid fallback address'

  result=$(
    http_capture() { http_meta_for_body "$tmp/ipify-v6-invalid.json" "$2"; }
    discover_ipv6
  )
  assert_jq "$result" '.status' 'error' 'IPv6 discovery rejects invalid response address'

  for proxy_http_code in 429 401 403; do
    result=$(
      http_capture() {
        jq -n --arg url "$2" --arg code "$proxy_http_code" '{curl_status:0,http_code:$code,final_url:$url,content_type:"application/json",headers_file:"/dev/null",body_file:"/dev/null"}'
      }
      collect_proxycheck '203.0.113.109'
    )
    if [ "$proxy_http_code" = '429' ]; then expected_status='limited'; else expected_status='error'; fi
    assert_jq "$result" '.status' "$expected_status" "proxycheck HTTP $proxy_http_code is conservative"
  done

  result=$(
    http_capture() { http_meta_for_body "$tmp/proxy-warning.json" "$2"; }
    collect_proxycheck '203.0.113.109'
  )
  assert_jq "$result" '.status' 'limited' 'proxycheck quota warning is limited, not clean'

  result=$(
    http_capture() { http_meta_for_body "$tmp/proxy-denied.json" "$2"; }
    collect_proxycheck '203.0.113.109'
  )
  assert_jq "$result" '.status' 'error' 'proxycheck denied response is an error'

  result=$(
    http_capture() { http_meta_for_body "$tmp/proxy-missing.json" "$2"; }
    collect_proxycheck '203.0.113.109'
  )
  assert_jq "$result" '(.detections.proxy // "unknown")' 'unknown' 'proxycheck missing detection stays unknown'

  result=$(
    http_capture() {
      body_bytes=$(wc -c < "$FIXTURES/sources/proxycheck-hosting.json" | tr -d ' ')
      jq -n --arg body "$FIXTURES/sources/proxycheck-hosting.json" --argjson body_bytes "$body_bytes" '{curl_status:0,http_code:"200",final_url:"https://proxycheck.io/",content_type:"application/json",headers_file:"/dev/null",body_file:$body,body_status:"too_large",body_writer_status:3,body_bytes:$body_bytes,body_limit:8,error:"response body exceeded limit"}'
    }
    collect_proxycheck '203.0.113.109'
  )
  assert_jq "$result" '.status' 'error' 'proxycheck rejects a too-large capture before parsing the body'

  result=$(
    http_capture() {
      body_bytes=$(wc -c < "$FIXTURES/sources/proxycheck-hosting.json" | tr -d ' ')
      jq -n --arg body "$FIXTURES/sources/proxycheck-hosting.json" --argjson body_bytes "$body_bytes" '{curl_status:0,http_code:"200",final_url:"https://proxycheck.io/",content_type:"application/json",headers_file:"/dev/null",body_file:$body,body_status:"error",body_writer_status:74,body_bytes:$body_bytes,body_limit:2097152,error:"body writer failed"}'
    }
    collect_proxycheck '203.0.113.109'
  )
  assert_jq "$result" '.status' 'error' 'proxycheck rejects a body-writer capture error before parsing the body'

  for tor_body in "$tmp/empty.txt" "$tmp/html.txt" "$tmp/non-ip.txt"; do
    result=$(
      http_capture() { http_meta_for_body "$tor_body" "$2"; }
      collect_tor '198.51.100.9'
    )
    assert_jq "$result" '.status' 'error' "Tor collector rejects invalid list $(basename "$tor_body")"
  done

  result=$(collect_tor '999.1.2.3')
  assert_jq "$result" '.status' 'error' 'Tor collector rejects invalid target IPv4'

  result=$(
    dig() { return 9; }
    collect_cymru '203.0.113.109'
  )
  assert_jq "$result" '.status' 'error' 'Cymru collector converts DNS failure to JSON error'

  rm -rf "$tmp"
}

test_strict_json_collectors() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-json-test.XXXXXX") || return 1
  : > "$tmp/empty.json"
  printf '42\n' > "$tmp/scalar.json"
  printf '{"success":true,"ip":"203.0.113.109","connection":{"asn":64496}} trailing\n' > "$tmp/trailing.json"
  printf '{"success":true,"ip":"203.0.113.109","connection":{"asn":64496}}\n{"success":true,"ip":"203.0.113.109","connection":{"asn":64500}}\n' > "$tmp/multiple.json"
  printf '{"success":true,"ip":"203.0.113.109","connection":{"asn":64496}}\n' > "$tmp/valid.json"

  for invalid_json in "$tmp/empty.json" "$tmp/scalar.json" "$tmp/trailing.json" "$tmp/multiple.json"; do
    result=$(
      http_capture() { http_meta_for_body "$invalid_json" "$2"; }
      collect_ipwho '203.0.113.109'
    )
    assert_single_json_object "$result" "ipwho invalid JSON response remains one object: $(basename "$invalid_json")"
    assert_jq "$result" '.status' 'error' "ipwho rejects invalid JSON shape: $(basename "$invalid_json")"
  done

  result=$(
    parse_ipwho() {
      printf '{"source":"ipwho.is","status":"ok"}\n'
      printf '{"source":"ipwho.is","status":"ok"}\n'
    }
    http_capture() { http_meta_for_body "$tmp/valid.json" "$2"; }
    collect_ipwho '203.0.113.109'
  )
  assert_single_json_object "$result" 'collector rejects parser multiple-object output with one error object'
  assert_jq "$result" '.status' 'error' 'collector rejects parser multiple-object output'

  result=$(
    parse_ipwho() { printf 'null\n'; }
    http_capture() { http_meta_for_body "$tmp/valid.json" "$2"; }
    collect_ipwho '203.0.113.109'
  )
  assert_single_json_object "$result" 'collector rejects parser scalar output with one error object'
  assert_jq "$result" '.status' 'error' 'collector rejects parser scalar output'

  result=$(
    http_capture() { http_meta_for_body "$tmp/valid.json" "$2"; }
    collect_ipwho '203.0.113.109'
  )
  assert_single_json_object "$result" 'valid collector response remains exactly one object'
  assert_jq "$result" '.status' 'ok' 'valid collector JSON object is accepted'
  rm -rf "$tmp"
}

mock_dig_a_response() {
  response_status=$1
  response_owner=$2
  shift 2
  response_owner=${response_owner%.}
  response_count=$#
  printf ';; ->>HEADER<<- opcode: QUERY, status: %s, id: 200\n' "$response_status"
  printf ';; flags: qr rd ra; QUERY: 1, ANSWER: %s, AUTHORITY: 0, ADDITIONAL: 1\n' "$response_count"
  for response_address in "$@"; do
    printf '%s. 60 IN A %s\n' "$response_owner" "$response_address"
  done
}

mock_dig_raw_answers() {
  response_status=$1
  shift
  response_count=$#
  printf ';; ->>HEADER<<- opcode: QUERY, status: %s, id: 202\n' "$response_status"
  printf ';; flags: qr rd ra; QUERY: 1, ANSWER: %s, AUTHORITY: 0, ADDITIONAL: 1\n' "$response_count"
  for response_row in "$@"; do
    printf '%s\n' "$response_row"
  done
}

mock_dnsbl_dig() {
  if [ -n "${DIG_LOG:-}" ]; then printf '%s\n' "$*" >> "$DIG_LOG"; fi
  query=''
  for dig_arg in "$@"; do query=$dig_arg; done

  case "$query" in
    2.0.0.127.*)
      zone=${query#2.0.0.127.}
      if [ "${MOCK_DNSBL_MODE:-}" = 'failures' ] && [ "$zone" = 'z.mailspike.net' ]; then
        cat "$FIXTURES/dns/dig-servfail.txt"
      else
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      fi
      return 0
      ;;
    1.0.0.127.*)
      zone=${query#1.0.0.127.}
      if [ "${MOCK_DNSBL_MODE:-}" = 'failures' ] && [ "$zone" = 'truncate.gbudb.net' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      else
        mock_dig_a_response NXDOMAIN "$query"
      fi
      return 0
      ;;
  esac

  if [ "${MOCK_DNSBL_MODE:-}" = 'failures' ]; then
    case "$query" in
      *.bl.spamcop.net) cat "$FIXTURES/dns/dig-servfail.txt"; return 0 ;;
      *.psbl.surriel.com)
        cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 201
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
EOF
        return 0
        ;;
      *.bl.blocklist.de) return 9 ;;
    esac
  fi

  case "${MOCK_DNSBL_MODE:-all_clean}:$query" in
    pbl:*.zen.spamhaus.org) mock_dig_a_response NOERROR "$query" 127.0.0.10 127.0.0.11 ;;
    spamhaus_error_252:*.zen.spamhaus.org) mock_dig_a_response NOERROR "$query" 127.255.255.252 ;;
    spamhaus_error:*.zen.spamhaus.org|spamhaus_error_254:*.zen.spamhaus.org) mock_dig_a_response NOERROR "$query" 127.255.255.254 ;;
    spamhaus_error_255:*.zen.spamhaus.org) mock_dig_a_response NOERROR "$query" 127.255.255.255 ;;
    spamhaus_correlated:*.zen.spamhaus.org) mock_dig_a_response NOERROR "$query" 127.0.0.2 127.0.0.3 127.0.0.4 ;;
    unrelated_owner:*.bl.spamcop.net) mock_dig_a_response NOERROR 'unrelated.example.test' 127.0.0.2 ;;
    contradictory_nxdomain:*.psbl.surriel.com) mock_dig_a_response NXDOMAIN "$query" 127.0.0.2 ;;
    malformed_owner:*.bl.blocklist.de) mock_dig_a_response NOERROR 'bad_owner.example.test' 127.0.0.2 ;;
    malformed_address:*.truncate.gbudb.net) mock_dig_a_response NOERROR "$query" 999.0.0.2 ;;
    unexpected_code:*.z.mailspike.net) mock_dig_a_response NOERROR "$query" 127.0.0.99 ;;
    wrong_class:*.bl.spamcop.net) mock_dig_raw_answers NOERROR "$query. 60 CH A 127.0.0.2" ;;
    wrong_type_txt:*.psbl.surriel.com) mock_dig_raw_answers NOERROR "$query. 60 IN TXT listed" ;;
    wrong_type_ptr:*.bl.blocklist.de) mock_dig_raw_answers NOERROR "$query. 60 IN PTR listed.example.test." ;;
    nonnumeric_ttl:*.truncate.gbudb.net) mock_dig_raw_answers NOERROR "$query. ttl IN A 127.0.0.2" ;;
    extra_fields:*.z.mailspike.net) mock_dig_raw_answers NOERROR "$query. 60 IN A 127.0.0.2 unexpected" ;;
    case_normalized_owner:*.bl.spamcop.net)
      uppercase_query=$(printf '%s' "$query" | tr '[:lower:]' '[:upper:]')
      mock_dig_a_response NOERROR "$uppercase_query." 127.0.0.2
      ;;
    all_listed:*) mock_dig_a_response NOERROR "$query" 127.0.0.2 ;;
    *) mock_dig_a_response NXDOMAIN "$query" ;;
  esac
}

test_dns_parsing_and_score() {
  listed=$(parse_dig_response "$FIXTURES/dns/dig-listed.txt")
  assert_jq "$listed" '.status' 'NOERROR' 'dig parser keeps NOERROR'
  assert_jq "$listed" '.answers[0]' '127.0.0.2' 'dig parser extracts A answer'
  assert_jq "$listed" '.records[0].owner' '2.0.0.127.example.test' 'dig parser normalizes A owner metadata'
  assert_jq "$listed" '.a_record_count' '1' 'dig parser preserves raw A record count'

  clean=$(parse_dig_response "$FIXTURES/dns/dig-clean.txt")
  assert_jq "$clean" '.status' 'NXDOMAIN' 'dig parser distinguishes clean NXDOMAIN'

  failed=$(parse_dig_response "$FIXTURES/dns/dig-servfail.txt")
  assert_jq "$failed" '.status' 'SERVFAIL' 'dig parser distinguishes unknown SERVFAIL'

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-dns-parse-test.XXXXXX") || return 1
  printf 'not a dig response\nmalformed IN A 999.1.2.3\n' > "$tmp/malformed.txt"
  malformed=$(parse_dig_response "$tmp/malformed.txt")
  assert_jq "$malformed" '.status' 'UNKNOWN' 'dig parser marks malformed status unknown'
  assert_jq "$malformed" '.answers | length' '0' 'dig parser rejects malformed A answers'

  mock_dig_raw_answers NOERROR 'strict.example.test. 60 CH A 127.0.0.2' > "$tmp/wrong-class.txt"
  mock_dig_raw_answers NOERROR 'strict.example.test. 60 IN TXT listed' > "$tmp/wrong-type-txt.txt"
  mock_dig_raw_answers NOERROR 'strict.example.test. 60 IN PTR listed.example.test.' > "$tmp/wrong-type-ptr.txt"
  mock_dig_raw_answers NOERROR 'strict.example.test. ttl IN A 127.0.0.2' > "$tmp/nonnumeric-ttl.txt"
  mock_dig_raw_answers NOERROR 'strict.example.test. 60 IN A 127.0.0.2 unexpected' > "$tmp/extra-fields.txt"
  for strict_dns_case in wrong-class wrong-type-txt wrong-type-ptr nonnumeric-ttl extra-fields; do
    strict_parsed=$(parse_dig_response "$tmp/$strict_dns_case.txt")
    assert_jq "$strict_parsed" '.status' 'UNKNOWN' "F-4 parser normalizes $strict_dns_case answer layout to UNKNOWN"
    assert_jq "$strict_parsed" '.answer_record_count' '1' "F-4 parser counts the observed $strict_dns_case answer row"
    strict_query=$(
      DNS_RESPONSE_FILE="$tmp/$strict_dns_case.txt"
      dig() { cat "$DNS_RESPONSE_FILE"; }
      query_dns_a 'strict.example.test'
    )
    assert_jq "$strict_query" '.status' 'UNKNOWN' "F-4 query normalizes $strict_dns_case answer layout to UNKNOWN"
    assert_jq "$strict_query" '.answers | length' '0' "F-4 query exposes no usable answer for $strict_dns_case layout"
  done

  reversed=$(reverse_ipv4 '1.2.3.4')
  if [ "$reversed" = '4.3.2.1' ]; then pass 'IPv4 reversal is exact'; else fail "IPv4 reversal is exact: got $reversed"; fi
  if reverse_ipv4 '999.2.3.4' >/dev/null 2>&1; then fail 'IPv4 reversal rejects invalid input'; else pass 'IPv4 reversal rejects invalid input'; fi

  dnsbl='[{"name":"SpamCop","operator":"SpamCop","status":"listed","weight":3,"codes":["127.0.0.2"]},{"name":"PSBL","operator":"PSBL","status":"clean","weight":2,"codes":[]},{"name":"blocklist.de","operator":"blocklist.de","status":"unknown","weight":1,"codes":[]}]'
  score=$(score_dnsbl "$dnsbl")
  assert_jq "$score" '.score' '3' 'DNSBL score counts listed only'
  assert_jq "$score" '.listed_count' '1' 'DNSBL score counts listed datasets'
  assert_jq "$score" '.unknown_count' '1' 'DNSBL score preserves unknown count'

  hosting='[{"name":"Hosting","operator":"proxycheck.io","status":"listed","weight":0,"codes":[]}]'
  score=$(score_dnsbl "$hosting")
  assert_jq "$score" '.score' '0' 'Hosting-only evidence does not add DNSBL risk'

  correlated='[{"name":"SBL","operator":"Spamhaus","status":"listed","weight":5,"codes":["127.0.0.2"]},{"name":"CSS","operator":"Spamhaus","status":"listed","weight":4,"codes":["127.0.0.3"]},{"name":"XBL","operator":"Spamhaus","status":"listed","weight":4,"codes":["127.0.0.4"]}]'
  score=$(score_dnsbl "$correlated")
  assert_jq "$score" '.score' '7' 'Spamhaus correlated score is capped at seven'
  assert_jq "$score" '.listed_count' '3' 'Spamhaus correlation preserves listed dataset count'
  assert_jq "$score" '.reasons | length' '3' 'Spamhaus correlation preserves listing reasons'

  capped='[{"name":"SBL","operator":"Spamhaus","status":"listed","weight":5},{"name":"CSS","operator":"Spamhaus","status":"listed","weight":4},{"name":"XBL","operator":"Spamhaus","status":"listed","weight":4},{"name":"GBUdb Truncate","operator":"GBUdb","status":"listed","weight":5},{"name":"Mailspike","operator":"Mailspike","status":"listed","weight":4}]'
  score=$(score_dnsbl "$capped")
  assert_jq "$score" '.score' '10' 'total DNSBL score is capped at ten'

  malformed_score=$(score_dnsbl 'not-json')
  assert_jq "$malformed_score" '.score' '0' 'malformed DNSBL score input fails closed without points'
  assert_jq "$malformed_score" '.listed_count' '0' 'malformed DNSBL score input has no false listings'

  mock_dig_raw_answers NOERROR \
    'mail.example.test. 60 IN CNAME cdn.example.test.' \
    'cdn.example.test. 60 IN A 1.2.3.4' > "$tmp/cname-a.txt"
  strict_cname=$(
    DNS_RESPONSE_FILE="$tmp/cname-a.txt"
    dig() { cat "$DNS_RESPONSE_FILE"; }
    query_dns_a 'mail.example.test'
  )
  assert_jq "$strict_cname" '.status' 'UNKNOWN' 'DNSBL A parser still rejects CNAME plus A as unknown'
  assert_jq "$strict_cname" '.answers | length' '0' 'DNSBL A parser exposes no CNAME-chain answers'
  forward_cname=$(
    DNS_RESPONSE_FILE="$tmp/cname-a.txt"
    dig() { cat "$DNS_RESPONSE_FILE"; }
    query_forward_a 'mail.example.test'
  )
  assert_jq "$forward_cname" '.status' 'NOERROR' 'forward parser accepts a CNAME chain ending in A'
  assert_jq "$forward_cname" '.answers[0]' '1.2.3.4' 'forward parser keeps the terminal A address'
  rm -rf "$tmp"
}

test_dnsbl_queries_and_classification() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-dnsbl-test.XXXXXX") || return 1
  : > "$tmp/dig.log"
  result=$(
    DIG_LOG="$tmp/dig.log"
    MOCK_DNSBL_MODE=all_clean
    dig() { mock_dnsbl_dig "$@"; }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'length' '8' 'DNSBL check returns exactly eight datasets'
  assert_jq "$result" 'map(.name) | join(",")' 'SBL,CSS,XBL,GBUdb Truncate,Mailspike,SpamCop,PSBL,blocklist.de' 'DNSBL check exposes the exact eight datasets'
  assert_jq "$result" 'map(select(.status == "clean")) | length' '8' 'healthy NXDOMAIN targets are clean'
  dig_calls=$(wc -l < "$tmp/dig.log" | tr -d ' ')
  if [ "$dig_calls" = '18' ]; then pass 'DNSBL performs twelve health and six target queries'; else fail "DNSBL performs twelve health and six target queries: got $dig_calls"; fi
  target_calls=$(grep -c '4.3.2.1\.' "$tmp/dig.log" || true)
  if [ "$target_calls" = '6' ]; then pass 'DNSBL performs exactly six target queries'; else fail "DNSBL performs exactly six target queries: got $target_calls"; fi
  bounded_calls=$(grep -Ec '\+time=[0-9]+ .*\+tries=[0-9]+ .*\+noall .*\+comments .*\+answer A ' "$tmp/dig.log" || true)
  if [ "$bounded_calls" = '18' ]; then pass 'every DNSBL query has finite dig bounds'; else fail "every DNSBL query has finite dig bounds: got $bounded_calls"; fi
  for zone in zen.spamhaus.org truncate.gbudb.net z.mailspike.net bl.spamcop.net psbl.surriel.com bl.blocklist.de; do
    assert_contains "$(cat "$tmp/dig.log")" "4.3.2.1.$zone" "DNSBL targets exact zone $zone"
  done

  result=$(
    MOCK_DNSBL_MODE=all_listed
    dig() { mock_dnsbl_dig "$@"; }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'map(select(.status == "listed")) | length' '6' 'six independent target answers map to the expected datasets'
  assert_jq "$result" 'map(select(.name == "CSS" or .name == "XBL") | .status) | join(",")' 'clean,clean' 'ZEN code 127.0.0.2 does not falsely list CSS or XBL'

  result=$(
    MOCK_DNSBL_MODE=failures
    dig() { mock_dnsbl_dig "$@"; }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'map(select(.name == "GBUdb Truncate") | .status)[0]' 'unknown' 'unhealthy negative health check is unknown'
  assert_jq "$result" 'map(select(.name == "Mailspike") | .status)[0]' 'unknown' 'SERVFAIL positive health check is unknown'
  assert_jq "$result" 'map(select(.name == "SpamCop") | .status)[0]' 'unknown' 'target SERVFAIL is unknown'
  assert_jq "$result" 'map(select(.name == "PSBL") | .status)[0]' 'unknown' 'target REFUSED is unknown'
  assert_jq "$result" 'map(select(.name == "blocklist.de") | .status)[0]' 'unknown' 'target timeout is unknown'

  for dns_mode in unrelated_owner contradictory_nxdomain malformed_owner malformed_address unexpected_code wrong_class wrong_type_txt wrong_type_ptr nonnumeric_ttl extra_fields case_normalized_owner; do
    case "$dns_mode" in
      unrelated_owner) dataset_name='SpamCop'; expected_status='unknown'; assertion_name='unrelated A owner is unknown' ;;
      contradictory_nxdomain) dataset_name='PSBL'; expected_status='unknown'; assertion_name='NXDOMAIN with an A record is unknown' ;;
      malformed_owner) dataset_name='blocklist.de'; expected_status='unknown'; assertion_name='malformed A owner is unknown' ;;
      malformed_address) dataset_name='GBUdb Truncate'; expected_status='unknown'; assertion_name='malformed A address is unknown' ;;
      unexpected_code) dataset_name='Mailspike'; expected_status='unknown'; assertion_name='unexpected DNSBL code is unknown' ;;
      wrong_class) dataset_name='SpamCop'; expected_status='unknown'; assertion_name='wrong-class A answer is unknown' ;;
      wrong_type_txt) dataset_name='PSBL'; expected_status='unknown'; assertion_name='NOERROR TXT-only answer is unknown' ;;
      wrong_type_ptr) dataset_name='blocklist.de'; expected_status='unknown'; assertion_name='NOERROR PTR-only answer is unknown' ;;
      nonnumeric_ttl) dataset_name='GBUdb Truncate'; expected_status='unknown'; assertion_name='nonnumeric A TTL is unknown' ;;
      extra_fields) dataset_name='Mailspike'; expected_status='unknown'; assertion_name='extra-field A answer is unknown' ;;
      *) dataset_name='SpamCop'; expected_status='listed'; assertion_name='case-insensitive owner with trailing dot is accepted' ;;
    esac
    result=$(
      MOCK_DNSBL_MODE="$dns_mode"
      dig() { mock_dnsbl_dig "$@"; }
      check_dnsbl '1.2.3.4'
    )
    assert_jq "$result" "map(select(.name == \"$dataset_name\") | .status)[0]" "$expected_status" "$assertion_name"
  done

  : > "$tmp/temp-failure-dig.log"
  result=$(
    DIG_LOG="$tmp/temp-failure-dig.log"
    dns_temp_file() { return 1; }
    dig() { printf 'unexpected DNS call\n' >> "$DIG_LOG"; return 9; }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'length' '8' 'DNSBL temp-file failure still returns exactly eight datasets'
  assert_jq "$result" 'map(select(.status == "unknown")) | length' '8' 'DNSBL temp-file failure marks every dataset unknown'
  assert_jq "$result" 'map(.weight) | join(",")' '5,4,4,5,4,3,2,1' 'DNSBL temp-file failure preserves configured weights'
  assert_jq "$result" 'map(select((.reason // "") | test("temp|capture"; "i"))) | length' '8' 'DNSBL temp-file failure preserves auditable reasons'
  if [ ! -s "$tmp/temp-failure-dig.log" ]; then pass 'DNSBL temp-file failure does not issue dig queries'; else fail 'DNSBL temp-file failure does not issue dig queries'; fi

  : > "$tmp/invalid-dig.log"
  result=$(
    DIG_LOG="$tmp/invalid-dig.log"
    dig() { printf 'unexpected DNS call\n' >> "$DIG_LOG"; return 9; }
    check_dnsbl '999.1.2.3'
  )
  assert_jq "$result" 'length' '8' 'invalid IPv4 still returns eight conservative DNSBL results'
  assert_jq "$result" 'map(select(.status == "unknown")) | length' '8' 'invalid IPv4 DNSBL results are all unknown'
  if [ ! -s "$tmp/invalid-dig.log" ]; then pass 'invalid IPv4 never reaches DNSBL dig'; else fail 'invalid IPv4 never reaches DNSBL dig'; fi
  rm -rf "$tmp"
}

test_spamhaus_codes_and_correlation() {
  result=$(
    MOCK_DNSBL_MODE=pbl
    dig() { mock_dnsbl_dig "$@"; }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'map(select(.operator == "Spamhaus" and .status == "clean")) | length' '3' 'Spamhaus PBL codes are ignored for reputation'
  score=$(score_dnsbl "$result")
  assert_jq "$score" '.score' '0' 'Spamhaus PBL codes add no score'

  for spamhaus_error_mode in spamhaus_error_252 spamhaus_error_254 spamhaus_error_255; do
    case "$spamhaus_error_mode" in
      spamhaus_error_252) expected_error_code='127.255.255.252' ;;
      spamhaus_error_254) expected_error_code='127.255.255.254' ;;
      *) expected_error_code='127.255.255.255' ;;
    esac
    result=$(
      MOCK_DNSBL_MODE="$spamhaus_error_mode"
      dig() { mock_dnsbl_dig "$@"; }
      check_dnsbl '1.2.3.4'
    )
    assert_jq "$result" 'map(select(.operator == "Spamhaus" and .status == "unknown")) | length' '3' "Spamhaus query-error $expected_error_code makes all ZEN datasets unknown"
    assert_jq "$result" "map(select(.operator == \"Spamhaus\" and (.codes | index(\"$expected_error_code\")))) | length" '3' "Spamhaus query-error $expected_error_code is preserved for audit"
  done

  result=$(
    MOCK_DNSBL_MODE=spamhaus_correlated
    dig() { mock_dnsbl_dig "$@"; }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'map(select(.operator == "Spamhaus" and .status == "listed")) | length' '3' 'one ZEN answer classifies SBL CSS and XBL separately'
  score=$(score_dnsbl "$result")
  assert_jq "$score" '.score' '7' 'correlated live-shaped Spamhaus results respect the seven-point cap'
  assert_jq "$score" '.listed_count' '3' 'correlated live-shaped results count all three datasets'
}

mock_ptr_dig() {
  if [ -n "${DIG_LOG:-}" ]; then printf '%s\n' "$*" >> "$DIG_LOG"; fi
  case " $* " in
    *' -x '*)
      case "${MOCK_PTR_MODE:-none}" in
        none) cat "$FIXTURES/dns/dig-clean.txt" ;;
        nxdomain_comment) cat "$FIXTURES/dns/dig-ptr-nxdomain-comment.txt" ;;
        unknown) cat "$FIXTURES/dns/dig-servfail.txt" ;;
        refused)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 300
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
EOF
          ;;
        timeout) return 9 ;;
        underscore)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 301
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR bad_name.example.test.
EOF
          ;;
        leading_hyphen)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 302
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR -bad.example.test.
EOF
          ;;
        trailing_hyphen)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 303
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR bad-.example.test.
EOF
          ;;
        overlength_label)
          long_label=$(awk 'BEGIN {for (i=0; i<64; i++) printf "a"}')
          cat <<EOF
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 304
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR $long_label.example.test.
EOF
          ;;
        overlength_name)
          long_label=$(awk 'BEGIN {for (i=0; i<63; i++) printf "a"}')
          cat <<EOF
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 305
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR $long_label.$long_label.$long_label.$long_label.
EOF
          ;;
        mixed_invalid)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 306
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR mail.example.test.
4.3.2.1.in-addr.arpa. 60 IN PTR -bad.example.test.
EOF
          ;;
        valid_missing_rdata)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 308
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR mail.example.test.
4.3.2.1.in-addr.arpa. 60 IN PTR
EOF
          ;;
        missing_rdata_valid)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 309
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR
4.3.2.1.in-addr.arpa. 60 IN PTR mail.example.test.
EOF
          ;;
        extra_rdata_field)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 310
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR mail.example.test. unexpected-field
EOF
          ;;
        malformed_answer_owner)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 311
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
bad..owner. 60 IN PTR mail.example.test.
EOF
          ;;
        malformed_answer_layout)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 312
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. IN 60 PTR mail.example.test.
EOF
          ;;
        valid_multiple)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 313
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR mail-a.example.test.
4.3.2.1.in-addr.arpa. 60 IN PTR mail-b.example.test.
4.3.2.1.in-addr.arpa. 60 IN PTR mail-a.example.test.
EOF
          ;;
        fcrdns|mismatch|forward_timeout|forward_wrong_class|forward_wrong_type_txt|forward_wrong_type_ptr|forward_nonnumeric_ttl|forward_extra_fields|fcrdns_cname)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 307
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
4.3.2.1.in-addr.arpa. 60 IN PTR mail.example.test.
EOF
          ;;
      esac
      ;;
    *)
      case "${MOCK_PTR_MODE:-}" in
        fcrdns)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 302
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
mail.example.test. 60 IN A 1.2.3.4
EOF
          ;;
        mismatch)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 303
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
mail.example.test. 60 IN A 5.6.7.8
EOF
          ;;
        forward_wrong_class) mock_dig_raw_answers NOERROR 'mail.example.test. 60 CH A 1.2.3.4' ;;
        forward_wrong_type_txt) mock_dig_raw_answers NOERROR 'mail.example.test. 60 IN TXT 1.2.3.4' ;;
        forward_wrong_type_ptr) mock_dig_raw_answers NOERROR 'mail.example.test. 60 IN PTR 1.2.3.4' ;;
        forward_nonnumeric_ttl) mock_dig_raw_answers NOERROR 'mail.example.test. ttl IN A 1.2.3.4' ;;
        forward_extra_fields) mock_dig_raw_answers NOERROR 'mail.example.test. 60 IN A 1.2.3.4 unexpected' ;;
        forward_timeout) return 9 ;;
        fcrdns_cname)
          cat <<'EOF'
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 315
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
mail.example.test. 60 IN CNAME cdn.example.test.
cdn.example.test. 60 IN A 1.2.3.4
EOF
          ;;
        valid_multiple)
          query=''
          for ptr_query_arg in "$@"; do query=$ptr_query_arg; done
          cat <<EOF
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 314
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
$query. 60 IN A 1.2.3.4
EOF
          ;;
        *) cat "$FIXTURES/dns/dig-clean.txt" ;;
      esac
      ;;
  esac
}

test_ptr_and_fcrdns() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-ptr-test.XXXXXX") || return 1

  result=$(
    MOCK_PTR_MODE=none
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'none' 'PTR NXDOMAIN is none'
  assert_jq "$result" '.forward_confirmed' 'false' 'PTR none is not forward-confirmed'

  result=$(
    MOCK_PTR_MODE=nxdomain_comment
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'none' 'PTR NXDOMAIN ignores resolver diagnostic comments'

  for ptr_mode in unknown refused timeout; do
    result=$(
      MOCK_PTR_MODE="$ptr_mode"
      dig() { mock_ptr_dig "$@"; }
      check_ptr '1.2.3.4'
    )
    assert_jq "$result" '.status' 'unknown' "PTR $ptr_mode is unknown"
  done

  for malformed_ptr_mode in underscore leading_hyphen trailing_hyphen overlength_label overlength_name; do
    result=$(
      MOCK_PTR_MODE="$malformed_ptr_mode"
      dig() { mock_ptr_dig "$@"; }
      check_ptr '1.2.3.4'
    )
    assert_jq "$result" '.status' 'unknown' "malformed PTR $malformed_ptr_mode makes the whole result unknown"
  done

  : > "$tmp/mixed-invalid.log"
  result=$(
    DIG_LOG="$tmp/mixed-invalid.log"
    MOCK_PTR_MODE=mixed_invalid
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'unknown' 'mixed valid and malformed PTR records make the whole result unknown'
  mixed_calls=$(wc -l < "$tmp/mixed-invalid.log" | tr -d ' ')
  if [ "$mixed_calls" = '1' ]; then pass 'mixed malformed PTR response issues no forward A query'; else fail "mixed malformed PTR response issues no forward A query: got $mixed_calls dig calls"; fi

  for malformed_record_mode in valid_missing_rdata missing_rdata_valid extra_rdata_field malformed_answer_owner malformed_answer_layout; do
    malformed_record_log="$tmp/$malformed_record_mode.log"
    : > "$malformed_record_log"
    result=$(
      DIG_LOG="$malformed_record_log"
      MOCK_PTR_MODE="$malformed_record_mode"
      dig() { mock_ptr_dig "$@"; }
      check_ptr '1.2.3.4'
    )
    assert_jq "$result" '.status' 'unknown' "malformed PTR record $malformed_record_mode makes the whole result unknown"
    malformed_record_calls=$(wc -l < "$malformed_record_log" | tr -d ' ')
    if [ "$malformed_record_calls" = '1' ]; then
      pass "malformed PTR record $malformed_record_mode issues only the reverse dig query"
    else
      fail "malformed PTR record $malformed_record_mode issues only the reverse dig query: got $malformed_record_calls dig calls"
    fi
  done

  : > "$tmp/valid-multiple.log"
  result=$(
    DIG_LOG="$tmp/valid-multiple.log"
    MOCK_PTR_MODE=valid_multiple
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'ok' 'multiple structurally valid PTR records remain accepted'
  assert_jq "$result" '.hostnames | join(",")' 'mail-a.example.test,mail-b.example.test' 'multiple PTR records are deduplicated in first-seen order'
  assert_jq "$result" '.forward_confirmed' 'true' 'deduplicated multiple PTR records still support FCrDNS'
  multiple_calls=$(wc -l < "$tmp/valid-multiple.log" | tr -d ' ')
  if [ "$multiple_calls" = '3' ]; then pass 'deduplicated multiple PTR records issue one forward query per unique hostname'; else fail "deduplicated multiple PTR records issue one forward query per unique hostname: got $multiple_calls dig calls"; fi

  : > "$tmp/dig.log"
  result=$(
    DIG_LOG="$tmp/dig.log"
    MOCK_PTR_MODE=fcrdns
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'ok' 'PTR answer is reported present'
  assert_jq "$result" '.hostnames[0]' 'mail.example.test' 'PTR hostname is normalized'
  assert_jq "$result" '.forward_confirmed' 'true' 'FCrDNS confirms an A record returning to the original IP'
  ptr_bounded=$(grep -Ec '\+time=[0-9]+ .*\+tries=[0-9]+' "$tmp/dig.log" || true)
  if [ "$ptr_bounded" = '2' ]; then pass 'PTR and forward-confirmation queries have finite dig bounds'; else fail "PTR and forward-confirmation queries have finite dig bounds: got $ptr_bounded"; fi

  result=$(
    MOCK_PTR_MODE=fcrdns_cname
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'ok' 'PTR with a CNAME forward chain remains present'
  assert_jq "$result" '.forward_confirmed' 'true' 'FCrDNS follows CNAME to a matching terminal A record'
  assert_jq "$result" '.forward_status' 'confirmed' 'CNAME-chain FCrDNS is reported as confirmed'

  result=$(
    MOCK_PTR_MODE=mismatch
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.forward_confirmed' 'false' 'mismatched forward A record fails FCrDNS'

  result=$(
    MOCK_PTR_MODE=forward_timeout
    dig() { mock_ptr_dig "$@"; }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'ok' 'forward timeout does not erase an existing PTR'
  assert_jq "$result" '.forward_confirmed' 'false' 'forward timeout is not falsely confirmed'

  for strict_forward_mode in forward_wrong_class forward_wrong_type_txt forward_wrong_type_ptr forward_nonnumeric_ttl forward_extra_fields; do
    result=$(
      MOCK_PTR_MODE="$strict_forward_mode"
      dig() { mock_ptr_dig "$@"; }
      check_ptr '1.2.3.4'
    )
    assert_jq "$result" '.status' 'ok' "F-4 $strict_forward_mode does not erase a valid PTR"
    assert_jq "$result" '.forward_confirmed' 'false' "F-4 $strict_forward_mode cannot falsely confirm FCrDNS"
    assert_jq "$result" '.forward_status' 'unknown' "F-4 $strict_forward_mode keeps forward status unknown"
  done

  : > "$tmp/invalid-dig.log"
  result=$(
    DIG_LOG="$tmp/invalid-dig.log"
    dig() { printf 'unexpected PTR DNS call\n' >> "$DIG_LOG"; return 9; }
    check_ptr '300.1.2.3'
  )
  assert_jq "$result" '.status' 'error' 'invalid IPv4 PTR input is an error'
  if [ ! -s "$tmp/invalid-dig.log" ]; then pass 'invalid IPv4 never reaches PTR dig'; else fail 'invalid IPv4 never reaches PTR dig'; fi
  rm -rf "$tmp"
}

test_smtp_transcript_and_probe() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-smtp-test.XXXXXX") || return 1
  cat > "$tmp/available.txt" <<'EOF'
220 localhost Python SMTP 1.4.2
250-localhost
250-SIZE 33554432
250 HELP
221 Bye
EOF
  smtp=$(classify_smtp_transcript "$tmp/available.txt" 0)
  assert_jq "$smtp" '.status' 'available' 'SMTP 220/250/221 is available'

  cat > "$tmp/reordered.txt" <<'EOF'
250 HELP
220 ready
221 bye
EOF
  smtp=$(classify_smtp_transcript "$tmp/reordered.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'reordered SMTP replies are rejected'

  cat > "$tmp/continuation-only.txt" <<'EOF'
220 ready
250-test
250-SIZE 1000
221 bye
EOF
  smtp=$(classify_smtp_transcript "$tmp/continuation-only.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'continuation-only EHLO response is rejected'

  cat > "$tmp/banner-continuation-only.txt" <<'EOF'
220-test banner
250 HELP
221 bye
EOF
  smtp=$(classify_smtp_transcript "$tmp/banner-continuation-only.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'continuation-only banner is rejected'

  cat > "$tmp/malformed-banner.txt" <<'EOF'
220garbage
250 HELP
221 bye
EOF
  smtp=$(classify_smtp_transcript "$tmp/malformed-banner.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'malformed SMTP 220 reply is rejected'

  cat > "$tmp/malformed-quit.txt" <<'EOF'
220 ready
250 HELP
221garbage
EOF
  smtp=$(classify_smtp_transcript "$tmp/malformed-quit.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'malformed SMTP 221 reply is rejected'

  cat > "$tmp/missing-final.txt" <<'EOF'
220 ready
250-test
250 HELP
EOF
  smtp=$(classify_smtp_transcript "$tmp/missing-final.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'missing final QUIT reply is rejected'

  cat > "$tmp/unrelated-line.txt" <<'EOF'
220 ready
hello there
250 HELP
221 bye
EOF
  smtp=$(classify_smtp_transcript "$tmp/unrelated-line.txt" 0)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'unrelated SMTP transcript lines are rejected'

  cat > "$tmp/421-multiline.txt" <<'EOF'
421-temporary problem
421 service unavailable
EOF
  smtp=$(classify_smtp_transcript "$tmp/421-multiline.txt" 72)
  assert_jq "$smtp" '.status' 'remote_rejected' 'complete multiline SMTP 421 remains remote_rejected'

  printf '220 ready\n421 temporary rejection\n' > "$tmp/421.txt"
  smtp=$(classify_smtp_transcript "$tmp/421.txt" 72)
  assert_jq "$smtp" '.status' 'remote_rejected' 'SMTP 421 is remote_rejected'

  printf '554 service unavailable\n' > "$tmp/554.txt"
  smtp=$(classify_smtp_transcript "$tmp/554.txt" 72)
  assert_jq "$smtp" '.status' 'remote_rejected' 'SMTP 554 is remote_rejected'

  : > "$tmp/empty.txt"
  smtp=$(classify_smtp_transcript "$tmp/empty.txt" 124)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'SMTP timeout without banner is blocked_or_unreachable'
  smtp=$(classify_smtp_transcript "$tmp/missing.txt" bogus)
  assert_jq "$smtp" '.status' 'blocked_or_unreachable' 'malformed SMTP classifier input is conservative'

  result=$(
    smtp_optional_support_available() { return 0; }
    run_smtp25_handshake() {
      cat > "$1" <<'EOF'
220 ready
250-test
250 HELP
221 bye
EOF
      : > "$2"
      return 0
    }
    check_smtp25
  )
  assert_jq "$result" '.status' 'available' 'mocked safe SMTP handshake reports available'

  result=$(
    smtp_optional_support_available() { return 0; }
    run_smtp25_handshake() { printf '554 rejected\n' > "$1"; : > "$2"; return 72; }
    check_smtp25
  )
  assert_jq "$result" '.status' 'remote_rejected' 'mocked SMTP rejection reports remote_rejected'

  result=$(
    smtp_optional_support_available() { return 0; }
    run_smtp25_handshake() { : > "$1"; : > "$2"; return 124; }
    check_smtp25
  )
  assert_jq "$result" '.status' 'blocked_or_unreachable' 'mocked SMTP timeout reports blocked_or_unreachable'

  : > "$tmp/support-marker"
  rm -f "$tmp/support-marker"
  result=$(
    SMTP_MARKER="$tmp/support-marker"
    smtp_optional_support_available() { return 1; }
    run_smtp25_handshake() { : > "$SMTP_MARKER"; return 1; }
    check_smtp25
  )
  assert_jq "$result" '.status' 'untested' 'missing optional SMTP support reports untested'
  if [ ! -e "$tmp/support-marker" ]; then pass 'untested SMTP does not attempt a connection'; else fail 'untested SMTP does not attempt a connection'; fi

  result=$(
    smtp_optional_support_available() { return 0; }
    run_smtp25_handshake() {
      : > "$1"
      printf 'bash: /dev/tcp/smtp.freesmtpservers.com/25: No such file or directory\n' > "$2"
      return 1
    }
    check_smtp25
  )
  assert_jq "$result" '.status' 'untested' 'missing Bash dev-tcp support reports untested'

  handshake_source=$(awk '/^run_smtp25_handshake\(\)/,/^}/' "$SCRIPT")
  assert_contains "$handshake_source" '/dev/tcp/smtp.freesmtpservers.com/25' 'SMTP probe has exactly the approved test destination'
  assert_contains "$handshake_source" 'EHLO ip-quality-check.invalid' 'SMTP probe emits only the approved EHLO identity'
  assert_contains "$handshake_source" '220\ *' 'SMTP probe requires a syntactically complete 220 banner'
  assert_contains "$handshake_source" 'QUIT' 'SMTP probe emits QUIT'
  assert_contains "$handshake_source" '221\ *' 'SMTP probe requires a syntactically complete 221 reply'
  if printf '%s\n' "$handshake_source" | grep -Eiq 'MAIL[[:space:]]+FROM|RCPT[[:space:]]+TO|(^|[^A-Z])DATA([^A-Z]|$)|VRFY|EXPN'; then
    fail 'SMTP handshake source cannot emit a forbidden SMTP command'
  else
    pass 'SMTP handshake source cannot emit a forbidden SMTP command'
  fi
  rm -rf "$tmp"
}

test_service_classifiers() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-service-classifier-test.XXXXXX") || return 1
  : > "$tmp/empty.html"

  result=$(classify_service_response netflix 0 200 'https://www.netflix.com/title/80018499' "$FIXTURES/http/normal.headers" "$FIXTURES/http/netflix-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'Netflix markers produce normal flow'

  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE' "$FIXTURES/http/normal.headers" "$FIXTURES/http/youtube-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'YouTube OK playability produces normal flow'

  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$FIXTURES/http/chatgpt-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'explicit ChatGPT country text beats bare 403'

  result=$(classify_service_response gemini 0 429 'https://www.google.com/sorry/index' "$FIXTURES/http/normal.headers" "$FIXTURES/http/gemini-challenge.html")
  assert_jq "$result" '.status' 'risk_blocked' 'Google unusual traffic is risk block'

  result=$(classify_service_response grok 0 200 'https://grok.com/chat' "$FIXTURES/http/normal.headers" "$FIXTURES/http/grok-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'Grok prompt produces normal flow'

  result=$(classify_service_response claude 0 200 'https://claude.ai/login' "$FIXTURES/http/normal.headers" "$FIXTURES/http/claude-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'Claude login flow is normal anonymous flow'

  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/' "$FIXTURES/http/challenge.headers" "$FIXTURES/http/chatgpt-region.html")
  assert_jq "$result" '.status' 'risk_blocked' 'authoritative challenge header has highest priority'

  printf '<h1>Unlimited movies, TV shows, and more</h1>\n' > "$tmp/netflix-home.html"
  result=$(classify_service_response netflix 0 200 'https://www.netflix.com/' "$FIXTURES/http/normal.headers" "$tmp/netflix-home.html")
  assert_jq "$result" '.status' 'normal_flow' 'Netflix homepage marker produces normal flow'

  printf '<title>ChatGPT</title><main>Ready when you are</main><a>Log in</a>\n' > "$tmp/chatgpt-normal.html"
  result=$(classify_service_response chatgpt 0 200 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'ChatGPT branding plus anonymous flow marker is normal'

  printf '<title>Gemini</title><main>Ask Gemini</main><a>Sign in</a>\n' > "$tmp/gemini-normal.html"
  result=$(classify_service_response gemini 0 200 'https://gemini.google.com/app?hl=en' "$FIXTURES/http/normal.headers" "$tmp/gemini-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'Gemini branding plus app flow marker is normal'

  printf '<h1>Sorry Netflix is not available in your region</h1>\n' > "$tmp/netflix-region.html"
  result=$(classify_service_response netflix 0 403 'https://www.netflix.com/' "$FIXTURES/http/normal.headers" "$tmp/netflix-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'Netflix full regional statement is regional'

  printf '<script>var x={"playabilityStatus":{"status":"ERROR","reason":"This video is not available in your country"},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-region.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'YouTube playability country reason is regional'

  printf "<h1>Gemini isn't currently supported in your country</h1><p>Stay tuned</p>\n" > "$tmp/gemini-region.html"
  result=$(classify_service_response gemini 0 403 'https://gemini.google.com/app?hl=en' "$FIXTURES/http/normal.headers" "$tmp/gemini-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'Gemini full country message is regional'

  printf '<title>Grok</title><h1>Grok is not available in your country</h1>\n' > "$tmp/grok-region.html"
  result=$(classify_service_response grok 0 451 'https://grok.com/chat' "$FIXTURES/http/normal.headers" "$tmp/grok-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'Grok explicit country-scoped statement is regional'

  printf '<h1>App unavailable</h1><p>Claude is only available in certain regions</p>\n' > "$tmp/claude-region.html"
  result=$(classify_service_response claude 0 403 'https://claude.ai/' "$FIXTURES/http/normal.headers" "$tmp/claude-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'Claude complete region statement is regional'

  rm -rf "$tmp"
}

test_service_classifier_edges() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-service-edge-test.XXXXXX") || return 1
  : > "$tmp/empty.html"

  result=$(classify_service_response netflix 0 200 'https://www.netflix.com/' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'reachable_only' 'bare HTTP 200 is only reachable'
  assert_jq "$result" 'keys | sort | join(",")' 'final_url,http_code,reason,service,status' 'classifier output has the fixed five keys'
  assert_single_json_object "$result" 'classifier emits exactly one JSON object'

  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'reachable_only' 'bare HTTP 403 is not regional'
  assert_jq "$result" '.reason' '403 without explicit regional or challenge signal' 'bare 403 has a bounded non-sensitive reason'

  result=$(classify_service_response grok 0 503 'https://grok.com/chat' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'remaining HTTP 5xx is failed'

  result=$(classify_service_response netflix 0 503 'https://www.netflix.com/title/80018499' "$FIXTURES/http/normal.headers" "$FIXTURES/http/netflix-normal.html")
  assert_jq "$result" '.status' 'failed' 'HTTP 503 cannot be misclassified as normal flow despite brand markers'

  result=$(classify_service_response netflix 28 200 'https://www.netflix.com/title/80018499' "$FIXTURES/http/normal.headers" "$FIXTURES/http/netflix-normal.html")
  assert_jq "$result" '.status' 'failed' 'nonzero curl status fails instead of claiming normal flow'

  result=$(classify_service_response chatgpt 28 403 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$FIXTURES/http/chatgpt-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'curl failure with a usable regional response preserves evidence'

  result=$(classify_service_response chatgpt 28 000 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'curl failure without valid HTTP response is failed'

  result=$(classify_service_response chatgpt 0 200 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/missing-body.html")
  assert_jq "$result" '.status' 'failed' 'missing body file fails conservatively'

  result=$(classify_service_response chatgpt 0 200 'https://chatgpt.com/' "$tmp/missing.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'missing headers file fails conservatively'

  result=$(classify_service_response)
  assert_single_json_object "$result" 'missing classifier inputs still emit one object'
  assert_jq "$result" '.service' 'unknown' 'missing service input is normalized conservatively'
  assert_jq "$result" '.status' 'failed' 'missing classifier inputs fail'

  result=$(classify_service_response chatgpt bogus 200 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'malformed curl status fails conservatively'
  result=$(classify_service_response chatgpt 0 2xx 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'malformed HTTP code fails conservatively'
  result=$(classify_service_response chatgpt 0 200 'not-a-url' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'malformed final URL fails conservatively'
  result=$(classify_service_response unsupported 0 200 'https://example.test/' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'unsupported service fails conservatively'

  printf '<title>Grok</title><p>This service is unavailable. Please try later.</p>\n' > "$tmp/generic-unavailable.html"
  for generic_service in netflix youtube chatgpt gemini grok claude; do
    case "$generic_service" in
      netflix) generic_url='https://www.netflix.com/' ;;
      youtube) generic_url='https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' ;;
      chatgpt) generic_url='https://chatgpt.com/' ;;
      gemini) generic_url='https://gemini.google.com/app?hl=en' ;;
      grok) generic_url='https://grok.com/chat' ;;
      *) generic_url='https://claude.ai/' ;;
    esac
    result=$(classify_service_response "$generic_service" 0 451 "$generic_url" "$FIXTURES/http/normal.headers" "$tmp/generic-unavailable.html")
    assert_jq "$result" '.status' 'reachable_only' "generic unavailable text is not regional for $generic_service"
  done

  printf '<title>Watch Test Patterns | Netflix</title>\n' > "$tmp/netflix-partial.html"
  result=$(classify_service_response netflix 0 200 'https://www.netflix.com/title/80018499' "$FIXTURES/http/normal.headers" "$tmp/netflix-partial.html")
  assert_jq "$result" '.status' 'reachable_only' 'Netflix Test Patterns marker combination must be complete'

  printf '<script>var x={"status":"OK","videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-partial.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-partial.html")
  assert_jq "$result" '.status' 'reachable_only' 'YouTube normal markers require playabilityStatus'

  printf '<a>Log in</a>\n' > "$tmp/chatgpt-partial.html"
  result=$(classify_service_response chatgpt 0 200 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-partial.html")
  assert_jq "$result" '.status' 'reachable_only' 'ChatGPT generic login text without branding is not normal'

  printf '<title>Gemini</title>\n' > "$tmp/gemini-partial.html"
  result=$(classify_service_response gemini 0 200 'https://gemini.google.com/app?hl=en' "$FIXTURES/http/normal.headers" "$tmp/gemini-partial.html")
  assert_jq "$result" '.status' 'reachable_only' 'Gemini branding alone is not normal'

  printf '<p>About Grok later</p>\n' > "$tmp/grok-partial.html"
  result=$(classify_service_response grok 0 200 'https://grok.com/chat' "$FIXTURES/http/normal.headers" "$tmp/grok-partial.html")
  assert_jq "$result" '.status' 'reachable_only' 'Grok word without a title or login marker is not normal'

  printf '<title>Claude</title>\n' > "$tmp/claude-partial.html"
  result=$(classify_service_response claude 0 200 'https://claude.ai/' "$FIXTURES/http/normal.headers" "$tmp/claude-partial.html")
  assert_jq "$result" '.status' 'reachable_only' 'Claude branding without a login or Continue flow is not normal'

  for consent_url in 'https://consent.youtube.com/m' 'https://consent.google.com/m'; do
    result=$(classify_service_response youtube 0 200 "$consent_url" "$FIXTURES/http/normal.headers" "$FIXTURES/http/youtube-normal.html")
    assert_jq "$result" '.status' 'reachable_only' "YouTube consent redirect remains reachable only: $consent_url"
  done

  printf '<title>Gemini</title><main>Ask Gemini</main><a>Sign in</a>\n' > "$tmp/gemini-normal.html"
  for account_url in 'https://accounts.google.com/v3/signin' 'https://consent.google.com/m'; do
    result=$(classify_service_response gemini 0 200 "$account_url" "$FIXTURES/http/normal.headers" "$tmp/gemini-normal.html")
    assert_jq "$result" '.status' 'reachable_only' "Gemini account or consent redirect remains reachable only: $account_url"
  done

  printf '<html><title>Just a moment...</title><body>/cdn-cgi/challenge-platform/ unsupported_country</body></html>\n' > "$tmp/body-challenge-region.html"
  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/body-challenge-region.html")
  assert_jq "$result" '.status' 'risk_blocked' 'body challenge outranks regional text'

  printf '<p>Enable JavaScript and cookies to continue</p>\n' > "$tmp/javascript-challenge.html"
  result=$(classify_service_response claude 0 403 'https://claude.ai/' "$FIXTURES/http/normal.headers" "$tmp/javascript-challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'JavaScript-and-cookies text alone is not an authoritative challenge'

  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1?ray=SECRET_URL_TOKEN' "$FIXTURES/http/normal.headers" "$FIXTURES/http/chatgpt-region.html")
  assert_jq "$result" '.status' 'risk_blocked' 'Cloudflare challenge-platform URL outranks region text'
  assert_not_contains "$result" 'SECRET_URL_TOKEN' 'challenge URL token is not emitted'

  result=$(classify_service_response gemini 0 429 'https://www.google.com/sorry/index' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'reachable_only' 'Google sorry URL without unusual-traffic text is not enough alone'

  cat > "$tmp/secret.headers" <<'EOF'
HTTP/2 403
content-type: text/html
set-cookie: SECRET_COOKIE_VALUE
x-challenge-token: SECRET_HEADER_TOKEN
EOF
  printf '<p>SECRET_BODY_TOKEN</p>\n' > "$tmp/secret-body.html"
  result=$(classify_service_response grok 0 403 'https://grok.com/chat' "$tmp/secret.headers" "$tmp/secret-body.html")
  assert_jq "$result" 'keys | sort | join(",")' 'final_url,http_code,reason,service,status' 'sensitive response still returns fixed output keys'
  assert_not_contains "$result" 'SECRET_COOKIE_VALUE' 'Set-Cookie value is not emitted'
  assert_not_contains "$result" 'SECRET_HEADER_TOKEN' 'challenge token header is not emitted'
  assert_not_contains "$result" 'SECRET_BODY_TOKEN' 'response body is not emitted'
  assert_not_contains "$result" "$tmp" 'response file paths are not emitted'

  rm -rf "$tmp"
}

test_service_fix_round_one_regressions() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-service-fix-round-one-test.XXXXXX") || return 1
  : > "$tmp/empty.html"
  printf '<title>ChatGPT</title><main>Ready when you are</main><a>Log in</a>\n' > "$tmp/chatgpt-normal.html"
  printf '<title>Gemini</title><main>Ask Gemini</main><a>Sign in</a>\n' > "$tmp/gemini-normal.html"
  printf '<h1>Sorry Netflix is not available in your region</h1>\n' > "$tmp/netflix-region.html"
  printf '<script>var x={"playabilityStatus":{"status":"ERROR","reason":"This video is not available in your country"},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-region.html"
  printf '<h1>OpenAI services are not available in your country</h1><code>unsupported_country</code>\n' > "$tmp/chatgpt-region.html"
  printf "<h1>Gemini isn't currently supported in your country</h1><p>Stay tuned</p>\n" > "$tmp/gemini-region.html"
  printf '<title>Grok</title><h1>Grok is not available in your country</h1>\n' > "$tmp/grok-region.html"
  printf '<h1>App unavailable</h1><p>Claude is only available in certain regions</p>\n' > "$tmp/claude-region.html"

  result=$(classify_service_response chatgpt 0 200 'https://chatgpt.com/callback?state=SECRET_STATE&code=SECRET_CODE#SECRET_FRAGMENT' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'ordinary marked result remains normal after URL redaction'
  assert_jq "$result" '.final_url' 'https://chatgpt.com/callback' 'ordinary result strips the complete query and fragment'
  assert_not_contains "$result" 'SECRET_STATE' 'ordinary result does not emit OAuth state'
  assert_not_contains "$result" 'SECRET_CODE' 'ordinary result does not emit authorization code'
  assert_not_contains "$result" 'SECRET_FRAGMENT' 'ordinary result does not emit fragments'

  result=$(classify_service_response grok 0 503 'https://grok.com/error?token=SECRET_TOKEN#SECRET_FAILED_FRAGMENT' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'failed HTTP result remains failed after URL redaction'
  assert_jq "$result" '.final_url' 'https://grok.com/error' 'failed result strips query and fragment'
  assert_not_contains "$result" 'SECRET_TOKEN' 'failed result does not emit token query values'
  assert_not_contains "$result" 'SECRET_FAILED_FRAGMENT' 'failed result does not emit fragments'

  result=$(classify_service_response gemini 0 200 'https://accounts.google.com?state=SECRET_ACCOUNT_STATE#SECRET_ACCOUNT_FRAGMENT' "$FIXTURES/http/normal.headers" "$tmp/gemini-normal.html")
  assert_jq "$result" '.status' 'reachable_only' 'query-only Google account destination is reachable only'
  assert_jq "$result" '.final_url' 'https://accounts.google.com' 'query-only Google account URL is fully redacted'

  result=$(classify_service_response youtube 0 200 'https://consent.youtube.com?continue=SECRET_CONTINUE#SECRET_CONSENT_FRAGMENT' "$FIXTURES/http/normal.headers" "$FIXTURES/http/youtube-normal.html")
  assert_jq "$result" '.status' 'reachable_only' 'query-only YouTube consent destination is reachable only'
  assert_jq "$result" '.final_url' 'https://consent.youtube.com' 'query-only YouTube consent URL is fully redacted'

  result=$(classify_service_response chatgpt 0 200 'https://user:SECRET_PASSWORD@chatgpt.com/login?state=SECRET_USERINFO_STATE#SECRET_USERINFO_FRAGMENT' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'service-owned URL with userinfo is classified from its actual host'
  assert_jq "$result" '.final_url' 'https://chatgpt.com/login' 'emitted final URL strips userinfo, query, and fragment'
  assert_not_contains "$result" 'SECRET_PASSWORD' 'emitted final URL does not contain password userinfo'

  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1/SECRET_PATH_TOKEN?ray=SECRET_RAY#SECRET_CHALLENGE_FRAGMENT' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-region.html")
  assert_jq "$result" '.status' 'risk_blocked' 'challenge-like token path still has highest priority'
  assert_jq "$result" '.final_url' 'https://chatgpt.com/cdn-cgi/challenge-platform/' 'challenge-like token path is reduced to a safe canonical path'
  assert_not_contains "$result" 'SECRET_PATH_TOKEN' 'challenge path token is not emitted'
  assert_not_contains "$result" 'SECRET_RAY' 'challenge query token is not emitted'

  result=$(classify_service_response chatgpt 0 200 'not-a-url?state=SECRET_INVALID_STATE' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'failed' 'invalid final URL remains failed'
  assert_jq "$result" '.final_url' '' 'invalid final URL uses the canonical safe failed URL form'
  assert_not_contains "$result" 'SECRET_INVALID_STATE' 'invalid failed URL does not echo arbitrary input'

  result=$(classify_service_response youtube 0 200 'https://consent.google.com?continue=SECRET_CONSENT_REGION' "$FIXTURES/http/normal.headers" "$tmp/youtube-region.html")
  assert_jq "$result" '.status' 'reachable_only' 'YouTube consent destination outranks service regional markers'
  result=$(classify_service_response gemini 0 403 'https://accounts.google.com?continue=SECRET_ACCOUNT_REGION' "$FIXTURES/http/normal.headers" "$tmp/gemini-region.html")
  assert_jq "$result" '.status' 'reachable_only' 'Gemini account destination outranks service regional markers'

  for foreign_service in netflix youtube chatgpt gemini grok claude; do
    case "$foreign_service" in
      netflix)
        trusted_host='netflix.com'
        normal_body="$FIXTURES/http/netflix-normal.html"
        region_body="$tmp/netflix-region.html"
        ;;
      youtube)
        trusted_host='youtube.com'
        normal_body="$FIXTURES/http/youtube-normal.html"
        region_body="$tmp/youtube-region.html"
        ;;
      chatgpt)
        trusted_host='chatgpt.com'
        normal_body="$tmp/chatgpt-normal.html"
        region_body="$tmp/chatgpt-region.html"
        ;;
      gemini)
        trusted_host='gemini.google.com'
        normal_body="$tmp/gemini-normal.html"
        region_body="$tmp/gemini-region.html"
        ;;
      grok)
        trusted_host='grok.com'
        normal_body="$FIXTURES/http/grok-normal.html"
        region_body="$tmp/grok-region.html"
        ;;
      *)
        trusted_host='claude.ai'
        normal_body="$FIXTURES/http/claude-normal.html"
        region_body="$tmp/claude-region.html"
        ;;
    esac
    result=$(classify_service_response "$foreign_service" 0 200 "https://$trusted_host.evil.example/login?state=SECRET_FOREIGN_NORMAL" "$FIXTURES/http/normal.headers" "$normal_body")
    assert_jq "$result" '.status' 'reachable_only' "foreign prefix-trick origin cannot assert normal flow for $foreign_service"
    result=$(classify_service_response "$foreign_service" 0 451 "https://evil$trusted_host/blocked?token=SECRET_FOREIGN_REGION" "$FIXTURES/http/normal.headers" "$region_body")
    assert_jq "$result" '.status' 'reachable_only' "foreign suffix-trick origin cannot assert regional block for $foreign_service"
  done

  result=$(classify_service_response netflix 0 403 'https://foreign.example/cdn-cgi/challenge-platform/h/g/SECRET_FOREIGN_CHALLENGE?ray=SECRET_FOREIGN_RAY' "$FIXTURES/http/normal.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'reachable_only' 'foreign challenge destination cannot assert a risk block'
  assert_jq "$result" '.final_url' 'https://foreign.example/cdn-cgi/challenge-platform/' 'foreign challenge destination is emitted in canonical non-sensitive form'

  printf '<script>var x={"playabilityStatus":{"status":"ERROR","reason":"Playback failed"},"diagnostic":{"status":"OK"},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-error-unrelated-ok.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-error-unrelated-ok.html")
  assert_jq "$result" '.status' 'reachable_only' 'unrelated OK status cannot override YouTube playability ERROR'

  printf '<script>var x={"playabilityStatus":{"status":"OK"},"diagnostic":{"reason":"This video is not available in your country"},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-ok-unrelated-region.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-ok-unrelated-region.html")
  assert_jq "$result" '.status' 'normal_flow' 'unrelated country message cannot override YouTube playability OK'

  printf '<script>var x={"playabilityStatus":{"status":"OK","broken":},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-malformed-ok.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-malformed-ok.html")
  assert_jq "$result" '.status' 'reachable_only' 'malformed YouTube playability object cannot assert normal flow'

  printf '<script>var x={"playabilityStatus":{"status":"ERROR","reason":"This video is not available in your country","broken":},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-malformed-region.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-malformed-region.html")
  assert_jq "$result" '.status' 'reachable_only' 'malformed YouTube playability object cannot assert regional block'

  printf '<script>var a={"playabilityStatus":{"status":"OK"},"videoId":"M7lc1UVf-VE"};</script><script>var b={"playabilityStatus":{"status":"ERROR","reason":"This video is not available in your country"}};</script>\n' > "$tmp/youtube-multi-first-ok.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-multi-first-ok.html")
  assert_jq "$result" '.status' 'normal_flow' 'first valid YouTube playability object wins when later objects disagree'

  printf '<script>var a={"playabilityStatus":{"status":"ERROR","reason":"This video is not available in your country"}};</script><script>var b={"playabilityStatus":{"status":"OK"},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-multi-first-region.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-multi-first-region.html")
  assert_jq "$result" '.status' 'region_blocked' 'first valid YouTube playability object can still assert a regional block'

  printf '<script>var a={"playabilityStatus":{"status":"OK","broken":}};</script><script>var b={"playabilityStatus":{"status":"OK"},"videoId":"M7lc1UVf-VE"};</script>\n' > "$tmp/youtube-multi-skip-malformed.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-multi-skip-malformed.html")
  assert_jq "$result" '.status' 'normal_flow' 'malformed YouTube playability objects are skipped in favor of the first valid object'

  printf '<script>var x={"playabilityStatus":{"status":"OK"}};</script>\n' > "$tmp/youtube-ok-only.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-ok-only.html")
  assert_jq "$result" '.status' 'normal_flow' 'YouTube playability OK is enough without the sample-video title'

  printf '<script>var x={"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you are not a bot"}};</script>\n' > "$tmp/youtube-bot.html"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' "$FIXTURES/http/normal.headers" "$tmp/youtube-bot.html")
  assert_jq "$result" '.status' 'reachable_only' 'YouTube bot sign-in check is reachable-only so oembed can still prove availability'
  assert_jq "$result" '.reason' 'YouTube requires sign-in to confirm this is not a bot' 'YouTube bot check has a specific reason'

  printf '{"title":"YouTube Developers Live: Embedded Web Player Customization","author_name":"Google Developers","thumbnail_url":"https://i.ytimg.com/vi/M7lc1UVf-VE/hqdefault.jpg"}\n' > "$tmp/youtube-oembed.json"
  result=$(classify_service_response youtube 0 200 'https://www.youtube.com/oembed' "$FIXTURES/http/normal.headers" "$tmp/youtube-oembed.json")
  assert_jq "$result" '.status' 'normal_flow' 'YouTube oembed JSON with a title is normal anonymous metadata'

  printf '<title>Grok</title><script src="/cdn-cgi/challenge-platform/h/g/orchestrate.js"></script><meta property="og:title" content="Grok">\n' > "$tmp/grok-cdn-script.html"
  result=$(classify_service_response grok 0 200 'https://grok.com/chat' "$FIXTURES/http/normal.headers" "$tmp/grok-cdn-script.html")
  assert_jq "$result" '.status' 'normal_flow' 'Grok page with a leftover Cloudflare script is not treated as a challenge'

  rm -rf "$tmp"
}

test_final_review_f3_challenge_origin_and_headers() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-final-f3-test.XXXXXX") || return 1
  : > "$tmp/empty.html"
  printf '<title>ChatGPT</title><main>Ready when you are</main><a>Log in</a>\n' > "$tmp/chatgpt-normal.html"
  printf '<h1>OpenAI services are not available in your country</h1><code>unsupported_country</code>\n' > "$tmp/chatgpt-region.html"
  printf '<title>Just a moment...</title><p>/cdn-cgi/challenge-platform/ Enable JavaScript and cookies</p>\n' > "$tmp/challenge.html"

  cat > "$tmp/earlier-challenge.headers" <<'EOF'
HTTP/2 302
location: https://chatgpt.com/
cf-mitigated: challenge

HTTP/2 200
content-type: text/html
server: fixture

EOF
  result=$(classify_service_response chatgpt 0 200 'https://chatgpt.com/' "$tmp/earlier-challenge.headers" "$tmp/chatgpt-normal.html")
  assert_jq "$result" '.status' 'normal_flow' 'F-3 earlier redirect cf-mitigated header cannot taint a normal final response'

  cat > "$tmp/final-challenge.headers" <<'EOF'
HTTP/2 302
location: https://chatgpt.com/
content-type: text/html

HTTP/2 403
content-type: text/html
cf-mitigated: challenge

EOF
  result=$(classify_service_response chatgpt 0 403 'https://chatgpt.com/' "$tmp/final-challenge.headers" "$tmp/empty.html")
  assert_jq "$result" '.status' 'risk_blocked' 'F-3 final owned-origin cf-mitigated challenge is authoritative'

  result=$(classify_service_response chatgpt 0 403 'https://foreign.example/cdn-cgi/challenge-platform/h/g/token' "$tmp/final-challenge.headers" "$tmp/challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 foreign final origin cannot assert header body or path challenge markers'

  result=$(classify_service_response chatgpt 0 403 'http://chatgpt.com/cdn-cgi/challenge-platform/h/g/token' "$tmp/final-challenge.headers" "$tmp/challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 plain HTTP owned host cannot assert risk markers'
  result=$(classify_service_response chatgpt 0 451 'http://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-region.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 plain HTTP owned host cannot assert region markers'
  result=$(classify_service_response chatgpt 0 200 'http://chatgpt.com/' "$FIXTURES/http/normal.headers" "$tmp/chatgpt-normal.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 plain HTTP owned host cannot assert normal markers'

  result=$(classify_service_response youtube 0 429 'https://www.google.com/sorry/index' "$FIXTURES/http/normal.headers" "$FIXTURES/http/gemini-challenge.html")
  assert_jq "$result" '.status' 'risk_blocked' 'F-3 exact HTTPS Google sorry allowlist applies to YouTube'
  result=$(classify_service_response chatgpt 0 429 'https://www.google.com/sorry/index' "$FIXTURES/http/normal.headers" "$FIXTURES/http/gemini-challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 Google sorry does not apply to an unrelated service'
  result=$(classify_service_response gemini 0 429 'http://www.google.com/sorry/index' "$FIXTURES/http/normal.headers" "$FIXTURES/http/gemini-challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 plain HTTP Google sorry cannot assert unusual-traffic risk'
  result=$(classify_service_response gemini 0 429 'https://www.google.com.evil.example/sorry/index' "$FIXTURES/http/normal.headers" "$FIXTURES/http/gemini-challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 Google sorry prefix trick is not allowlisted'
  result=$(classify_service_response gemini 0 429 'https://evilwww.google.com/sorry/index' "$FIXTURES/http/normal.headers" "$FIXTURES/http/gemini-challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 Google sorry suffix trick is not allowlisted'

  result=$(classify_service_response youtube 0 403 'https://consent.google.com/m' "$tmp/final-challenge.headers" "$tmp/challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 YouTube consent redirect remains reachable-only despite challenge markers'
  result=$(classify_service_response gemini 0 403 'https://accounts.google.com/v3/signin' "$tmp/final-challenge.headers" "$tmp/challenge.html")
  assert_jq "$result" '.status' 'reachable_only' 'F-3 Gemini account redirect remains reachable-only despite challenge markers'

  rm -rf "$tmp"
}

test_service_result_normalization() {
  ai=$(
    check_service() {
      if [ "$1" = 'chatgpt' ]; then
        :
      elif [ "$1" = 'gemini' ]; then
        printf 'not-json\n'
      elif [ "$1" = 'grok' ]; then
        printf '%s\n' '{"service":"grok","status":"normal_flow","http_code":200,"final_url":"https://grok.com/chat","reason":"first"}'
        printf '%s\n' '{"service":"grok","status":"normal_flow","http_code":200,"final_url":"https://grok.com/chat","reason":"second"}'
      elif [ "$2" = 'https://claude.ai/' ]; then
        printf '%s\n' '{"service":"claude","status":"normal_flow","http_code":200,"final_url":"https://claude.ai/","reason":"missing keys","extra":true}'
      else
        printf '%s\n' '{"service":"chatgpt","status":"normal_flow","http_code":200,"final_url":"https://claude.ai/login","reason":"wrong service"}'
      fi
    }
    check_ai_services
  )
  assert_single_json_object "$ai" 'AI collector normalizes empty, invalid, multi-object, and wrong-shape children into one object'
  assert_jq "$ai" 'keys | sort | join(",")' 'chatgpt,claude,gemini,grok' 'normalized AI collector keeps stable aggregate keys'
  assert_jq "$ai" '[.chatgpt.status,.gemini.status,.grok.status,.claude.status] | join(",")' 'failed,failed,failed,failed' 'malformed AI child results become canonical failures'
  assert_jq "$ai" '[.chatgpt.service,.gemini.service,.grok.service,.claude.service] | join(",")' 'chatgpt,gemini,grok,claude' 'canonical AI failures retain expected service names'
  assert_jq "$ai" '[.chatgpt,.gemini,.grok,.claude] | all(.[]; (keys | sort | join(",")) == "final_url,http_code,reason,service,status")' 'true' 'every normalized AI child has exactly the fixed five keys'
  assert_jq "$ai" '[.chatgpt,.gemini,.grok,.claude] | all(.[]; (.status == "failed" and .http_code == 0 and .final_url == "" and (.reason | type) == "string"))' 'true' 'canonical malformed-child failure has stable types and safe values'

  ai=$(
    check_service() {
      if [ "$1" = 'chatgpt' ]; then
        printf '%s\n' '{"service":"gemini","status":"normal_flow","http_code":200,"final_url":"https://chatgpt.com/","reason":"wrong service"}'
      elif [ "$1" = 'gemini' ]; then
        printf '%s\n' '{"service":"gemini","status":"mystery","http_code":200,"final_url":"https://gemini.google.com/app","reason":"bad status"}'
      elif [ "$1" = 'grok' ]; then
        printf '%s\n' '{"service":"grok","status":"normal_flow","http_code":700,"final_url":"https://grok.com/chat","reason":"bad code"}'
      else
        printf '%s\n' '{"service":"claude","status":"normal_flow","http_code":200,"final_url":"ftp://claude.ai/","reason":"bad URL"}'
      fi
    }
    check_ai_services
  )
  assert_single_json_object "$ai" 'AI collector survives wrong-service, unsupported-status, out-of-range-code, and invalid-URL children'
  assert_jq "$ai" '[.chatgpt.status,.gemini.status,.grok.status,.claude.status] | join(",")' 'failed,failed,failed,failed' 'invalid shaped AI results normalize to failed'
  assert_jq "$ai" '[.chatgpt.http_code,.gemini.http_code,.grok.http_code,.claude.http_code] | join(",")' '0,0,0,0' 'invalid shaped AI results use canonical HTTP code zero'

  streaming=$(
    check_service() {
      if [ "$1:$2" = 'netflix:https://www.netflix.com/' ]; then
        printf '%s\n' '{"service":"netflix","status":"reachable_only","http_code":403,"final_url":"https://www.netflix.com/?state=SECRET_PRIMARY","reason":"usable primary"}'
      elif [ "$1" = 'netflix' ]; then
        printf '%s\n' '{"service":"youtube","status":"normal_flow","http_code":200,"final_url":"https://www.netflix.com/title/80018499?token=SECRET_FALLBACK","reason":"wrong-service fallback"}'
      else
        printf '%s\n' '{"service":"youtube","status":"mystery","http_code":200,"final_url":"https://www.youtube.com/watch?code=SECRET_CHILD","reason":"unsupported status"}'
      fi
    }
    check_streaming_services
  )
  assert_single_json_object "$streaming" 'streaming collector normalizes fallback and child output before aggregation'
  assert_jq "$streaming" '.netflix.status' 'reachable_only' 'wrong-service fallback cannot degrade a usable primary'
  assert_jq "$streaming" '.netflix.service' 'netflix' 'fallback selection preserves the expected Netflix service'
  assert_jq "$streaming" '.netflix.final_url' 'https://www.netflix.com/' 'normalized primary URL strips arbitrary query values'
  assert_jq "$streaming" '.youtube.status' 'failed' 'unsupported child status becomes canonical failed'
  assert_jq "$streaming" '.youtube.final_url' '' 'canonical failed child does not emit its arbitrary URL'

  for malformed_fallback_kind in empty invalid multi wrong_shape wrong_service unsupported; do
    streaming=$(
      MALFORMED_FALLBACK_KIND=$malformed_fallback_kind
      check_service() {
        if [ "$1:$2" = 'netflix:https://www.netflix.com/' ]; then
          printf '%s\n' '{"service":"netflix","status":"failed","http_code":503,"final_url":"https://www.netflix.com/","reason":"primary retained"}'
        elif [ "$1" = 'netflix' ]; then
          if [ "$MALFORMED_FALLBACK_KIND" = 'empty' ]; then
            :
          elif [ "$MALFORMED_FALLBACK_KIND" = 'invalid' ]; then
            printf 'not-json\n'
          elif [ "$MALFORMED_FALLBACK_KIND" = 'multi' ]; then
            printf '%s\n%s\n' '{"service":"netflix","status":"normal_flow","http_code":200,"final_url":"https://www.netflix.com/title/80018499","reason":"one"}' '{"service":"netflix","status":"normal_flow","http_code":200,"final_url":"https://www.netflix.com/title/80018499","reason":"two"}'
          elif [ "$MALFORMED_FALLBACK_KIND" = 'wrong_shape' ]; then
            printf '%s\n' '{"service":"netflix","status":"failed"}'
          elif [ "$MALFORMED_FALLBACK_KIND" = 'wrong_service' ]; then
            printf '%s\n' '{"service":"youtube","status":"normal_flow","http_code":200,"final_url":"https://www.netflix.com/title/80018499","reason":"wrong service"}'
          else
            printf '%s\n' '{"service":"netflix","status":"unknown","http_code":200,"final_url":"https://www.netflix.com/title/80018499","reason":"unsupported"}'
          fi
        else
          printf '%s\n' '{"service":"youtube","status":"reachable_only","http_code":200,"final_url":"https://www.youtube.com/watch","reason":"usable"}'
        fi
      }
      check_streaming_services
    )
    assert_single_json_object "$streaming" "malformed $malformed_fallback_kind fallback still yields one streaming aggregate"
    assert_jq "$streaming" '.netflix.status' 'failed' "malformed $malformed_fallback_kind fallback cannot replace failed primary"
    assert_jq "$streaming" '.netflix.reason' 'primary retained' "malformed $malformed_fallback_kind fallback retains defensible primary"
  done
}

test_service_collectors_and_safety() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-service-collector-test.XXXXXX") || return 1
  : > "$tmp/empty.html"
  printf '<title>ChatGPT</title><main>Ready when you are</main><a>Log in</a>\n' > "$tmp/chatgpt-normal.html"
  printf '<title>Gemini</title><main>Ask Gemini</main><a>Sign in</a>\n' > "$tmp/gemini-normal.html"
  printf '<h1>Sorry Netflix is not available in your region</h1>\n' > "$tmp/netflix-region.html"

  : > "$tmp/check-service.log"
  result=$(
    HTTP_LOG="$tmp/check-service.log"
    http_capture() {
      printf '%s|%s|%s\n' "$1" "$2" "${3:-4}" >> "$HTTP_LOG"
      service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
    }
    check_service youtube 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en'
  )
  assert_jq "$result" '.status' 'normal_flow' 'check_service classifies bounded capture metadata'
  assert_contains "$(cat "$tmp/check-service.log")" 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' 'check_service uses the exact YouTube endpoint'

  rm -f "$tmp/forbidden-request"
  result=$(
    REQUEST_MARKER="$tmp/forbidden-request"
    http_capture() { : > "$REQUEST_MARKER"; }
    check_service youtube 'https://www.youtube.com/'
  )
  assert_jq "$result" '.status' 'failed' 'check_service rejects a non-approved service endpoint'
  if [ ! -e "$tmp/forbidden-request" ]; then pass 'rejected service endpoint performs no HTTP request'; else fail 'rejected service endpoint performs no HTTP request'; fi

  result=$(
    http_capture() { printf 'not-json\n'; }
    check_service chatgpt 'https://chatgpt.com/'
  )
  assert_single_json_object "$result" 'malformed capture metadata still yields one service object'
  assert_jq "$result" '.status' 'failed' 'malformed capture metadata fails conservatively'

  result=$(
    http_capture() {
      service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 200 "$2" | jq -c '.body_status="too_large" | .body_writer_status=3'
    }
    check_service chatgpt 'https://chatgpt.com/'
  )
  assert_jq "$result" '.status' 'reachable_only' 'truncated empty bodies are still classified'

  result=$(
    http_capture() {
      service_http_meta "$tmp/chatgpt-normal.html" "$FIXTURES/http/normal.headers" 200 "$2" | jq -c '.body_status="too_large" | .body_writer_status=3'
    }
    check_service chatgpt 'https://chatgpt.com/'
  )
  assert_jq "$result" '.status' 'normal_flow' 'truncated bodies with strong markers are still classified'

  result=$(
    http_capture() {
      service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 200 "$2" | jq -c '.body_status="error" | .body_writer_status=74'
    }
    check_service chatgpt 'https://chatgpt.com/'
  )
  assert_jq "$result" '.status' 'failed' 'errored body capture still fails before classification'

  result=$(
    LIMIT_FILE="$tmp/service-limit"
    http_capture() {
      printf '%s\n' "${HTTP_MAX_BODY_BYTES:-}" > "$LIMIT_FILE"
      service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
    }
    check_service youtube 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en'
  )
  if [ "$(sed -n '1p' "$tmp/service-limit")" = '8388608' ]; then
    pass 'service collector uses the eight-mebibyte body limit'
  else
    fail "service collector uses the eight-mebibyte body limit: got <$(sed -n '1p' "$tmp/service-limit")>"
  fi

  result=$(
    UA_FILE="$tmp/service-ua"
    http_capture() {
      printf '%s\n' "${USER_AGENT:-}" > "$UA_FILE"
      printf '%s\n' "${HTTP_BROWSER_PROFILE:-0}" >> "$UA_FILE"
      service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
    }
    check_service youtube 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en'
  )
  if grep -Fq 'Mozilla/5.0' "$tmp/service-ua" && grep -Fxq '1' "$tmp/service-ua"; then
    pass 'service collector uses a browser-like user agent profile'
  else
    fail "service collector uses a browser-like user agent profile: got <$(tr '\n' ' ' < "$tmp/service-ua")>"
  fi

  result=$(
    http_capture() { service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 200 "$2"; }
    check_service unsupported 'https://example.test/'
  )
  assert_jq "$result" '.status' 'failed' 'check_service rejects unsupported service names'

  : > "$tmp/streaming.log"
  printf '<title>Breaking Bad | Netflix</title><a>Join Now</a><script>{"country":"US"}</script>\n' > "$tmp/netflix-bb-ok.html"
  printf '<title>YouTube Premium</title><script>{"INNERTUBE_CONTEXT_GL":"US"}</script><button>Try 1 month for $0</button>\n' > "$tmp/youtube-premium-ok.html"
  streaming=$(
    HTTP_LOG="$tmp/streaming.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$FIXTURES/http/netflix-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/70143836' ]; then
        service_http_meta "$tmp/netflix-bb-ok.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.youtube.com/premium?hl=en' ]; then
        service_http_meta "$tmp/youtube-premium-ok.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" 'keys | sort | join(",")' 'netflix,youtube' 'streaming collector returns stable service keys'
  assert_jq "$streaming" '.netflix.status' 'normal_flow' 'streaming collector includes Netflix result'
  assert_jq "$streaming" '.netflix.catalog_access' 'full' 'streaming collector identifies full Netflix catalog access'
  assert_jq "$streaming" '.netflix.region' 'US' 'streaming collector extracts Netflix region'
  assert_jq "$streaming" '.youtube.status' 'normal_flow' 'streaming collector includes YouTube result'
  assert_jq "$streaming" '.youtube.region' 'US' 'streaming collector extracts YouTube region'
  assert_jq "$streaming" '.youtube.premium_available' 'true' 'streaming collector identifies YouTube Premium availability'
  assert_contains "$(cat "$tmp/streaming.log")" 'https://www.netflix.com/' 'streaming collector uses exact Netflix homepage endpoint'
  assert_contains "$(cat "$tmp/streaming.log")" 'https://www.netflix.com/title/70143836' 'streaming collector probes Netflix non-original title endpoint'
  assert_contains "$(cat "$tmp/streaming.log")" 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' 'streaming collector uses exact YouTube watch endpoint'
  assert_contains "$(cat "$tmp/streaming.log")" 'https://www.youtube.com/premium?hl=en' 'streaming collector probes YouTube Premium endpoint'
  streaming_calls=$(wc -l < "$tmp/streaming.log" | tr -d ' ')
  if [ "$streaming_calls" = '4' ]; then pass 'normal full-catalog streaming flow makes exactly four bounded captures'; else fail "normal full-catalog streaming flow makes exactly four bounded captures: got $streaming_calls"; fi

  printf '{"title":"YouTube Developers Live: Embedded Web Player Customization","author_name":"Google Developers"}\n' > "$tmp/youtube-oembed.json"
  : > "$tmp/youtube-fallback.log"
  streaming=$(
    HTTP_LOG="$tmp/youtube-fallback.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$FIXTURES/http/netflix-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$tmp/youtube-oembed.json" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" '.youtube.status' 'normal_flow' 'YouTube oembed fallback can prove availability after a weak watch page'
  assert_contains "$(cat "$tmp/youtube-fallback.log")" 'https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=M7lc1UVf-VE&format=json' 'YouTube fallback uses the exact oembed endpoint'

  : > "$tmp/ai.log"
  ai=$(
    HTTP_LOG="$tmp/ai.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://chatgpt.com/' ]; then
        service_http_meta "$tmp/chatgpt-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://gemini.google.com/app?hl=en' ]; then
        service_http_meta "$tmp/gemini-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://grok.com/chat' ]; then
        service_http_meta "$FIXTURES/http/grok-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$FIXTURES/http/claude-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_ai_services
  )
  assert_jq "$ai" 'keys | sort | join(",")' 'chatgpt,claude,gemini,grok' 'AI collector returns stable service keys'
  assert_jq "$ai" '[.chatgpt.status,.gemini.status,.grok.status,.claude.status] | join(",")' 'normal_flow,normal_flow,normal_flow,normal_flow' 'AI collector classifies all six-service family results independently'
  assert_contains "$(cat "$tmp/ai.log")" 'https://chatgpt.com/' 'AI collector uses exact ChatGPT endpoint'
  assert_contains "$(cat "$tmp/ai.log")" 'https://gemini.google.com/app?hl=en' 'AI collector uses exact Gemini endpoint'
  assert_contains "$(cat "$tmp/ai.log")" 'https://grok.com/chat' 'AI collector uses exact Grok endpoint'
  assert_contains "$(cat "$tmp/ai.log")" 'https://claude.ai/' 'AI collector uses exact Claude homepage endpoint'
  ai_calls=$(wc -l < "$tmp/ai.log" | tr -d ' ')
  if [ "$ai_calls" = '4' ]; then pass 'normal AI flow makes exactly four bounded captures'; else fail "normal AI flow makes exactly four bounded captures: got $ai_calls"; fi

  : > "$tmp/netflix-fallback.log"
  streaming=$(
    HTTP_LOG="$tmp/netflix-fallback.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 403 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/80018499' ]; then
        service_http_meta "$FIXTURES/http/netflix-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" '.netflix.status' 'normal_flow' 'Netflix approved fallback can improve reachable-only primary result'
  assert_contains "$(cat "$tmp/netflix-fallback.log")" 'https://www.netflix.com/title/80018499' 'Netflix fallback uses exact Test Patterns endpoint'

  : > "$tmp/netflix-region-precedence.log"
  streaming=$(
    HTTP_LOG="$tmp/netflix-region-precedence.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$tmp/netflix-region.html" "$FIXTURES/http/normal.headers" 403 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/80018499' ]; then
        service_http_meta "$FIXTURES/http/netflix-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" '.netflix.status' 'region_blocked' 'Netflix fallback cannot override primary regional evidence'
  if grep -Fq 'https://www.netflix.com/title/80018499' "$tmp/netflix-region-precedence.log"; then fail 'regional Netflix primary suppresses fallback request'; else pass 'regional Netflix primary suppresses fallback request'; fi

  : > "$tmp/netflix-risk-fallback.log"
  streaming=$(
    HTTP_LOG="$tmp/netflix-risk-fallback.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 403 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/80018499' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/challenge.headers" 403 "$2"
      else
        service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" '.netflix.status' 'risk_blocked' 'higher-confidence fallback challenge overrides reachable-only primary'

  : > "$tmp/netflix-failed-fallback.log"
  streaming=$(
    HTTP_LOG="$tmp/netflix-failed-fallback.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 403 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/80018499' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 000 "$2" 28
      else
        service_http_meta "$FIXTURES/http/youtube-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" '.netflix.status' 'reachable_only' 'failed fallback cannot erase a usable reachable primary result'

  : > "$tmp/claude-fallback.log"
  ai=$(
    HTTP_LOG="$tmp/claude-fallback.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://chatgpt.com/' ]; then
        service_http_meta "$tmp/chatgpt-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://gemini.google.com/app?hl=en' ]; then
        service_http_meta "$tmp/gemini-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://grok.com/chat' ]; then
        service_http_meta "$FIXTURES/http/grok-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://claude.ai/' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/normal.headers" 000 "$2" 28
      else
        service_http_meta "$FIXTURES/http/claude-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_ai_services
  )
  assert_jq "$ai" '.claude.status' 'normal_flow' 'Claude login fallback improves failed homepage capture'
  assert_contains "$(cat "$tmp/claude-fallback.log")" 'https://claude.ai/login' 'Claude fallback uses exact login endpoint'

  : > "$tmp/claude-risk-precedence.log"
  ai=$(
    HTTP_LOG="$tmp/claude-risk-precedence.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://chatgpt.com/' ]; then
        service_http_meta "$tmp/chatgpt-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://gemini.google.com/app?hl=en' ]; then
        service_http_meta "$tmp/gemini-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://grok.com/chat' ]; then
        service_http_meta "$FIXTURES/http/grok-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://claude.ai/' ]; then
        service_http_meta "$tmp/empty.html" "$FIXTURES/http/challenge.headers" 403 "$2"
      else
        service_http_meta "$FIXTURES/http/claude-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_ai_services
  )
  assert_jq "$ai" '.claude.status' 'risk_blocked' 'Claude fallback cannot override primary challenge evidence'
  if grep -Fq 'https://claude.ai/login' "$tmp/claude-risk-precedence.log"; then fail 'risk-blocked Claude primary suppresses fallback request'; else pass 'risk-blocked Claude primary suppresses fallback request'; fi

  request_source=$(sed -n '/^service_url_host()/,/^discover_ipv4()/p' "$SCRIPT" | sed '$d')
  approved_capture_calls=$(printf '%s\n' "$request_source" | grep -Ec '^[[:space:]]*meta_json=\$\(http_capture "\$capture_name" "\$url" 2>/dev/null\)[[:space:]]*$' || true)
  all_capture_calls=$(printf '%s\n' "$request_source" | grep -Ec '(^|[^[:alnum:]_])http_capture[[:space:]]' || true)
  if [ "$approved_capture_calls" = '1' ] && [ "$all_capture_calls" = '1' ]; then
    pass 'complete Task 5 source has exactly one approved bounded http_capture call site'
  else
    fail "complete Task 5 source has exactly one approved bounded http_capture call site: approved=$approved_capture_calls all=$all_capture_calls"
  fi
  if printf '%s\n' "$request_source" | grep -Eq '(^|[^[:alnum:]_])(curl|wget|fetch|httpie|aria2c|nc|ncat|netcat|socat|openssl|telnet|ftp|lftp|ssh|python|python3|perl|ruby|php|node|deno)[[:space:]]'; then
    fail 'complete Task 5 source has no direct, wrapped, or alternate network client'
  else
    pass 'complete Task 5 source has no direct, wrapped, or alternate network client'
  fi
  if printf '%s\n' "$request_source" | grep -Eq '([Cc]ookie|COOKIE)[[:space:]]*:|([Aa]uthorization|AUTHORIZATION)[[:space:]]*:|--data([^[:alnum:]_]|$)|--form([^[:alnum:]_]|$)|--upload-file([^[:alnum:]_]|$)|--request([^[:alnum:]_]|$)|--user([^[:alnum:]_]|$)|(^|[[:space:]])(-d|-F)([[:space:]]|$)|(^|[^[:alnum:]_])(POST|PUT|PATCH|DELETE)([^[:alnum:]_]|$)|[Cc]redential|CREDENTIAL|[Uu]nlock|UNLOCK|submit[_ -]?[Pp]rompt|prompt[_ -]?[Ss]ubmission'; then
    fail 'complete Task 5 request path contains prohibited anonymous-request material'
  else
    pass 'complete Task 5 request path contains no prohibited anonymous-request material'
  fi

  rm -rf "$tmp"
}

set_aggregate_dnsbl_evidence() {
  aggregate_file=$1
  requested_score=$2
  case "$requested_score" in
    0) listed_names='[]' ;;
    1) listed_names='["blocklist.de"]' ;;
    2) listed_names='["PSBL"]' ;;
    3) listed_names='["SpamCop"]' ;;
    4) listed_names='["Mailspike"]' ;;
    5) listed_names='["GBUdb Truncate"]' ;;
    7) listed_names='["CSS","SpamCop"]' ;;
    *) return 1 ;;
  esac
  aggregate_tmp="$aggregate_file.tmp"
  jq --argjson listed_names "$listed_names" '
    .dnsbl |= map(
      .name as $name |
      if ($listed_names | index($name)) != null then
        .status = "listed" | .codes = ["127.0.0.2"] | .reason = ("listed by " + $name)
      else
        .status = "clean" | .codes = [] | .reason = null
      end
    )
  ' "$aggregate_file" > "$aggregate_tmp" || return 1
  dnsbl_json=$(jq -c '.dnsbl' "$aggregate_tmp") || return 1
  recomputed_score=$(score_dnsbl "$dnsbl_json") || return 1
  jq --argjson recomputed_score "$recomputed_score" '.reputation.dnsbl_score = $recomputed_score' "$aggregate_tmp" > "$aggregate_file" || return 1
  rm -f "$aggregate_tmp"
}

test_summary_scoring() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-summary-test.XXXXXX") || return 1

  good=$(build_summary "$FIXTURES/report/aggregate-hosting.json")
  assert_single_json_object "$good" 'summary emits exactly one JSON object'
  assert_jq "$good" 'keys | sort | join(",")' 'grade,label,limitations,reasons' 'summary has the fixed four-key schema'
  assert_jq "$good" '.grade' 'good' 'hosting alone remains good'
  assert_jq "$good" '.label' '良好' 'good summary uses the Chinese label'
  assert_jq "$good" '.reasons[0]' '未发现强代理、Tor 或 DNSBL 风险信号' 'good summary explains absence of strong risk signals'
  assert_jq "$good" '.limitations | index("匿名检测不保证登录后服务功能") != null' 'true' 'summary states the anonymous-flow limitation'

  poor=$(build_summary "$FIXTURES/report/aggregate-poor.json")
  assert_jq "$poor" '.grade' 'poor' 'official Tor and high DNSBL produce poor'
  assert_jq "$poor" '.label' '较差' 'poor summary uses the Chinese label'
  assert_jq "$poor" '.reasons | length > 0' 'true' 'poor result includes reasons'

  jq '
    .sources.tor_project.is_tor_exit = true |
    .sources.proxycheck.detections.proxy = false |
    .sources.proxycheck.detections.tor = false |
    .sources.proxycheck.detections.compromised = false |
    .sources.proxycheck.detections.vpn = false |
    .sources.proxycheck.detections.anonymous = false |
    .sources.proxycheck.detections.risk = 0 |
    .sources.proxycheck.detections.confidence = 0 |
    .reputation.dnsbl_score.score = 0 |
    .reputation.dnsbl_score.listed_count = 0 |
    .reputation.dnsbl_score.reasons = []
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/tor-only.json"
  summary=$(build_summary "$tmp/tor-only.json")
  assert_jq "$summary" '.grade' 'poor' 'Tor Project exit evidence independently produces poor'

  jq '
    .sources.tor_project.is_tor_exit = false |
    .sources.proxycheck.detections.proxy = false |
    .sources.proxycheck.detections.tor = false |
    .sources.proxycheck.detections.compromised = false |
    .sources.proxycheck.detections.vpn = false |
    .sources.proxycheck.detections.anonymous = false |
    .sources.proxycheck.detections.risk = 0 |
    .sources.proxycheck.detections.confidence = 0 |
    .reputation.dnsbl_score.score = 5 |
    .reputation.dnsbl_score.listed_count = 1 |
    .reputation.dnsbl_score.reasons = ["threshold listing"]
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/dnsbl-five.json"
  set_aggregate_dnsbl_evidence "$tmp/dnsbl-five.json" 5
  summary=$(build_summary "$tmp/dnsbl-five.json")
  assert_jq "$summary" '.grade' 'poor' 'DNSBL score five reaches the poor threshold'

  for strong_detection in proxy tor compromised; do
    jq --arg detection "$strong_detection" '
      .sources.tor_project.is_tor_exit = false |
      .sources.proxycheck.detections.proxy = false |
      .sources.proxycheck.detections.tor = false |
      .sources.proxycheck.detections.compromised = false |
      .sources.proxycheck.detections.vpn = false |
      .sources.proxycheck.detections.anonymous = false |
      .sources.proxycheck.detections.risk = 0 |
      .sources.proxycheck.detections.confidence = 70 |
      .sources.proxycheck.detections[$detection] = true |
      .reputation.dnsbl_score.score = 3 |
      .reputation.dnsbl_score.listed_count = 1 |
      .reputation.dnsbl_score.reasons = ["independent support"]
    ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/strong-$strong_detection.json"
    set_aggregate_dnsbl_evidence "$tmp/strong-$strong_detection.json" 3
    summary=$(build_summary "$tmp/strong-$strong_detection.json")
    assert_jq "$summary" '.grade' 'poor' "high-confidence $strong_detection with independent DNSBL support produces poor"
  done

  jq '
    .sources.tor_project.is_tor_exit = false |
    .sources.proxycheck.detections.proxy = true |
    .sources.proxycheck.detections.tor = false |
    .sources.proxycheck.detections.compromised = false |
    .sources.proxycheck.detections.vpn = false |
    .sources.proxycheck.detections.anonymous = false |
    .sources.proxycheck.detections.risk = 0 |
    .sources.proxycheck.detections.confidence = 69 |
    .reputation.dnsbl_score.score = 3
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/confidence-below.json"
  set_aggregate_dnsbl_evidence "$tmp/confidence-below.json" 3
  summary=$(build_summary "$tmp/confidence-below.json")
  assert_jq "$summary" '.grade' 'average' 'confidence below seventy cannot trigger the corroborated poor rule'

  jq '
    .sources.tor_project.is_tor_exit = false |
    .sources.proxycheck.detections.proxy = true |
    .sources.proxycheck.detections.tor = false |
    .sources.proxycheck.detections.compromised = false |
    .sources.proxycheck.detections.vpn = false |
    .sources.proxycheck.detections.anonymous = false |
    .sources.proxycheck.detections.risk = 0 |
    .sources.proxycheck.detections.confidence = 70 |
    .reputation.dnsbl_score.score = 2
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/corroboration-below.json"
  set_aggregate_dnsbl_evidence "$tmp/corroboration-below.json" 2
  summary=$(build_summary "$tmp/corroboration-below.json")
  assert_jq "$summary" '.grade' 'average' 'DNSBL below three cannot corroborate the high-confidence poor rule'

  for dnsbl_average_score in 1 4; do
    jq --argjson score "$dnsbl_average_score" '
      .sources.tor_project.is_tor_exit = false |
      .sources.proxycheck.detections.proxy = false |
      .sources.proxycheck.detections.tor = false |
      .sources.proxycheck.detections.compromised = false |
      .sources.proxycheck.detections.vpn = false |
      .sources.proxycheck.detections.anonymous = false |
      .sources.proxycheck.detections.risk = 0 |
      .sources.proxycheck.detections.confidence = 0 |
      .reputation.dnsbl_score.score = $score
    ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/dnsbl-average-$dnsbl_average_score.json"
    set_aggregate_dnsbl_evidence "$tmp/dnsbl-average-$dnsbl_average_score.json" "$dnsbl_average_score"
    summary=$(build_summary "$tmp/dnsbl-average-$dnsbl_average_score.json")
    assert_jq "$summary" '.grade' 'average' "DNSBL score $dnsbl_average_score is average"
  done

  for average_detection in vpn proxy anonymous; do
    jq --arg detection "$average_detection" '
      .sources.tor_project.is_tor_exit = false |
      .sources.proxycheck.detections.proxy = false |
      .sources.proxycheck.detections.tor = false |
      .sources.proxycheck.detections.compromised = false |
      .sources.proxycheck.detections.vpn = false |
      .sources.proxycheck.detections.anonymous = false |
      .sources.proxycheck.detections.risk = 0 |
      .sources.proxycheck.detections.confidence = 0 |
      .sources.proxycheck.detections[$detection] = true |
      .reputation.dnsbl_score.score = 0
    ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/average-$average_detection.json"
    summary=$(build_summary "$tmp/average-$average_detection.json")
    assert_jq "$summary" '.grade' 'average' "uncorroborated proxycheck $average_detection signal produces average"
  done

  jq '
    .sources.proxycheck.detections.proxy = false |
    .sources.proxycheck.detections.vpn = false |
    .sources.proxycheck.detections.anonymous = false |
    .sources.proxycheck.detections.risk = 51 |
    .reputation.dnsbl_score.score = 0
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/risk-51.json"
  summary=$(build_summary "$tmp/risk-51.json")
  assert_jq "$summary" '.grade' 'average' 'proxycheck risk fifty-one produces average'

  jq '.sources.consistency.asn_consistent = false | .sources.proxycheck.detections.risk = 0' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/asn-conflict.json"
  summary=$(build_summary "$tmp/asn-conflict.json")
  assert_jq "$summary" '.grade' 'average' 'ASN ownership conflict produces average'

  jq '.sources.consistency.country_consistent = false | .sources.proxycheck.detections.risk = 0' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/country-conflict.json"
  summary=$(build_summary "$tmp/country-conflict.json")
  assert_jq "$summary" '.grade' 'average' 'country ownership conflict produces average'

  jq '
    .sources.tor_project.is_tor_exit = true |
    .sources.consistency.asn_consistent = false |
    .sources.consistency.country_consistent = false |
    .sources.proxycheck.detections.proxy = true |
    .sources.proxycheck.detections.risk = 100 |
    .reputation.dnsbl_score.score = 2
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/poor-precedence.json"
  set_aggregate_dnsbl_evidence "$tmp/poor-precedence.json" 2
  summary=$(build_summary "$tmp/poor-precedence.json")
  assert_jq "$summary" '.grade' 'poor' 'poor rules take priority over simultaneous average rules'

  jq '
    .sources.proxycheck.detections.risk = 50 |
    .sources.proxycheck.detections.hosting = true |
    .reputation.ptr = {status:"none",forward_confirmed:false} |
    .mail = {status:"blocked_or_unreachable"}
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/non-scoring.json"
  summary=$(build_summary "$tmp/non-scoring.json")
  assert_jq "$summary" '.grade' 'good' 'hosting PTR absence and blocked SMTP do not lower the grade'

  rm -rf "$tmp"
}

test_final_review_f2_dnsbl_coverage_summary() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-final-f2-test.XXXXXX") || return 1

  jq '
    .dnsbl |= map(if .name == "SBL" or .name == "CSS" or .name == "XBL" then .status = "unknown" | .codes = [] | .reason = "live-shaped unavailable" else . end) |
    .reputation.dnsbl_score = {score:0,listed_count:0,unknown_count:0,reasons:[]}
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/three-unknown.json"
  unknown_summary=$(build_summary "$tmp/three-unknown.json")
  assert_jq "$unknown_summary" '.grade' 'good' 'F-2 valid three-unknown coverage stays good without an enumerated risk condition'
  assert_jq "$unknown_summary" '.limitations | index("3 个 DNSBL 数据集状态未知，未按 clean 处理") != null' 'true' 'F-2 live-shaped unknowns add the exact summary limitation'
  unknown_report=$(assemble_report "$tmp/three-unknown.json")
  assert_jq "$unknown_report" '.summary.limitations | index("3 个 DNSBL 数据集状态未知，未按 clean 处理") != null' 'true' 'F-2 unknown limitation is visible in final JSON'
  printf '%s\n' "$unknown_report" > "$tmp/three-unknown-report.json"
  unknown_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/three-unknown-report.json")
  assert_contains "$unknown_text" '3 个 DNSBL 数据集状态未知，未按 clean 处理' 'F-2 unknown limitation is visible in Chinese text'

  jq '.reputation.dnsbl_score = {score:10,listed_count:8,unknown_count:8,reasons:["untrusted supplied aggregate"]}' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/clean-mismatched-supplied.json"
  clean_mismatch_summary=$(build_summary "$tmp/clean-mismatched-supplied.json")
  assert_jq "$clean_mismatch_summary" '.grade' 'good' 'F-2 supplied high score and counts cannot override clean DNSBL array evidence'
  assert_jq "$clean_mismatch_summary" '.limitations | any(.[]; test("DNSBL 数据集状态未知"))' 'false' 'F-2 supplied unknown count cannot invent an unknown limitation'

  cp "$FIXTURES/report/aggregate-hosting.json" "$tmp/listed-mismatched-supplied.json"
  set_aggregate_dnsbl_evidence "$tmp/listed-mismatched-supplied.json" 5
  jq '.reputation.dnsbl_score = {score:0,listed_count:0,unknown_count:0,reasons:[]}' "$tmp/listed-mismatched-supplied.json" > "$tmp/listed-mismatched-supplied.next"
  mv "$tmp/listed-mismatched-supplied.next" "$tmp/listed-mismatched-supplied.json"
  listed_mismatch_summary=$(build_summary "$tmp/listed-mismatched-supplied.json")
  assert_jq "$listed_mismatch_summary" '.grade' 'poor' 'F-2 recomputed listed evidence reaches poor despite supplied zero score'
  assert_jq "$listed_mismatch_summary" '.reasons | any(.[]; test("DNSBL 风险分数达到较差阈值：5"))' 'true' 'F-2 poor reason uses the recomputed DNSBL score'

  jq 'del(.dnsbl[7])' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/missing.json"
  jq '.dnsbl[7] = .dnsbl[6]' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/duplicate.json"
  jq '.dnsbl[7].name = "Unexpected DNSBL"' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/unexpected.json"
  jq '.dnsbl[0].status = "cleanish"' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/bad-status.json"
  jq '.dnsbl[0].weight = 4' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/bad-identity.json"
  jq '.dnsbl[0] = 42' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/malformed-item.json"
  for invalid_coverage in missing duplicate unexpected bad-status bad-identity malformed-item; do
    invalid_coverage_summary=$(build_summary "$tmp/$invalid_coverage.json")
    assert_jq "$invalid_coverage_summary" '.grade' 'average' "F-2 $invalid_coverage DNSBL coverage is conservatively average"
    assert_jq "$invalid_coverage_summary" '.reasons | any(.[]; test("不完整|无效"))' 'true' "F-2 $invalid_coverage DNSBL coverage has an auditable validation reason"
  done

  jq '
    .dnsbl |= map(
      if .name == "SBL" or .name == "CSS" or .name == "XBL" then .status = "unknown" | .codes = [] | .reason = "unavailable"
      elif .name == "GBUdb Truncate" then .status = "listed" | .codes = ["127.0.0.2"] | .reason = "listed by GBUdb Truncate"
      else .status = "clean" | .codes = [] | .reason = null
      end
    ) |
    .reputation.dnsbl_score = {score:0,listed_count:0,unknown_count:0,reasons:[]}
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/poor-with-unknowns.json"
  poor_unknown_summary=$(build_summary "$tmp/poor-with-unknowns.json")
  assert_jq "$poor_unknown_summary" '.grade' 'poor' 'F-2 decisive valid poor DNSBL evidence wins before unknown limitation'
  assert_jq "$poor_unknown_summary" '.limitations | index("3 个 DNSBL 数据集状态未知，未按 clean 处理") != null' 'true' 'F-2 poor result retains the unknown coverage limitation'

  rm -rf "$tmp"
}

test_summary_malformed_input() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-summary-malformed-test.XXXXXX") || return 1
  printf 'not-json\n' > "$tmp/invalid.json"
  jq -n '{}' > "$tmp/empty-object.json"
  jq '.sources.proxycheck.detections.risk = "51"' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/wrong-type.json"

  for malformed_summary_file in "$tmp/invalid.json" "$tmp/empty-object.json" "$tmp/wrong-type.json" "$tmp/missing.json"; do
    summary=$(build_summary "$malformed_summary_file" 2>/dev/null)
    assert_single_json_object "$summary" "malformed aggregate still yields one summary: $(basename "$malformed_summary_file")"
    assert_jq "$summary" '.grade' 'average' "malformed aggregate is conservatively not good: $(basename "$malformed_summary_file")"
    assert_jq "$summary" '.reasons | length > 0' 'true' "malformed aggregate includes an auditable reason: $(basename "$malformed_summary_file")"
    assert_jq "$summary" '.limitations | length > 0' 'true' "malformed aggregate includes limitations: $(basename "$malformed_summary_file")"
  done
  rm -rf "$tmp"
}

test_report_assembly_and_json_rendering() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-report-test.XXXXXX") || return 1
  report=$(assemble_report "$FIXTURES/report/aggregate-hosting.json")
  assert_single_json_object "$report" 'assembled report is exactly one JSON object'
  assert_jq "$report" 'keys | sort | join(",")' 'ai,dnsbl,mail,meta,neighbors,network,reputation,sources,streaming,summary' 'assembled report has the exact stable top-level schema'
  assert_jq "$report" '.meta.version' '0.1.0' 'assembled report preserves metadata'
  assert_jq "$report" '.network.ipv4' '203.0.113.109' 'assembled report preserves network data'
  assert_jq "$report" '.summary.grade' 'good' 'assembled report adds the computed summary'
  assert_jq "$report" '[.meta,.network,.sources,.reputation,.mail,.streaming,.ai,.neighbors,.summary] | all(.[]; type == "object")' 'true' 'assembled report object sections have stable types'
  assert_jq "$report" '.dnsbl | type' 'array' 'assembled report DNSBL section has a stable array type'

  jq '.extra_top_level = "must be dropped" | .summary = {grade:"stale"}' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/extra.json"
  report_extra=$(assemble_report "$tmp/extra.json")
  assert_jq "$report_extra" 'has("extra_top_level")' 'false' 'assembly drops unapproved top-level keys'
  assert_jq "$report_extra" '.summary.grade' 'good' 'assembly replaces a stale supplied summary'

  printf 'not-json\n' > "$tmp/malformed.json"
  malformed_report=$(assemble_report "$tmp/malformed.json" 2>/dev/null)
  assert_single_json_object "$malformed_report" 'malformed aggregate still assembles one conservative report'
  assert_jq "$malformed_report" 'keys | sort | join(",")' 'ai,dnsbl,mail,meta,neighbors,network,reputation,sources,streaming,summary' 'malformed aggregate keeps the fixed report schema'
  assert_jq "$malformed_report" '.summary.grade' 'average' 'malformed aggregate report is conservatively average'
  assert_jq "$malformed_report" '.dnsbl | type' 'array' 'malformed aggregate report uses an empty DNSBL array'

  printf '%s\n' "$report" > "$tmp/report.json"
  json_output=$(OUTPUT_MODE=json COLOR_MODE=auto render_json "$tmp/report.json" 2> "$tmp/json.stderr")
  json_status=$?
  assert_status "$json_status" 0 'JSON renderer succeeds for one report object'
  assert_single_json_object "$json_output" 'JSON renderer emits exactly one object'
  expected_compact=$(jq -c '.' "$tmp/report.json")
  if [ "$json_output" = "$expected_compact" ]; then pass 'JSON renderer uses compact jq-equivalent rendering'; else fail 'JSON renderer uses compact jq-equivalent rendering'; fi
  json_lines=$(printf '%s\n' "$json_output" | awk 'END {print NR}')
  if [ "$json_lines" = '1' ]; then pass 'JSON renderer emits one compact line'; else fail "JSON renderer emits one compact line: got $json_lines"; fi
  escape_character=$(printf '\033')
  assert_not_contains "$json_output" "$escape_character" 'JSON renderer never emits ANSI escapes'
  if [ ! -s "$tmp/json.stderr" ]; then pass 'valid JSON rendering writes no diagnostics'; else fail 'valid JSON rendering writes no diagnostics'; fi

  printf 'not-json\n' > "$tmp/not-report.json"
  invalid_json_output=$(render_json "$tmp/not-report.json" 2>/dev/null)
  invalid_json_status=$?
  if [ "$invalid_json_status" -ne 0 ]; then pass 'JSON renderer rejects malformed report input'; else fail 'JSON renderer rejects malformed report input'; fi
  if [ -z "$invalid_json_output" ]; then pass 'malformed JSON rendering emits no non-JSON stdout'; else fail 'malformed JSON rendering emits no non-JSON stdout'; fi

  rm -rf "$tmp"
}

test_chinese_text_rendering() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-text-report-test.XXXXXX") || return 1
  report=$(assemble_report "$FIXTURES/report/aggregate-hosting.json")
  printf '%s\n' "$report" | jq '
    def service_object($service; $status; $code; $url; $reason):
      {service:$service,status:$status,http_code:$code,final_url:$url,reason:$reason};
    .network.ipv6 = null |
    .network.ipv6_status = "unavailable" |
    .sources.ipwho = {status:"ok",asn:64496,organization:"Example Hosting LLC",isp:"Example Hosting LLC",country:"United States",country_code:"US"} |
    .sources.ripe = {status:"ok",asn:"64496",prefix:"203.0.113.0/24"} |
    .sources.cymru = {status:"ok",asn:"64496",asns:["64496"],prefix:"203.0.113.0/24",country:"US"} |
    .sources.rdap = {status:"ok",country:"US",network_name:"EXAMPLE-NET",registrant:"Example Transit"} |
    .sources.proxycheck.network = {asn:"AS64496",range:"203.0.113.0/24",organisation:"Example Hosting LLC",provider:"Example Transit"} |
    .sources.consistency.agreed_asns = ["64496"] |
    .reputation.ptr = {status:"ok",forward_confirmed:true,hostnames:["fixture.example.test"]} |
    .mail = {status:"blocked_or_unreachable"} |
    .streaming = {
      netflix:service_object("netflix";"normal_flow";200;"https://www.netflix.com/";"fixture"),
      youtube:service_object("youtube";"region_blocked";451;"https://www.youtube.com/watch";"fixture")
    } |
    .ai = {
      chatgpt:service_object("chatgpt";"risk_blocked";403;"https://chatgpt.com/";"fixture"),
      gemini:service_object("gemini";"reachable_only";200;"https://gemini.google.com/app";"fixture"),
      grok:service_object("grok";"failed";503;"https://grok.com/chat";"fixture")
    }
  ' > "$tmp/status-report.json"

  text_output=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/status-report.json")
  text_status=$?
  assert_status "$text_status" 0 'Chinese text renderer succeeds'
  assert_contains "$text_output" 'IP 质量检测报告' 'text report has the Chinese title'
  assert_contains "$text_output" 'IPv6：不可用' 'explicit IPv6 unavailability renders as unavailable'
  for section_title in \
    '1. 网络与归属' \
    '2. 风险属性' \
    '3. PTR 与 DNSBL' \
    '4. 邮件端口' \
    '5. 流媒体' \
    '6. AI 服务' \
    '7. 同段邻居质量（/24）' \
    '8. 综合结论与限制'; do
    assert_contains "$text_output" "$section_title" "text report includes section $section_title"
  done
  section_count=$(printf '%s\n' "$text_output" | grep -Ec '^[1-8]\. ' || true)
  if [ "$section_count" = '8' ]; then pass 'text report has exactly eight numbered sections'; else fail "text report has exactly eight numbered sections: got $section_count"; fi

  assert_contains "$text_output" 'Netflix：正常匿名流程' 'normal_flow has the required Chinese translation'
  assert_contains "$text_output" 'YouTube：明确地区限制' 'region_blocked has the required Chinese translation'
  assert_contains "$text_output" 'ChatGPT：CDN/风控阻断' 'risk_blocked has the required Chinese translation'
  assert_contains "$text_output" 'Gemini：仅可达，无法确认完整功能' 'reachable_only has the required Chinese translation'
  assert_contains "$text_output" 'Grok：检测失败' 'failed has the required Chinese translation'
  assert_contains "$text_output" 'Claude：未检测' 'missing service keys render conservatively as not tested'
  assert_contains "$text_output" 'ASN：64496' 'text report shows the agreed ASN'
  assert_contains "$text_output" 'IPv4：203.0.*.*' 'text report masks IPv4 by default'
  assert_contains "$text_output" '前缀：203.0.*.*/24' 'text report masks routing prefix by default'
  full_text_output=$(FULL_IP=1 COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/status-report.json")
  assert_contains "$full_text_output" 'IPv4：203.0.113.109' 'FULL_IP=1 text report shows full IPv4'
  assert_contains "$full_text_output" '前缀：203.0.113.0/24' 'FULL_IP=1 text report shows full routing prefix'
  assert_contains "$text_output" '组织：不一致（ipwho.is=Example Hosting LLC，rdap=Example Transit，proxycheck.io=Example Hosting LLC）' 'text report lists disagreeing organization sources'
  assert_contains "$text_output" '国家：United States（US）' 'text report shows country name and code'
  assert_contains "$text_output" '托管网络：是' 'hosting is shown as explanatory risk text'
  assert_contains "$text_output" 'PTR：存在，正向确认（fixture.example.test）' 'PTR hostname is shown with the confirmation status'
  assert_contains "$text_output" 'SMTP 25：受阻或不可达' 'SMTP blockage is shown only in explanatory text'
  assert_contains "$text_output" '综合评级：良好' 'text report includes the computed Chinese summary label'
  assert_contains "$text_output" '匿名检测不保证登录后服务功能' 'text report includes summary limitations'

  escape_character=$(printf '\033')
  assert_not_contains "$text_output" "$escape_character" 'COLOR_MODE=never suppresses ANSI escapes'
  auto_text_output=$(COLOR_MODE=auto OUTPUT_MODE=text render_text "$tmp/status-report.json")
  assert_not_contains "$auto_text_output" "$escape_character" 'non-TTY text output suppresses ANSI escapes'

  jq '
    .sources.ipwho.asn = 64496 |
    .sources.ripe.asn = "64500" |
    .sources.consistency.asn_consistent = false |
    .sources.consistency.agreed_asns = []
  ' "$tmp/status-report.json" > "$tmp/conflict-report.json"
  conflict_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/conflict-report.json")
  assert_contains "$conflict_text" 'ASN：不一致（ipwho.is=64496，ripestat=64500，team_cymru=64496，proxycheck.io=64496）' 'text report lists disagreeing ASN sources'

  rm -rf "$tmp"
}

test_task6_fix_round_one_scoring() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task6-fix1-scoring-test.XXXXXX") || return 1

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:true} |
    .reputation.dnsbl_score.score = 0 |
    .sources.proxycheck.status = "error"
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/tor-proxy-unavailable.json"
  summary=$(build_summary "$tmp/tor-proxy-unavailable.json")
  assert_jq "$summary" '.grade' 'poor' 'official Tor remains poor when proxycheck is unavailable'
  assert_jq "$summary" '.reasons | any(.[]; test("Tor Project"))' 'true' 'official Tor reason survives proxycheck unavailability'

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:true} |
    .reputation.dnsbl_score.score = 0 |
    del(.sources.consistency.country_consistent)
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/tor-consistency-incomplete.json"
  summary=$(build_summary "$tmp/tor-consistency-incomplete.json")
  assert_jq "$summary" '.grade' 'poor' 'official Tor remains poor when ownership consistency is incomplete'

  jq '
    .sources.tor_project = {status:"error"} |
    .reputation.dnsbl_score.score = 5 |
    .reputation.dnsbl_score.listed_count = 1 |
    .reputation.dnsbl_score.reasons = ["decisive listing"]
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/dnsbl-tor-unavailable.json"
  set_aggregate_dnsbl_evidence "$tmp/dnsbl-tor-unavailable.json" 5
  summary=$(build_summary "$tmp/dnsbl-tor-unavailable.json")
  assert_jq "$summary" '.grade' 'poor' 'DNSBL score five remains poor when Tor Project is unavailable'
  assert_jq "$summary" '.reasons | any(.[]; test("DNSBL"))' 'true' 'DNSBL poor reason survives Tor Project unavailability'

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:false} |
    .reputation.dnsbl_score.score = 7 |
    del(.sources.proxycheck.detections.confidence)
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/dnsbl-proxy-incomplete.json"
  set_aggregate_dnsbl_evidence "$tmp/dnsbl-proxy-incomplete.json" 7
  summary=$(build_summary "$tmp/dnsbl-proxy-incomplete.json")
  assert_jq "$summary" '.grade' 'poor' 'valid high DNSBL remains poor when proxycheck is incomplete'

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:false} |
    .reputation.dnsbl_score.score = 3 |
    .sources.proxycheck.detections.proxy = true |
    .sources.proxycheck.detections.tor = false |
    .sources.proxycheck.detections.compromised = false |
    .sources.proxycheck.detections.confidence = 70 |
    del(.sources.consistency.asn_consistent)
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/corroborated-proxy-consistency-incomplete.json"
  set_aggregate_dnsbl_evidence "$tmp/corroborated-proxy-consistency-incomplete.json" 3
  summary=$(build_summary "$tmp/corroborated-proxy-consistency-incomplete.json")
  assert_jq "$summary" '.grade' 'poor' 'corroborated proxy risk remains poor when ownership consistency is incomplete'

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:false} |
    .reputation.dnsbl_score.score = 3 |
    .sources.proxycheck.detections.proxy = true |
    .sources.proxycheck.detections.tor = false |
    .sources.proxycheck.detections.compromised = false |
    .sources.proxycheck.detections.confidence = 70 |
    del(.sources.proxycheck.detections.vpn) |
    del(.sources.proxycheck.detections.risk)
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/corroborated-proxy-unrelated-fields-incomplete.json"
  set_aggregate_dnsbl_evidence "$tmp/corroborated-proxy-unrelated-fields-incomplete.json" 3
  summary=$(build_summary "$tmp/corroborated-proxy-unrelated-fields-incomplete.json")
  assert_jq "$summary" '.grade' 'poor' 'corroborated proxy risk uses its own valid fields before unrelated proxy fields'

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:true} |
    .reputation.dnsbl_score.score = 3 |
    .sources.consistency.asn_consistent = false |
    del(.sources.consistency.country_consistent) |
    .sources.proxycheck.status = "error"
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/poor-over-uncertainty-average.json"
  set_aggregate_dnsbl_evidence "$tmp/poor-over-uncertainty-average.json" 3
  summary=$(build_summary "$tmp/poor-over-uncertainty-average.json")
  assert_jq "$summary" '.grade' 'poor' 'a valid decisive poor signal outranks uncertainty and average conditions'
  assert_jq "$summary" 'keys | sort | join(",")' 'grade,label,limitations,reasons' 'mixed-availability poor summary preserves the fixed schema'
  assert_jq "$summary" '.label' '较差' 'mixed-availability decisive poor keeps the poor label'
  assert_jq "$summary" '.limitations[0]' '匿名检测不保证登录后服务功能' 'mixed-availability poor keeps the fixed limitation'

  jq '
    .sources.tor_project = {status:"ok",is_tor_exit:false} |
    .reputation.dnsbl_score.score = 0 |
    .sources.proxycheck.status = "error"
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/incomplete-no-poor.json"
  summary=$(build_summary "$tmp/incomplete-no-poor.json")
  assert_jq "$summary" '.grade' 'average' 'incomplete input without a valid poor signal remains conservative average'
  assert_jq "$summary" '.reasons | any(.[]; test("不完整|无效"))' 'true' 'incomplete no-poor input includes an uncertainty reason'

  jq '
    .sources.tor_project = {status:"error"} |
    .reputation.dnsbl_score.score = 2
  ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/average-plus-incomplete.json"
  set_aggregate_dnsbl_evidence "$tmp/average-plus-incomplete.json" 2
  summary=$(build_summary "$tmp/average-plus-incomplete.json")
  assert_jq "$summary" '.grade' 'average' 'valid average evidence plus incompleteness remains average'
  assert_jq "$summary" '.reasons | any(.[]; test("DNSBL 风险分数为 2"))' 'true' 'valid average reason is retained alongside incompleteness'
  assert_jq "$summary" '.reasons | any(.[]; test("不完整|无效"))' 'true' 'incompleteness is added as an average reason'

  rm -rf "$tmp"
}

test_task6_renderer_invalid_inputs() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task6-fix1-renderer-test.XXXXXX") || return 1
  : > "$tmp/empty.json"
  jq -n '42' > "$tmp/scalar.json"
  jq -n '[]' > "$tmp/array.json"
  jq -n '{}' > "$tmp/two-values.json"
  jq -n '[]' >> "$tmp/two-values.json"
  printf '{malformed\n' > "$tmp/malformed.json"

  for renderer_name in render_json render_text; do
    for invalid_kind in empty scalar array two-values malformed; do
      invalid_file="$tmp/$invalid_kind.json"
      if [ "$renderer_name" = 'render_text' ]; then
        renderer_output=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$invalid_file" 2>/dev/null)
        renderer_status=$?
      else
        renderer_output=$(OUTPUT_MODE=json COLOR_MODE=auto render_json "$invalid_file" 2>/dev/null)
        renderer_status=$?
      fi
      if [ "$renderer_status" -ne 0 ]; then
        pass "$renderer_name rejects $invalid_kind input with nonzero status"
      else
        fail "$renderer_name rejects $invalid_kind input with nonzero status"
      fi
      if [ -z "$renderer_output" ]; then
        pass "$renderer_name rejects $invalid_kind input with empty stdout"
      else
        fail "$renderer_name rejects $invalid_kind input with empty stdout: got <$renderer_output>"
      fi
    done
  done

  rm -rf "$tmp"
}

test_task6_purity() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task6-purity-test.XXXXXX") || return 1
  marker="$tmp/network-called"
  (
    NETWORK_MARKER="$marker"
    curl() { : > "$NETWORK_MARKER"; return 1; }
    dig() { : > "$NETWORK_MARKER"; return 1; }
    http_capture() { : > "$NETWORK_MARKER"; return 1; }
    check_service() { : > "$NETWORK_MARKER"; return 1; }
    check_streaming_services() { : > "$NETWORK_MARKER"; return 1; }
    check_ai_services() { : > "$NETWORK_MARKER"; return 1; }
    check_neighbors() { : > "$NETWORK_MARKER"; return 1; }
    check_dnsbl() { : > "$NETWORK_MARKER"; return 1; }
    check_ptr() { : > "$NETWORK_MARKER"; return 1; }
    check_smtp25() { : > "$NETWORK_MARKER"; return 1; }

    purity_summary=$(build_summary "$FIXTURES/report/aggregate-hosting.json") || exit 1
    purity_report=$(assemble_report "$FIXTURES/report/aggregate-hosting.json") || exit 1
    printf '%s\n' "$purity_report" > "$tmp/report.json"
    render_json "$tmp/report.json" > /dev/null || exit 1
    COLOR_MODE=never render_text "$tmp/report.json" > /dev/null || exit 1
    [ -n "$purity_summary" ]
  )
  purity_status=$?
  assert_status "$purity_status" 0 'Task 6 interfaces complete without network helpers'
  if [ ! -e "$marker" ]; then pass 'Task 6 interfaces perform no network requests'; else fail 'Task 6 interfaces perform no network requests'; fi
  rm -rf "$tmp"
}

fixture_service_result() {
  service_name=$1
  service_url=$2
  jq -cn \
    --arg service "$service_name" \
    --arg final_url "$service_url" \
    '{service:$service,status:"normal_flow",http_code:200,final_url:$final_url,reason:"offline fixture"}'
}

run_fixture_main() {
  requested_mode=$1
  (
    OUTPUT_MODE='text'
    COLOR_MODE='auto'
    RUN_DIR=''
    RUN_MAX_SECONDS=0
    require_commands() { return 0; }
    discover_ipv4() { parse_cloudflare_trace "$FIXTURES/sources/cloudflare-trace.txt"; }
    discover_ipv6() { jq -cn '{source:"ipify_ipv6",status:"unavailable",error:"offline fixture has no IPv6 path"}'; }
    collect_ipwho() {
      printf 'suppressed fixture collector diagnostic\n' >&2
      parse_ipwho "$FIXTURES/sources/ipwho-success.json"
    }
    collect_ripestat() { parse_ripe_network "$FIXTURES/sources/ripe-network-success.json"; }
    collect_cymru() { parse_cymru_txt '64496 | 203.0.113.0/24 | US | arin | 2013-09-10'; }
    collect_rdap() { parse_rdap "$FIXTURES/sources/rdap-success.json"; }
    collect_proxycheck() { parse_proxycheck "$1" "$FIXTURES/sources/proxycheck-hosting.json"; }
    collect_tor() { parse_tor_exit_list "$1" "$FIXTURES/sources/tor-exits.txt"; }
    check_ptr() { jq -cn --arg ip "$1" '{source:"ptr",status:"ok",ip:$ip,hostnames:["fixture.example.test"],forward_confirmed:true,forward_status:"confirmed"}'; }
    check_dnsbl() {
      jq -cn '[
        {name:"SBL",operator:"Spamhaus",zone:"zen.spamhaus.org",status:"clean",weight:5,codes:[],reason:null},
        {name:"CSS",operator:"Spamhaus",zone:"zen.spamhaus.org",status:"clean",weight:4,codes:[],reason:null},
        {name:"XBL",operator:"Spamhaus",zone:"zen.spamhaus.org",status:"clean",weight:4,codes:[],reason:null},
        {name:"GBUdb Truncate",operator:"GBUdb",zone:"truncate.gbudb.net",status:"clean",weight:5,codes:[],reason:null},
        {name:"Mailspike",operator:"Mailspike",zone:"z.mailspike.net",status:"clean",weight:4,codes:[],reason:null},
        {name:"SpamCop",operator:"SpamCop",zone:"bl.spamcop.net",status:"clean",weight:3,codes:[],reason:null},
        {name:"PSBL",operator:"PSBL",zone:"psbl.surriel.com",status:"clean",weight:2,codes:[],reason:null},
        {name:"blocklist.de",operator:"blocklist.de",zone:"bl.blocklist.de",status:"clean",weight:1,codes:[],reason:null}
      ]'
    }
    check_smtp25() { jq -cn '{source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"available",reason:"offline fixture",exit_status:0}'; }
    check_streaming_services() {
      netflix=$(fixture_service_result netflix 'https://www.netflix.com/')
      youtube=$(fixture_service_result youtube 'https://www.youtube.com/watch')
      jq -cn --argjson netflix "$netflix" --argjson youtube "$youtube" '{netflix:$netflix,youtube:$youtube}'
    }
    check_ai_services() {
      chatgpt=$(fixture_service_result chatgpt 'https://chatgpt.com/')
      gemini=$(fixture_service_result gemini 'https://gemini.google.com/app')
      grok=$(fixture_service_result grok 'https://grok.com/chat')
      claude=$(fixture_service_result claude 'https://claude.ai/')
      jq -cn \
        --argjson chatgpt "$chatgpt" \
        --argjson gemini "$gemini" \
        --argjson grok "$grok" \
        --argjson claude "$claude" \
        '{chatgpt:$chatgpt,gemini:$gemini,grok:$grok,claude:$claude}'
    }
    check_neighbors() {
      jq -cn '{source:"neighbors",subnet:"203.0.113.0/24",status:"clean",reason:"offline fixture clean",tor:{status:"ok",other_exits_count:0,sample_ips:[]},dnsbl:{status:"ok",healthy_zones:["bl.spamcop.net"],sampled_count:12,checked_count:12,listed_count:0,high_risk_listed_count:0,clean_count:12,unknown_count:0,listed_ratio:0,by_dataset:{},listed_neighbors:[]}}'
    }
    curl() { : > "$FIXTURE_NETWORK_MARKER"; return 99; }
    dig() { : > "$FIXTURE_NETWORK_MARKER"; return 99; }
    check_service() { : > "$FIXTURE_NETWORK_MARKER"; return 99; }
    case "${FIXTURE_RENDERER_FAILURE:-}" in
      json) render_json() { return 42; } ;;
      text) render_text() { return 43; } ;;
    esac
    case "$requested_mode" in
      json) main --json ;;
      text) main --no-color ;;
      *) return 64 ;;
    esac
  )
}

run_fixture_report() {
  run_fixture_main json
}

test_task7_full_fixture_orchestration() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-fixture-test.XXXXXX") || return 1
  FIXTURE_NETWORK_MARKER="$tmp/network-called"
  export FIXTURE_NETWORK_MARKER
  report=$(run_fixture_report 2> "$tmp/json.stderr")
  report_status=$?
  assert_status "$report_status" 0 'full fixture production orchestration exits zero'
  assert_single_json_object "$report" 'fixture full report is valid JSON'
  assert_jq "$report" 'keys | sort | join(",")' 'ai,dnsbl,mail,meta,neighbors,network,reputation,sources,streaming,summary' 'full fixture report has fixed top-level keys'
  assert_jq "$report" '.meta.version' '0.1.0' 'full report keeps the script version'
  assert_jq "$report" '.network.ipv4' '203.0.113.109' 'full report keeps discovered IPv4'
  assert_jq "$report" '.network.ipv6 == null' 'true' 'IPv6 unavailable keeps a null public address'
  assert_jq "$report" '.network.ipv6_status' 'unavailable' 'IPv6 unavailable remains explicitly represented'
  assert_jq "$report" '.summary.grade' 'good' 'full fixture report computes good grade'
  assert_jq "$report" '.sources | keys | sort | join(",")' 'consistency,cymru,ipwho,proxycheck,public_ipv4,public_ipv6,rdap,ripe,tor_project' 'full report includes every normalized public source'
  assert_jq "$report" '.sources.consistency.asn_consistent' 'true' 'full report includes ownership consistency'
  assert_jq "$report" '.reputation | keys | sort | join(",")' 'dnsbl_score,ptr' 'full report includes PTR and DNSBL score'
  assert_jq "$report" '.dnsbl | length' '8' 'full report includes all DNSBL datasets'
  assert_jq "$report" '.mail.status' 'available' 'full report includes mail status'
  assert_jq "$report" '.streaming | keys | sort | join(",")' 'netflix,youtube' 'full report includes streaming services'
  assert_jq "$report" '.ai | keys | sort | join(",")' 'chatgpt,claude,gemini,grok' 'full report includes all AI services'
  assert_jq "$report" '[.streaming.netflix,.streaming.youtube,.ai.chatgpt,.ai.gemini,.ai.grok,.ai.claude] | all(.[]; .status == "normal_flow")' 'true' 'all fixture service sections survive orchestration'
  if [ ! -e "$FIXTURE_NETWORK_MARKER" ]; then pass 'full fixture orchestration makes no live network request'; else fail 'full fixture orchestration makes no live network request'; fi
  if [ ! -s "$tmp/json.stderr" ]; then pass 'collector diagnostics do not leak during JSON fixture orchestration'; else fail "collector diagnostics do not leak during JSON fixture orchestration: got <$(cat "$tmp/json.stderr")>"; fi
  rm -rf "$tmp"
}

test_task7_parallel_scheduler() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-parallel-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/state"
  printf '0\n' > "$tmp/state/active"
  printf '0\n' > "$tmp/state/max"
  : > "$tmp/state/invocations"
  : > "$tmp/state/waits"
  (
    RUN_DIR="$tmp/run"
    SCHEDULER_STATE="$tmp/state"
    WAIT_LOG="$tmp/state/waits"
    scheduler_lock() {
      while ! mkdir "$SCHEDULER_STATE/lock" 2>/dev/null; do sleep 0.01; done
    }
    scheduler_unlock() { rmdir "$SCHEDULER_STATE/lock"; }
    scheduler_payload() {
      scheduler_name=$1
      case "$scheduler_name" in
        dnsbl) jq -cn '[]' ;;
        ptr) jq -cn '{source:"ptr",status:"none",hostnames:[],forward_confirmed:false}' ;;
        mail) jq -cn '{source:"smtp25",status:"untested",reason:"fixture"}' ;;
        streaming)
          jq -cn '{netflix:{service:"netflix",status:"failed",http_code:0,final_url:"",reason:"fixture"},youtube:{service:"youtube",status:"failed",http_code:0,final_url:"",reason:"fixture"}}'
          ;;
        ai)
          jq -cn '{chatgpt:{service:"chatgpt",status:"failed",http_code:0,final_url:"",reason:"fixture"},gemini:{service:"gemini",status:"failed",http_code:0,final_url:"",reason:"fixture"},grok:{service:"grok",status:"failed",http_code:0,final_url:"",reason:"fixture"},claude:{service:"claude",status:"failed",http_code:0,final_url:"",reason:"fixture"}}'
          ;;
        *) jq -cn --arg source "$scheduler_name" '{source:$source,status:"ok"}' ;;
      esac
    }
    scheduler_collector() {
      scheduler_name=$1
      scheduler_lock
      scheduler_active=$(sed -n '1p' "$SCHEDULER_STATE/active")
      scheduler_active=$((scheduler_active + 1))
      printf '%s\n' "$scheduler_active" > "$SCHEDULER_STATE/active"
      scheduler_max=$(sed -n '1p' "$SCHEDULER_STATE/max")
      if [ "$scheduler_active" -gt "$scheduler_max" ]; then printf '%s\n' "$scheduler_active" > "$SCHEDULER_STATE/max"; fi
      printf '%s\n' "$scheduler_name" >> "$SCHEDULER_STATE/invocations"
      scheduler_unlock
      sleep 0.08
      scheduler_lock
      scheduler_active=$(sed -n '1p' "$SCHEDULER_STATE/active")
      printf '%s\n' $((scheduler_active - 1)) > "$SCHEDULER_STATE/active"
      scheduler_unlock
      scheduler_payload "$scheduler_name"
    }
    collect_ipwho() { scheduler_collector ipwho; }
    collect_ripestat() { scheduler_collector ripe; }
    collect_cymru() { scheduler_collector cymru; }
    collect_rdap() { scheduler_collector rdap; }
    collect_proxycheck() { scheduler_collector proxycheck; }
    collect_tor() { scheduler_collector tor_project; }
    check_ptr() { scheduler_collector ptr; }
    check_dnsbl() { scheduler_collector dnsbl; }
    check_smtp25() { scheduler_collector mail; }
    check_streaming_services() { scheduler_collector streaming; }
    check_ai_services() { scheduler_collector ai; }
    check_neighbors() { scheduler_collector neighbors; }
    wait() {
      printf '%s\n' "$1" >> "$WAIT_LOG"
      builtin wait "$@"
    }
    run_parallel_collectors '203.0.113.109'
    scheduler_status=$?
    : > "$SCHEDULER_STATE/launched-pids"
    for scheduler_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$scheduler_pid" >> "$SCHEDULER_STATE/launched-pids"; done
    : > "$SCHEDULER_STATE/accounted-pids"
    for scheduler_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$scheduler_pid" >> "$SCHEDULER_STATE/accounted-pids"; done
    exit "$scheduler_status"
  )
  scheduler_status=$?
  assert_status "$scheduler_status" 0 'bounded collector scheduler exits zero'
  max_active=$(sed -n '1p' "$tmp/state/max")
  if [ "$max_active" -le 6 ]; then pass 'collector scheduler never exceeds six active jobs'; else fail "collector scheduler never exceeds six active jobs: got $max_active"; fi
  if [ "$max_active" -gt 1 ]; then pass 'collector scheduler runs more than one job concurrently'; else fail "collector scheduler runs more than one job concurrently: got $max_active"; fi
  result_count=$(find "$tmp/run/results" -type f -name '*.json' | wc -l | tr -d ' ')
  if [ "$result_count" = '12' ]; then pass 'scheduler writes exactly the twelve expected result files'; else fail "scheduler writes exactly the twelve expected result files: got $result_count"; fi
  for expected_name in ipwho ripe cymru rdap proxycheck tor_project ptr dnsbl mail streaming ai neighbors; do
    invocation_count=$(grep -Fxc "$expected_name" "$tmp/state/invocations" || true)
    if [ "$invocation_count" = '1' ]; then pass "collector $expected_name runs exactly once"; else fail "collector $expected_name runs exactly once: got $invocation_count"; fi
    if [ -f "$tmp/run/results/$expected_name.json" ]; then pass "collector $expected_name owns its expected result file"; else fail "collector $expected_name owns its expected result file"; fi
  done
  wait_count=$(wc -l < "$tmp/state/waits" | tr -d ' ')
  if [ "$wait_count" = '12' ]; then pass 'scheduler waits and reaps every collector PID'; else fail "scheduler waits and reaps every collector PID: got $wait_count"; fi
  sort -u "$tmp/state/launched-pids" > "$tmp/state/launched-pids.unique"
  sort -u "$tmp/state/accounted-pids" > "$tmp/state/accounted-pids.unique"
  launched_pid_count=$(wc -l < "$tmp/state/launched-pids.unique" | tr -d ' ')
  accounted_pid_count=$(wc -l < "$tmp/state/accounted-pids.unique" | tr -d ' ')
  if [ "$launched_pid_count" = '12' ]; then pass 'normal scheduler records twelve unique launched PIDs'; else fail "normal scheduler records twelve unique launched PIDs: got $launched_pid_count"; fi
  if [ "$accounted_pid_count" = '12' ]; then pass 'normal scheduler records twelve unique accounted PIDs'; else fail "normal scheduler records twelve unique accounted PIDs: got $accounted_pid_count"; fi
  if cmp -s "$tmp/state/launched-pids.unique" "$tmp/state/accounted-pids.unique"; then pass 'normal scheduler launched and accounted PID sets are identical'; else fail 'normal scheduler launched and accounted PID sets are identical'; fi
  rm -rf "$tmp"
}

test_task7_result_normalization_and_continuation() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-normalize-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results"
  (
    RUN_DIR="$tmp/run"
    collect_ipwho() { jq -cn '{source:"ipwho.is",status:"ok"}'; return 7; }
    collect_ripestat() { :; }
    collect_cymru() { printf 'not-json\n'; }
    collect_rdap() { printf '{}\n[]\n'; }
    collect_proxycheck() { jq -cn '[]'; }
    collect_tor() { jq -cn '{source:"tor_project",status:"ok",is_tor_exit:false}'; }
    check_ptr() { jq -cn '{source:"ptr",status:"none",hostnames:[],forward_confirmed:false}'; }
    check_dnsbl() { jq -cn '{}'; }
    check_smtp25() { :; }
    check_streaming_services() { jq -cn 'null'; }
    check_ai_services() {
      sleep 0.02
      jq -cn '{chatgpt:{service:"chatgpt",status:"failed",http_code:0,final_url:"",reason:"fixture"},gemini:{service:"gemini",status:"failed",http_code:0,final_url:"",reason:"fixture"},grok:{service:"grok",status:"failed",http_code:0,final_url:"",reason:"fixture"},claude:{service:"claude",status:"failed",http_code:0,final_url:"",reason:"fixture"}}'
    }
    check_neighbors() { printf 'broken-neighbors\n'; }
    run_parallel_collectors '203.0.113.109'
    validate_all_result_files
  )
  normalize_status=$?
  assert_status "$normalize_status" 0 'collector validation continues after child failures'
  assert_jq "$(cat "$tmp/run/results/ipwho.json" 2>/dev/null)" '.status' 'error' 'nonzero collector becomes a canonical error'
  assert_jq "$(cat "$tmp/run/results/ipwho.json" 2>/dev/null)" '.error' 'collector failed' 'nonzero collector uses the fixed failure message'
  assert_jq "$(cat "$tmp/run/results/ripe.json" 2>/dev/null)" '.error' 'invalid collector JSON' 'empty collector output becomes a canonical error'
  assert_jq "$(cat "$tmp/run/results/cymru.json" 2>/dev/null)" '.error' 'invalid collector JSON' 'malformed collector output becomes a canonical error'
  assert_jq "$(cat "$tmp/run/results/rdap.json" 2>/dev/null)" '.error' 'invalid collector JSON' 'multi-value collector output becomes a canonical error'
  assert_jq "$(cat "$tmp/run/results/proxycheck.json" 2>/dev/null)" '.error' 'invalid collector JSON' 'wrong object top-level type becomes a canonical error'
  assert_jq "$(cat "$tmp/run/results/dnsbl.json" 2>/dev/null)" 'type' 'array' 'wrong DNSBL top-level type normalizes back to an array'
  assert_jq "$(cat "$tmp/run/results/dnsbl.json" 2>/dev/null)" '.[0].status' 'unknown' 'invalid DNSBL collector remains represented as unknown'
  assert_jq "$(cat "$tmp/run/results/mail.json" 2>/dev/null)" '.status' 'untested' 'empty mail collector remains represented'
  assert_jq "$(cat "$tmp/run/results/streaming.json" 2>/dev/null)" '[.netflix.status,.youtube.status] | join(",")' 'failed,failed' 'invalid streaming aggregate keeps both services represented'
  assert_jq "$(cat "$tmp/run/results/ai.json" 2>/dev/null)" 'keys | sort | join(",")' 'chatgpt,claude,gemini,grok' 'second-batch AI collector completes after first-batch failure'
  for normalized_name in ipwho ripe cymru rdap proxycheck tor_project ptr dnsbl mail streaming ai neighbors; do
    expected_type=object
    [ "$normalized_name" = 'dnsbl' ] && expected_type=array
    if jq -e -s --arg expected "$expected_type" 'length == 1 and (.[0] | type) == $expected' "$tmp/run/results/$normalized_name.json" >/dev/null 2>&1; then
      pass "normalized $normalized_name result is exactly one expected JSON value"
    else
      fail "normalized $normalized_name result is exactly one expected JSON value"
    fi
  done
  rm -rf "$tmp"
}

test_task7_result_name_safety() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-name-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results"
  (
    RUN_DIR="$tmp/run"
    write_result '../escape' '{}'
  )
  traversal_status=$?
  if [ "$traversal_status" -ne 0 ]; then pass 'result writer rejects path traversal names'; else fail 'result writer rejects path traversal names'; fi
  if [ ! -e "$tmp/run/escape.json" ] && [ ! -e "$tmp/escape.json" ]; then pass 'rejected result name creates no traversal file'; else fail 'rejected result name creates no traversal file'; fi
  (
    RUN_DIR="$tmp/run"
    write_result ipwho '{"source":"first","status":"ok"}'
  )
  first_status=$?
  assert_status "$first_status" 0 'result writer accepts an exact allowlisted name'
  (
    RUN_DIR="$tmp/run"
    write_result ipwho '{"source":"second","status":"ok"}'
  )
  collision_status=$?
  if [ "$collision_status" -ne 0 ]; then pass 'result writer rejects an existing-name collision'; else fail 'result writer rejects an existing-name collision'; fi
  assert_jq "$(cat "$tmp/run/results/ipwho.json" 2>/dev/null)" '.source' 'first' 'collision rejection preserves the first result'
  rm -rf "$tmp"
}

test_task7_main_order_and_failures() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-main-test.XXXXXX") || return 1
  : > "$tmp/order.log"
  (
    ORDER_LOG="$tmp/order.log"
    parse_args() { printf 'parse\n' >> "$ORDER_LOG"; OUTPUT_MODE=json; COLOR_MODE=never; return 0; }
    require_commands() { printf 'dependencies\n' >> "$ORDER_LOG"; return 0; }
    RUN_MAX_SECONDS=0
    init_runtime() { printf 'runtime\n' >> "$ORDER_LOG"; RUN_DIR="$tmp/run"; mkdir -p "$RUN_DIR/results"; return 0; }
    discover_ipv4() { printf 'ipv4\n' >> "$ORDER_LOG"; jq -cn '{source:"fixture",status:"ok",ip:"203.0.113.109"}'; }
    discover_ipv6() { printf 'ipv6\n' >> "$ORDER_LOG"; jq -cn '{source:"fixture6",status:"unavailable"}'; }
    run_parallel_collectors() { printf 'collectors\n' >> "$ORDER_LOG"; return 0; }
    validate_all_result_files() { printf 'validate\n' >> "$ORDER_LOG"; return 0; }
    build_aggregate() { printf 'aggregate\n' >> "$ORDER_LOG"; jq -cn '{meta:{version:"0.1.0"}}' > "$3"; }
    assemble_report() { printf 'report\n' >> "$ORDER_LOG"; jq -cn '{meta:{version:"0.1.0"},network:{},sources:{},reputation:{},dnsbl:[],mail:{},streaming:{},ai:{},summary:{grade:"average"}}'; }
    render_json() { printf 'renderer\n' >> "$ORDER_LOG"; cat "$1"; }
    main --json
  ) > "$tmp/order.out" 2> "$tmp/order.err"
  order_status=$?
  assert_status "$order_status" 0 'main ordered path exits zero'
  expected_order='parse
dependencies
runtime
ipv4
ipv6
collectors
validate
aggregate
report
renderer'
  actual_order=$(cat "$tmp/order.log")
  if [ "$actual_order" = "$expected_order" ]; then pass 'main follows the exact required orchestration order'; else fail "main follows the exact required orchestration order: got <$actual_order>"; fi

  (
    OUTPUT_MODE=text; COLOR_MODE=auto; RUN_DIR=''
    INIT_MARKER="$tmp/dependency-init-called"
    require_commands() { return 1; }
    init_runtime() { : > "$INIT_MARKER"; return 0; }
    main --json
  ) > "$tmp/dependency.out" 2> "$tmp/dependency.err"
  dependency_status=$?
  if [ "$dependency_status" -ne 0 ]; then pass 'dependency failure propagates nonzero'; else fail 'dependency failure propagates nonzero'; fi
  dependency_json=$(cat "$tmp/dependency.out")
  assert_single_json_object "$dependency_json" 'dependency failure emits exactly one fatal JSON object'
  assert_jq "$dependency_json" '.error.code' 'dependency_failure' 'dependency failure uses the fixed fatal code'
  assert_contains "$(cat "$tmp/dependency.err")" '依赖检查失败' 'dependency failure is clear on stderr'
  if [ ! -e "$tmp/dependency-init-called" ]; then pass 'dependency failure stops before runtime initialization'; else fail 'dependency failure stops before runtime initialization'; fi

  (
    OUTPUT_MODE=text; COLOR_MODE=auto; RUN_DIR=''
    DISCOVERY_MARKER="$tmp/init-discovery-called"
    require_commands() { return 0; }
    init_runtime() { return 1; }
    discover_ipv4() { : > "$DISCOVERY_MARKER"; }
    main --json
  ) > "$tmp/init.out" 2> "$tmp/init.err"
  init_status=$?
  if [ "$init_status" -ne 0 ]; then pass 'runtime initialization failure propagates nonzero'; else fail 'runtime initialization failure propagates nonzero'; fi
  init_json=$(cat "$tmp/init.out")
  assert_single_json_object "$init_json" 'runtime initialization failure emits exactly one fatal JSON object'
  assert_jq "$init_json" '.error.code' 'runtime_init_failure' 'runtime initialization failure uses the fixed fatal code'
  assert_contains "$(cat "$tmp/init.err")" '运行环境初始化失败' 'runtime initialization failure is clear on stderr'
  if [ ! -e "$tmp/init-discovery-called" ]; then pass 'runtime initialization failure stops before discovery'; else fail 'runtime initialization failure stops before discovery'; fi
  rm -rf "$tmp"
}

run_runtime_init_fault_fixture() (
  failure_stage=$1
  failure_root=$2
  path_file="$failure_root/$failure_stage.path"
  state_file="$failure_root/$failure_stage.state"
  RUN_DIR=''
  CANCEL_REQUESTED=0
  CANCEL_STATUS=0
  ACTIVE_COLLECTOR_PIDS=''
  STARTED_COLLECTOR_PIDS=''
  ACCOUNTED_COLLECTOR_PIDS=''

  mktemp() {
    created_runtime_path=$(command mktemp "$@") || return $?
    printf '%s\n' "$created_runtime_path" > "$path_file"
    printf '%s\n' "$created_runtime_path"
  }
  case "$failure_stage" in
    mkdir)
      mkdir() { return 71; }
      ;;
    chmod)
      chmod() { return 72; }
      ;;
    authorization)
      collector_authorization_path() {
        printf '%s/collector-authorization/blocked\n' "$RUN_DIR"
      }
      ;;
    *)
      return 64
      ;;
  esac

  if init_runtime; then
    init_status=0
  else
    init_status=$?
  fi
  created_runtime_path=$(sed -n '1p' "$path_file" 2>/dev/null)
  if [ -n "$created_runtime_path" ] && { [ -e "$created_runtime_path" ] || [ -L "$created_runtime_path" ]; }; then
    runtime_exists_after_failure=yes
  else
    runtime_exists_after_failure=no
  fi
  printf '%s|%s\n' "$init_status" "$runtime_exists_after_failure" > "$state_file"
  return 0
)

test_final_review_f5_partial_runtime_init_rollback() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-final-f5-test.XXXXXX") || return 1

  for failure_stage in mkdir chmod authorization; do
    run_runtime_init_fault_fixture "$failure_stage" "$tmp" 2> "$tmp/$failure_stage.err"
    fixture_status=$?
    assert_status "$fixture_status" 0 "F-5 $failure_stage fault fixture completes"
    created_runtime_path=$(sed -n '1p' "$tmp/$failure_stage.path" 2>/dev/null)
    if [ -n "$created_runtime_path" ] && [ "$created_runtime_path" != "$tmp" ]; then pass "F-5 $failure_stage captures the unique task-owned runtime path"; else fail "F-5 $failure_stage captures the unique task-owned runtime path"; fi
    init_state=$(sed -n '1p' "$tmp/$failure_stage.state" 2>/dev/null)
    init_status=${init_state%%|*}
    runtime_exists_after_failure=${init_state#*|}
    if [ "$init_status" -ne 0 ] 2>/dev/null; then pass "F-5 $failure_stage setup failure propagates nonzero"; else fail "F-5 $failure_stage setup failure propagates nonzero: got $init_status"; fi
    if [ "$runtime_exists_after_failure" = no ]; then pass "F-5 $failure_stage rollback completes before init_runtime returns"; else fail "F-5 $failure_stage rollback completes before init_runtime returns"; fi
    if [ -n "$created_runtime_path" ] && [ ! -e "$created_runtime_path" ] && [ ! -L "$created_runtime_path" ]; then pass "F-5 $failure_stage leaves no task-owned runtime directory"; else fail "F-5 $failure_stage leaves no task-owned runtime directory"; fi
    [ -z "$created_runtime_path" ] || rm -rf "$created_runtime_path"
  done

  preexisting_path="$tmp/preexisting"
  mkdir -p "$preexisting_path"
  (
    RUN_DIR="$preexisting_path"
    mktemp() { return 73; }
    if init_runtime; then
      printf '0\n'
    else
      printf '%s\n' "$?"
    fi
  ) > "$tmp/mktemp-failure.status" 2> "$tmp/mktemp-failure.err"
  mktemp_failure_status=$(sed -n '1p' "$tmp/mktemp-failure.status")
  if [ "$mktemp_failure_status" -ne 0 ] 2>/dev/null; then pass 'F-5 mktemp failure propagates nonzero'; else fail "F-5 mktemp failure propagates nonzero: got $mktemp_failure_status"; fi
  if [ -d "$preexisting_path" ] && [ ! -L "$preexisting_path" ]; then pass 'F-5 mktemp failure never removes a pre-existing RUN_DIR path'; else fail 'F-5 mktemp failure never removes a pre-existing RUN_DIR path'; fi

  rm -rf "$tmp"
}

run_main_failure_fixture() (
  failure_stage=$1
  requested_mode=$2
  failure_root=$3
  OUTPUT_MODE='text'
  COLOR_MODE='auto'
  RUN_DIR=''
  RUN_MAX_SECONDS=0
  CANCEL_REQUESTED=0
  CANCEL_STATUS=0
  ACTIVE_COLLECTOR_PIDS=''
  STARTED_COLLECTOR_PIDS=''
  ACCOUNTED_COLLECTOR_PIDS=''
  WATCHDOG_PID=''

  if [ "$failure_stage" = 'dependency' ]; then
    jq() { return 127; }
    require_commands() { jq >/dev/null 2>&1; return 1; }
  else
    require_commands() { return 0; }
  fi
  init_runtime() {
    [ "$failure_stage" = 'runtime' ] && return 1
    RUN_DIR="$failure_root/run-$failure_stage-$requested_mode"
    mkdir -p "$RUN_DIR/results"
    if [ "$failure_stage" = 'report_write' ]; then
      mkdir -p "$RUN_DIR/report.json"
    fi
    return 0
  }
  discover_ipv4() { jq -cn '{source:"fixture",status:"ok",ip:"203.0.113.109"}'; }
  discover_ipv6() { jq -cn '{source:"fixture6",status:"unavailable"}'; }
  run_parallel_collectors() {
    if [ "$failure_stage" = 'signal' ]; then
      handle_cancellation INT
      return 130
    fi
    [ "$failure_stage" = 'scheduler' ] && return 37
    return 0
  }
  validate_all_result_files() { [ "$failure_stage" != 'validation' ]; }
  build_aggregate() {
    [ "$failure_stage" = 'aggregate' ] && return 1
    jq -cn '{}' > "$3"
  }
  assemble_report() {
    if [ "$failure_stage" = 'report_assembly' ]; then
      printf '{"partial":'
      return 1
    fi
    jq -cn '{meta:{version:"0.1.0"},network:{},sources:{},reputation:{},dnsbl:[],mail:{},streaming:{},ai:{},summary:{grade:"average"}}'
  }
  render_json() {
    if [ "$failure_stage" = 'renderer' ]; then
      printf 'PARTIAL_RENDER_GARBAGE'
      return 42
    fi
    cat "$1"
  }
  render_text() {
    if [ "$failure_stage" = 'renderer' ]; then
      printf 'PARTIAL_TEXT_GARBAGE'
      return 43
    fi
    printf 'fixture text report\n'
  }

  case "$requested_mode" in
    json) main --json ;;
    text) main --no-color ;;
    *) return 64 ;;
  esac
)

test_final_review_f1_fatal_contract() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-final-f1-test.XXXXXX") || return 1
  for failure_case in \
    'dependency|1|dependency_failure|依赖检查失败' \
    'runtime|1|runtime_init_failure|运行环境初始化失败' \
    'scheduler|37|scheduler_failure|并发采集调度失败' \
    'validation|1|result_validation_failure|采集结果验证失败' \
    'aggregate|1|aggregate_failure|综合结果组装失败' \
    'report_assembly|1|report_assembly_failure|最终报告组装失败' \
    'report_write|1|report_write_failure|最终报告写入失败' \
    'renderer|42|renderer_failure|最终报告渲染失败'; do
    failure_stage=${failure_case%%|*}
    failure_remainder=${failure_case#*|}
    expected_status=${failure_remainder%%|*}
    failure_remainder=${failure_remainder#*|}
    expected_code=${failure_remainder%%|*}
    expected_message=${failure_remainder#*|}

    run_main_failure_fixture "$failure_stage" json "$tmp" > "$tmp/$failure_stage.json.out" 2> "$tmp/$failure_stage.json.err"
    actual_status=$?
    assert_status "$actual_status" "$expected_status" "F-1 JSON $failure_stage preserves the expected status"
    fatal_output=$(cat "$tmp/$failure_stage.json.out")
    assert_single_json_object "$fatal_output" "F-1 JSON $failure_stage emits exactly one object"
    assert_jq "$fatal_output" 'keys | sort | join(",")' 'error,meta' "F-1 JSON $failure_stage uses the fixed fatal schema"
    assert_jq "$fatal_output" '.error.code' "$expected_code" "F-1 JSON $failure_stage uses the allowlisted code"
    assert_jq "$fatal_output" '.error.message' "$expected_message" "F-1 JSON $failure_stage uses the allowlisted message"
    fatal_lines=$(awk 'END {print NR}' "$tmp/$failure_stage.json.out")
    if [ "$fatal_lines" = '1' ]; then pass "F-1 JSON $failure_stage is one compact line"; else fail "F-1 JSON $failure_stage is one compact line: got $fatal_lines"; fi
    assert_not_contains "$fatal_output" 'PARTIAL_' "F-1 JSON $failure_stage leaks no buffered partial output"
    assert_contains "$(cat "$tmp/$failure_stage.json.err")" "$expected_message" "F-1 JSON $failure_stage keeps its diagnostic on stderr"
  done

  for text_case in \
    'dependency|1|依赖检查失败' \
    'runtime|1|运行环境初始化失败' \
    'scheduler|37|并发采集调度失败' \
    'validation|1|采集结果验证失败' \
    'aggregate|1|综合结果组装失败' \
    'report_assembly|1|最终报告组装失败' \
    'report_write|1|最终报告写入失败' \
    'renderer|43|最终报告渲染失败'; do
    failure_stage=${text_case%%|*}
    failure_remainder=${text_case#*|}
    expected_status=${failure_remainder%%|*}
    expected_message=${failure_remainder#*|}
    run_main_failure_fixture "$failure_stage" text "$tmp" > "$tmp/$failure_stage.text.out" 2> "$tmp/$failure_stage.text.err"
    actual_status=$?
    assert_status "$actual_status" "$expected_status" "F-1 text $failure_stage preserves the expected status"
    if [ ! -s "$tmp/$failure_stage.text.out" ]; then pass "F-1 text $failure_stage keeps stdout empty"; else fail "F-1 text $failure_stage keeps stdout empty: got <$(cat "$tmp/$failure_stage.text.out")>"; fi
    assert_contains "$(cat "$tmp/$failure_stage.text.err")" "$expected_message" "F-1 text $failure_stage keeps the fatal diagnostic on stderr"
  done

  run_main_failure_fixture signal json "$tmp" > "$tmp/signal.out" 2> "$tmp/signal.err"
  signal_status=$?
  assert_status "$signal_status" 130 'F-1 signal path preserves INT status'
  if [ ! -s "$tmp/signal.out" ] && [ ! -s "$tmp/signal.err" ]; then pass 'F-1 signal path emits no partial or fatal output'; else fail 'F-1 signal path emits no partial or fatal output'; fi
  rm -rf "$tmp"
}

test_task7_main_json_text_fatal_and_renderer_paths() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-output-test.XXXXXX") || return 1
  FIXTURE_NETWORK_MARKER="$tmp/network-called"
  export FIXTURE_NETWORK_MARKER
  text_output=$(run_fixture_main text 2> "$tmp/text.stderr")
  text_status=$?
  assert_status "$text_status" 0 'text main path exits zero'
  assert_contains "$text_output" 'IP 质量检测报告' 'text main path selects the Chinese renderer'
  assert_contains "$text_output" '综合评级：良好' 'text main path renders the computed grade'
  assert_contains "$text_output" 'ASN：64496' 'text main path shows the discovered ASN'
  assert_contains "$text_output" '前缀：203.0.*.*/24' 'text main path masks routing prefix by default'
  assert_contains "$text_output" 'PTR：存在，正向确认（fixture.example.test）' 'text main path shows the PTR hostname'
  assert_not_contains "$text_output" '"meta"' 'text main path emits no JSON fragments'
  escape_character=$(printf '\033')
  assert_not_contains "$text_output" "$escape_character" '--no-color flows into text rendering'

  FIXTURE_RENDERER_FAILURE=json
  export FIXTURE_RENDERER_FAILURE
  failed_json_output=$(run_fixture_main json 2> "$tmp/renderer-json.stderr")
  failed_json_status=$?
  if [ "$failed_json_status" = '42' ]; then pass 'JSON renderer failure status propagates from main'; else fail "JSON renderer failure status propagates from main: got $failed_json_status"; fi
  assert_single_json_object "$failed_json_output" 'JSON renderer failure emits one fatal object without partial stdout'
  assert_jq "$failed_json_output" '.error.code' 'renderer_failure' 'JSON renderer failure uses the fixed fatal code'
  FIXTURE_RENDERER_FAILURE=text
  export FIXTURE_RENDERER_FAILURE
  failed_text_output=$(run_fixture_main text 2> "$tmp/renderer-text.stderr")
  failed_text_status=$?
  if [ "$failed_text_status" = '43' ]; then pass 'text renderer failure status propagates from main'; else fail "text renderer failure status propagates from main: got $failed_text_status"; fi
  if [ -z "$failed_text_output" ]; then pass 'text renderer failure emits no partial stdout'; else fail 'text renderer failure emits no partial stdout'; fi
  unset FIXTURE_RENDERER_FAILURE

  (
    OUTPUT_MODE=text; COLOR_MODE=auto; RUN_DIR=''; RUN_MAX_SECONDS=0
    require_commands() { return 0; }
    init_runtime() { RUN_DIR="$tmp/fatal-json-run"; mkdir -p "$RUN_DIR/results"; return 0; }
    discover_ipv4() { printf 'discovery diagnostic\n' >&2; jq -cn '{source:"fixture",status:"error",error:"missing"}'; return 9; }
    main --json
  ) > "$tmp/fatal-json.out" 2> "$tmp/fatal-json.err"
  fatal_json_status=$?
  assert_status "$fatal_json_status" 1 'missing or invalid IPv4 exits one in JSON mode'
  fatal_json=$(cat "$tmp/fatal-json.out")
  assert_single_json_object "$fatal_json" 'fatal JSON stdout is exactly one object'
  assert_jq "$fatal_json" 'keys | sort | join(",")' 'error,meta' 'fatal JSON has only meta and error sections'
  assert_jq "$fatal_json" '.meta.version' '0.1.0' 'fatal JSON keeps the script version'
  assert_jq "$fatal_json" '.error.code' 'no_public_ipv4' 'fatal JSON uses the fixed error code'
  assert_jq "$fatal_json" '.error.message' '无法取得有效公网 IPv4' 'fatal JSON uses the fixed safe message'
  fatal_json_lines=$(awk 'END {print NR}' "$tmp/fatal-json.out")
  if [ "$fatal_json_lines" = '1' ]; then pass 'fatal JSON is one compact line'; else fail "fatal JSON is one compact line: got $fatal_json_lines"; fi
  assert_not_contains "$fatal_json" 'diagnostic' 'discovery diagnostics never contaminate fatal JSON stdout'

  (
    OUTPUT_MODE=text; COLOR_MODE=auto; RUN_DIR=''; RUN_MAX_SECONDS=0
    require_commands() { return 0; }
    init_runtime() { RUN_DIR="$tmp/fatal-text-run"; mkdir -p "$RUN_DIR/results"; return 0; }
    discover_ipv4() { jq -cn '{source:"fixture",status:"error"}'; }
    main --no-color
  ) > "$tmp/fatal-text.out" 2> "$tmp/fatal-text.err"
  fatal_text_status=$?
  assert_status "$fatal_text_status" 1 'missing IPv4 exits one in text mode'
  if [ ! -s "$tmp/fatal-text.out" ]; then pass 'fatal text mode emits no JSON fragment on stdout'; else fail 'fatal text mode emits no JSON fragment on stdout'; fi
  assert_contains "$(cat "$tmp/fatal-text.err")" '无法取得有效公网 IPv4' 'fatal text mode fails clearly on stderr'
  rm -rf "$tmp"
}

test_task7_signal_cancellation_and_pid_accounting() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-cancel-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/state"
  : > "$tmp/state/starts"
  : > "$tmp/state/completions"
  : > "$tmp/state/wait-attempts"
  (
    RUN_DIR="$tmp/run"
    CANCEL_REQUESTED=0
    CANCEL_STATUS=0
    ACTIVE_COLLECTOR_PIDS=''
    STARTED_COLLECTOR_PIDS=''
    ACCOUNTED_COLLECTOR_PIDS=''
    CANCEL_STATE="$tmp/state"
    cancellation_payload() {
      cancellation_name=$1
      case "$cancellation_name" in
        dnsbl) jq -cn '[]' ;;
        ptr) jq -cn '{source:"ptr",status:"none",hostnames:[],forward_confirmed:false}' ;;
        mail) jq -cn '{source:"smtp25",status:"untested",reason:"fixture"}' ;;
        streaming) jq -cn '{netflix:{service:"netflix",status:"failed",http_code:0,final_url:"",reason:"fixture"},youtube:{service:"youtube",status:"failed",http_code:0,final_url:"",reason:"fixture"}}' ;;
        ai) jq -cn '{chatgpt:{service:"chatgpt",status:"failed",http_code:0,final_url:"",reason:"fixture"},gemini:{service:"gemini",status:"failed",http_code:0,final_url:"",reason:"fixture"},grok:{service:"grok",status:"failed",http_code:0,final_url:"",reason:"fixture"},claude:{service:"claude",status:"failed",http_code:0,final_url:"",reason:"fixture"}}' ;;
        *) jq -cn --arg source "$cancellation_name" '{source:$source,status:"ok"}' ;;
      esac
    }
    cancellation_collector() {
      cancellation_name=$1
      printf '%s\n' "$cancellation_name" >> "$CANCEL_STATE/starts"
      sleep 0.12
      printf '%s\n' "$cancellation_name" >> "$CANCEL_STATE/completions"
      cancellation_payload "$cancellation_name"
    }
    collect_ipwho() { cancellation_collector ipwho; }
    collect_ripestat() { cancellation_collector ripe; }
    collect_cymru() { cancellation_collector cymru; }
    collect_rdap() { cancellation_collector rdap; }
    collect_proxycheck() { cancellation_collector proxycheck; }
    collect_tor() { cancellation_collector tor_project; }
    check_ptr() { cancellation_collector ptr; }
    check_dnsbl() { cancellation_collector dnsbl; }
    check_smtp25() { cancellation_collector mail; }
    check_streaming_services() { cancellation_collector streaming; }
    check_ai_services() { cancellation_collector ai; }
    check_neighbors() { cancellation_collector neighbors; }
    wait() {
      printf '%s\n' "$1" >> "$CANCEL_STATE/wait-attempts"
      if [ ! -e "$CANCEL_STATE/injected" ]; then
        : > "$CANCEL_STATE/injected"
        if command -v handle_cancellation >/dev/null 2>&1; then handle_cancellation INT; fi
        : > "$CANCEL_STATE/cancelled"
        return 130
      fi
      builtin wait "$@"
    }
    run_parallel_collectors '203.0.113.109'
    cancellation_status=$?
    : > "$CANCEL_STATE/launched-pids"
    for cancellation_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$cancellation_pid" >> "$CANCEL_STATE/launched-pids"; done
    : > "$CANCEL_STATE/accounted-pids"
    for cancellation_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$cancellation_pid" >> "$CANCEL_STATE/accounted-pids"; done
    : > "$CANCEL_STATE/still-alive-pids"
    for cancellation_pid in ${STARTED_COLLECTOR_PIDS:-}; do
      if kill -0 "$cancellation_pid" 2>/dev/null; then printf '%s\n' "$cancellation_pid" >> "$CANCEL_STATE/still-alive-pids"; fi
    done
    exit "$cancellation_status"
  )
  cancellation_status=$?
  assert_status "$cancellation_status" 130 'INT cancellation returns the signal-derived scheduler status'
  if grep -Eq '^(ptr|dnsbl|mail|streaming|ai|neighbors)$' "$tmp/state/starts"; then fail 'cancellation prevents every second-batch collector from starting'; else pass 'cancellation prevents every second-batch collector from starting'; fi
  first_batch_completions=$(sort -u "$tmp/state/completions" | wc -l | tr -d ' ')
  if [ "$first_batch_completions" = '6' ]; then pass 'cancellation drains every already-authorized first-batch collector to completion'; else fail "cancellation drains every already-authorized first-batch collector to completion: got $first_batch_completions"; fi
  sort -u "$tmp/state/launched-pids" > "$tmp/state/launched-pids.unique"
  sort -u "$tmp/state/accounted-pids" > "$tmp/state/accounted-pids.unique"
  launched_count=$(wc -l < "$tmp/state/launched-pids.unique" | tr -d ' ')
  accounted_count=$(wc -l < "$tmp/state/accounted-pids.unique" | tr -d ' ')
  if [ "$launched_count" = '6' ]; then pass 'cancellation records exactly the six first-batch launched PIDs'; else fail "cancellation records exactly the six first-batch launched PIDs: got $launched_count"; fi
  if [ "$accounted_count" = '6' ]; then pass 'cancellation accounts for every first-batch PID'; else fail "cancellation accounts for every first-batch PID: got $accounted_count"; fi
  if cmp -s "$tmp/state/launched-pids.unique" "$tmp/state/accounted-pids.unique"; then pass 'cancelled scheduler launched and accounted PID sets are identical'; else fail 'cancelled scheduler launched and accounted PID sets are identical'; fi
  if [ ! -s "$tmp/state/still-alive-pids" ]; then pass 'every cancelled collector PID reaches terminal state before scheduler return'; else fail "every cancelled collector PID reaches terminal state before scheduler return: still alive <$(cat "$tmp/state/still-alive-pids")>"; fi
  first_pid=$(sed -n '1p' "$tmp/state/launched-pids.unique")
  first_pid_waits=$(grep -Fxc "$first_pid" "$tmp/state/wait-attempts" || true)
  if [ "$first_pid_waits" -ge 2 ]; then pass 'trap-interrupted wait is retried before PID accounting'; else fail "trap-interrupted wait is retried before PID accounting: got $first_pid_waits attempts"; fi
  rm -rf "$tmp"
}

test_task7_main_stops_after_cancellation() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-main-cancel-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/state"
  : > "$tmp/state/stages"
  : > "$tmp/state/starts"
  (
    OUTPUT_MODE=text
    COLOR_MODE=auto
    RUN_DIR=''
    MAIN_CANCEL_STATE="$tmp/state"
    require_commands() { return 0; }
    init_runtime() {
      RUN_DIR="$tmp/run"
      CANCEL_REQUESTED=0
      CANCEL_STATUS=0
      ACTIVE_COLLECTOR_PIDS=''
      STARTED_COLLECTOR_PIDS=''
      ACCOUNTED_COLLECTOR_PIDS=''
      return 0
    }
    discover_ipv4() { jq -cn '{source:"fixture",status:"ok",ip:"203.0.113.109"}'; }
    discover_ipv6() { jq -cn '{source:"fixture6",status:"unavailable"}'; }
    main_cancel_payload() { jq -cn --arg source "$1" '{source:$source,status:"ok"}'; }
    main_cancel_collector() {
      printf '%s\n' "$1" >> "$MAIN_CANCEL_STATE/starts"
      sleep 0.08
      main_cancel_payload "$1"
    }
    collect_ipwho() { main_cancel_collector ipwho; }
    collect_ripestat() { main_cancel_collector ripe; }
    collect_cymru() { main_cancel_collector cymru; }
    collect_rdap() { main_cancel_collector rdap; }
    collect_proxycheck() { main_cancel_collector proxycheck; }
    collect_tor() { main_cancel_collector tor_project; }
    check_ptr() { main_cancel_collector ptr; }
    check_dnsbl() { main_cancel_collector dnsbl; }
    check_smtp25() { main_cancel_collector mail; }
    check_streaming_services() { main_cancel_collector streaming; }
    check_ai_services() { main_cancel_collector ai; }
    check_neighbors() { main_cancel_collector neighbors; }
    wait() {
      if [ ! -e "$MAIN_CANCEL_STATE/injected" ]; then
        : > "$MAIN_CANCEL_STATE/injected"
        if command -v handle_cancellation >/dev/null 2>&1; then handle_cancellation INT; fi
        return 130
      fi
      builtin wait "$@"
    }
    validate_all_result_files() { printf 'validate\n' >> "$MAIN_CANCEL_STATE/stages"; return 0; }
    build_aggregate() { printf 'aggregate\n' >> "$MAIN_CANCEL_STATE/stages"; return 0; }
    assemble_report() { printf 'report\n' >> "$MAIN_CANCEL_STATE/stages"; jq -cn '{}'; }
    render_json() { printf 'render\n' >> "$MAIN_CANCEL_STATE/stages"; return 0; }
    main --json
  ) > "$tmp/stdout" 2> "$tmp/stderr"
  main_cancel_status=$?
  assert_status "$main_cancel_status" 130 'main preserves signal-derived cancellation status'
  if [ ! -s "$tmp/state/stages" ]; then pass 'main does not validate aggregate report or render after cancellation'; else fail "main does not validate aggregate report or render after cancellation: got <$(cat "$tmp/state/stages")>"; fi
  if grep -Eq '^(ptr|dnsbl|mail|streaming|ai|neighbors)$' "$tmp/state/starts"; then fail 'main cancellation starts no second-batch collector'; else pass 'main cancellation starts no second-batch collector'; fi
  if [ ! -s "$tmp/stdout" ]; then pass 'cancelled main emits no partial stdout'; else fail "cancelled main emits no partial stdout: got <$(cat "$tmp/stdout")>"; fi
  rm -rf "$tmp"
}

task7_gate_test_collector() {
  printf '%s\n' "$1" >> "$TASK7_GATE_STATE/bodies"
  jq -cn --arg source "$1" '{source:$source,status:"ok"}'
}

test_task7_cancellation_start_gates() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-gate-test.XXXXXX") || return 1

  mkdir -p "$tmp/before/run/results" "$tmp/before/state"
  : > "$tmp/before/state/bodies"
  (
    RUN_DIR="$tmp/before/run"
    TASK7_GATE_STATE="$tmp/before/state"
    CANCEL_REQUESTED=0
    CANCEL_STATUS=0
    ACTIVE_COLLECTOR_PIDS=''
    STARTED_COLLECTOR_PIDS=''
    ACCOUNTED_COLLECTOR_PIDS=''
    collect_ipwho() { task7_gate_test_collector ipwho; }
    collect_ripestat() { task7_gate_test_collector ripe; }
    collect_cymru() { task7_gate_test_collector cymru; }
    collect_rdap() { task7_gate_test_collector rdap; }
    collect_proxycheck() { task7_gate_test_collector proxycheck; }
    collect_tor() { task7_gate_test_collector tor_project; }
    check_ptr() { task7_gate_test_collector ptr; }
    check_dnsbl() { task7_gate_test_collector dnsbl; }
    check_smtp25() { task7_gate_test_collector mail; }
    check_streaming_services() { task7_gate_test_collector streaming; }
    check_ai_services() { task7_gate_test_collector ai; }
    check_neighbors() { task7_gate_test_collector neighbors; }
    handle_cancellation INT
    run_parallel_collectors '203.0.113.109'
    gate_status=$?
    : > "$TASK7_GATE_STATE/launched"
    for gate_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$TASK7_GATE_STATE/launched"; done
    : > "$TASK7_GATE_STATE/accounted"
    for gate_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$TASK7_GATE_STATE/accounted"; done
    exit "$gate_status"
  )
  before_status=$?
  assert_status "$before_status" 130 'cancellation recorded before scheduling returns INT status'
  if [ ! -s "$tmp/before/state/bodies" ]; then pass 'cancellation before scheduling authorizes no collector body'; else fail "cancellation before scheduling authorizes no collector body: got <$(cat "$tmp/before/state/bodies")>"; fi
  if [ ! -s "$tmp/before/state/launched" ] && [ ! -s "$tmp/before/state/accounted" ]; then pass 'cancellation before scheduling launches and accounts no wrapper PID'; else fail 'cancellation before scheduling launches and accounts no wrapper PID'; fi
  if [ -f "$tmp/before/run/cancelled/status" ] && [ "$(sed -n '1p' "$tmp/before/run/cancelled/status")" = '130' ]; then pass 'signal handler records parent-visible INT cancellation marker'; else fail 'signal handler records parent-visible INT cancellation marker'; fi

  mkdir -p "$tmp/after-fork/run/results" "$tmp/after-fork/state"
  : > "$tmp/after-fork/state/bodies"
  (
    RUN_DIR="$tmp/after-fork/run"
    TASK7_GATE_STATE="$tmp/after-fork/state"
    CANCEL_REQUESTED=0
    CANCEL_STATUS=0
    ACTIVE_COLLECTOR_PIDS=''
    STARTED_COLLECTOR_PIDS=''
    ACCOUNTED_COLLECTOR_PIDS=''
    wait_for_collector_gate() {
      record_cancellation INT
      mkdir -p "$1"
      : > "$1/ready"
      return 1
    }
    collect_ipwho() { task7_gate_test_collector ipwho; }
    collect_ripestat() { task7_gate_test_collector ripe; }
    collect_cymru() { task7_gate_test_collector cymru; }
    collect_rdap() { task7_gate_test_collector rdap; }
    collect_proxycheck() { task7_gate_test_collector proxycheck; }
    collect_tor() { task7_gate_test_collector tor_project; }
    check_ptr() { task7_gate_test_collector ptr; }
    check_dnsbl() { task7_gate_test_collector dnsbl; }
    check_smtp25() { task7_gate_test_collector mail; }
    check_streaming_services() { task7_gate_test_collector streaming; }
    check_ai_services() { task7_gate_test_collector ai; }
    check_neighbors() { task7_gate_test_collector neighbors; }
    run_parallel_collectors '203.0.113.109'
    gate_status=$?
    : > "$TASK7_GATE_STATE/launched"
    for gate_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$TASK7_GATE_STATE/launched"; done
    : > "$TASK7_GATE_STATE/accounted"
    for gate_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$TASK7_GATE_STATE/accounted"; done
    exit "$gate_status"
  )
  after_fork_status=$?
  assert_status "$after_fork_status" 130 'child marker cancellation after fork before registration returns INT status'
  if [ ! -s "$tmp/after-fork/state/bodies" ]; then pass 'after-fork before-registration cancellation invokes no collector body'; else fail "after-fork before-registration cancellation invokes no collector body: got <$(cat "$tmp/after-fork/state/bodies")>"; fi
  sort -u "$tmp/after-fork/state/launched" > "$tmp/after-fork/state/launched.unique"
  sort -u "$tmp/after-fork/state/accounted" > "$tmp/after-fork/state/accounted.unique"
  after_fork_launched=$(wc -l < "$tmp/after-fork/state/launched.unique" | tr -d ' ')
  if [ "$after_fork_launched" = '1' ]; then pass 'after-fork cancellation records the one launched wrapper PID'; else fail "after-fork cancellation records the one launched wrapper PID: got $after_fork_launched"; fi
  if cmp -s "$tmp/after-fork/state/launched.unique" "$tmp/after-fork/state/accounted.unique"; then pass 'after-fork cancellation accounts the launched wrapper PID'; else fail 'after-fork cancellation accounts the launched wrapper PID'; fi

  mkdir -p "$tmp/after-register/run/results" "$tmp/after-register/state"
  : > "$tmp/after-register/state/bodies"
  (
    RUN_DIR="$tmp/after-register/run"
    TASK7_GATE_STATE="$tmp/after-register/state"
    CANCEL_REQUESTED=0
    CANCEL_STATUS=0
    ACTIVE_COLLECTOR_PIDS=''
    STARTED_COLLECTOR_PIDS=''
    ACCOUNTED_COLLECTOR_PIDS=''
    link() {
      case "$1" in
        */collector-authorization)
          : > "$TASK7_GATE_STATE/release-attempt"
          record_cancellation INT
          ;;
      esac
      command link "$@"
    }
    collect_ipwho() { task7_gate_test_collector ipwho; }
    collect_ripestat() { task7_gate_test_collector ripe; }
    collect_cymru() { task7_gate_test_collector cymru; }
    collect_rdap() { task7_gate_test_collector rdap; }
    collect_proxycheck() { task7_gate_test_collector proxycheck; }
    collect_tor() { task7_gate_test_collector tor_project; }
    check_ptr() { task7_gate_test_collector ptr; }
    check_dnsbl() { task7_gate_test_collector dnsbl; }
    check_smtp25() { task7_gate_test_collector mail; }
    check_streaming_services() { task7_gate_test_collector streaming; }
    check_ai_services() { task7_gate_test_collector ai; }
    check_neighbors() { task7_gate_test_collector neighbors; }
    run_parallel_collectors '203.0.113.109'
    gate_status=$?
    : > "$TASK7_GATE_STATE/launched"
    for gate_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$TASK7_GATE_STATE/launched"; done
    : > "$TASK7_GATE_STATE/accounted"
    for gate_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$TASK7_GATE_STATE/accounted"; done
    exit "$gate_status"
  )
  after_register_status=$?
  assert_status "$after_register_status" 130 'cancellation after registration before gate release returns INT status'
  if [ -e "$tmp/after-register/state/release-attempt" ]; then pass 'after-registration cancellation is injected at the exact release attempt'; else fail 'after-registration cancellation is injected at the exact release attempt'; fi
  if [ ! -s "$tmp/after-register/state/bodies" ]; then pass 'after-registration before-release cancellation invokes no collector body'; else fail "after-registration before-release cancellation invokes no collector body: got <$(cat "$tmp/after-register/state/bodies")>"; fi
  sort -u "$tmp/after-register/state/launched" > "$tmp/after-register/state/launched.unique"
  sort -u "$tmp/after-register/state/accounted" > "$tmp/after-register/state/accounted.unique"
  after_register_launched=$(wc -l < "$tmp/after-register/state/launched.unique" | tr -d ' ')
  if [ "$after_register_launched" = '1' ]; then pass 'before-release cancellation records the one launched wrapper PID'; else fail "before-release cancellation records the one launched wrapper PID: got $after_register_launched"; fi
  if cmp -s "$tmp/after-register/state/launched.unique" "$tmp/after-register/state/accounted.unique"; then pass 'before-release cancellation accounts the launched wrapper PID'; else fail 'before-release cancellation accounts the launched wrapper PID'; fi
  rm -rf "$tmp"
}

test_task7_preexisting_cancellation_interrupted_wait_drain() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-prewait-cancel-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/state"
  : > "$tmp/state/completions"
  : > "$tmp/state/waits"
  (
    RUN_DIR="$tmp/run"
    PREWAIT_STATE="$tmp/state"
    CANCEL_REQUESTED=0
    CANCEL_STATUS=0
    ACTIVE_COLLECTOR_PIDS=''
    STARTED_COLLECTOR_PIDS=''
    ACCOUNTED_COLLECTOR_PIDS=''
    link() {
      case "$1" in
        */collector-authorization)
          command link "$@"
          prewait_link_status=$?
          if [ "$prewait_link_status" -eq 0 ] && [ ! -e "$PREWAIT_STATE/cancelled" ]; then
            : > "$PREWAIT_STATE/cancelled"
            handle_cancellation INT
          fi
          return "$prewait_link_status"
          ;;
      esac
      command link "$@"
    }
    wait() {
      printf '%s\n' "$1" >> "$PREWAIT_STATE/waits"
      if [ ! -e "$PREWAIT_STATE/interrupted" ]; then
        : > "$PREWAIT_STATE/interrupted"
        return 130
      fi
      builtin wait "$@"
    }
    prewait_collector() {
      sleep 0.15
      printf '%s\n' "$1" >> "$PREWAIT_STATE/completions"
      jq -cn --arg source "$1" '{source:$source,status:"ok"}'
    }
    collect_ipwho() { prewait_collector ipwho; }
    collect_ripestat() { prewait_collector ripe; }
    collect_cymru() { prewait_collector cymru; }
    collect_rdap() { prewait_collector rdap; }
    collect_proxycheck() { prewait_collector proxycheck; }
    collect_tor() { prewait_collector tor_project; }
    check_ptr() { prewait_collector ptr; }
    check_dnsbl() { prewait_collector dnsbl; }
    check_smtp25() { prewait_collector mail; }
    check_streaming_services() { prewait_collector streaming; }
    check_ai_services() { prewait_collector ai; }
    check_neighbors() { prewait_collector neighbors; }
    run_parallel_collectors '203.0.113.109'
    prewait_status=$?
    : > "$PREWAIT_STATE/launched"
    for prewait_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$prewait_pid" >> "$PREWAIT_STATE/launched"; done
    : > "$PREWAIT_STATE/accounted"
    for prewait_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$prewait_pid" >> "$PREWAIT_STATE/accounted"; done
    exit "$prewait_status"
  )
  prewait_status=$?
  assert_status "$prewait_status" 130 'cancellation set before first wait preserves INT scheduler status'
  if [ "$(sed -n '1p' "$tmp/state/completions")" = 'ipwho' ]; then pass 'pre-wait cancellation drains the already-authorized collector body'; else fail 'pre-wait cancellation drains the already-authorized collector body'; fi
  if cmp -s "$tmp/state/launched" "$tmp/state/accounted"; then pass 'pre-wait cancellation accounts every launched wrapper'; else fail 'pre-wait cancellation accounts every launched wrapper'; fi
  prewait_pid=$(sed -n '1p' "$tmp/state/launched")
  prewait_attempts=$(grep -Fxc "$prewait_pid" "$tmp/state/waits" 2>/dev/null || true)
  if [ "$prewait_attempts" -ge 2 ]; then pass 'already-set cancellation retries a trap-interrupted first wait'; else fail "already-set cancellation retries a trap-interrupted first wait: got $prewait_attempts"; fi
  rm -rf "$tmp"
}

test_task7_gate_setup_failure_drains_launched_wrappers() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-gate-failure-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/state"
  printf '0\n' > "$tmp/state/gate-calls"
  : > "$tmp/state/completions"
  (
    RUN_DIR="$tmp/run"
    GATE_FAILURE_STATE="$tmp/state"
    eval "$(declare -f create_collector_gate | sed '1s/create_collector_gate/original_create_collector_gate/')"
    create_collector_gate() {
      while ! mkdir "$GATE_FAILURE_STATE/lock" 2>/dev/null; do sleep 0.01; done
      gate_calls=$(sed -n '1p' "$GATE_FAILURE_STATE/gate-calls")
      gate_calls=$((gate_calls + 1))
      printf '%s\n' "$gate_calls" > "$GATE_FAILURE_STATE/gate-calls"
      rmdir "$GATE_FAILURE_STATE/lock"
      [ "$gate_calls" -eq 1 ] || return 1
      original_create_collector_gate "$1"
    }
    gate_failure_collector() {
      sleep 0.15
      printf '%s\n' "$1" >> "$GATE_FAILURE_STATE/completions"
      jq -cn --arg source "$1" '{source:$source,status:"ok"}'
    }
    collect_ipwho() { gate_failure_collector ipwho; }
    collect_ripestat() { gate_failure_collector ripe; }
    collect_cymru() { gate_failure_collector cymru; }
    collect_rdap() { gate_failure_collector rdap; }
    collect_proxycheck() { gate_failure_collector proxycheck; }
    collect_tor() { gate_failure_collector tor_project; }
    check_ptr() { gate_failure_collector ptr; }
    check_dnsbl() { gate_failure_collector dnsbl; }
    check_smtp25() { gate_failure_collector mail; }
    check_streaming_services() { gate_failure_collector streaming; }
    check_ai_services() { gate_failure_collector ai; }
    check_neighbors() { gate_failure_collector neighbors; }
    run_parallel_collectors '203.0.113.109'
    gate_failure_status=$?
    : > "$GATE_FAILURE_STATE/launched"
    for gate_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$GATE_FAILURE_STATE/launched"; done
    : > "$GATE_FAILURE_STATE/accounted"
    for gate_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$gate_pid" >> "$GATE_FAILURE_STATE/accounted"; done
    : > "$GATE_FAILURE_STATE/still-alive"
    for gate_pid in ${STARTED_COLLECTOR_PIDS:-}; do kill -0 "$gate_pid" 2>/dev/null && printf '%s\n' "$gate_pid" >> "$GATE_FAILURE_STATE/still-alive"; done
    exit "$gate_failure_status"
  )
  gate_failure_status=$?
  if [ "$gate_failure_status" -ne 0 ]; then pass 'gate setup failure returns a conservative scheduler error'; else fail 'gate setup failure returns a conservative scheduler error'; fi
  if [ "$(wc -l < "$tmp/state/launched" | tr -d ' ')" = '1' ]; then pass 'gate setup failure records the already-launched wrapper'; else fail 'gate setup failure records the already-launched wrapper'; fi
  if cmp -s "$tmp/state/launched" "$tmp/state/accounted"; then pass 'gate setup failure waits and accounts every already-launched wrapper'; else fail 'gate setup failure waits and accounts every already-launched wrapper'; fi
  if [ ! -s "$tmp/state/still-alive" ]; then pass 'gate setup failure returns with no launched wrapper still active'; else fail 'gate setup failure returns with no launched wrapper still active'; fi
  if [ "$(sed -n '1p' "$tmp/state/completions")" = 'ipwho' ]; then pass 'gate setup failure drains the already-authorized collector body'; else fail 'gate setup failure drains the already-authorized collector body'; fi
  rm -rf "$tmp"
}

test_task7_nested_descendant_cancellation_drain() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-descendant-test.XXXXXX") || return 1
  mkdir -p "$tmp/runtime-root" "$tmp/state"
  : > "$tmp/state/starts"
  (
    TMPDIR="$tmp/runtime-root"
    DESCENDANT_STATE="$tmp/state"
    export DESCENDANT_STATE
    init_runtime || exit 1
    printf '%s\n' "$RUN_DIR" > "$DESCENDANT_STATE/run-path"
    export RUN_DIR
    descendant_payload() { jq -cn --arg source "$1" '{source:$source,status:"ok"}'; }
    collect_ipwho() {
      printf 'ipwho\n' >> "$DESCENDANT_STATE/starts"
      nested_value=$(sh -c '
        printf "%s\\n" "$$" > "$DESCENDANT_STATE/nested.pid"
        : > "$DESCENDANT_STATE/nested.active"
        sleep 0.25
        [ -d "$RUN_DIR" ] || : > "$DESCENDANT_STATE/cleanup-race"
        : > "$DESCENDANT_STATE/nested.done"
        printf marker
      ')
      [ "$nested_value" = 'marker' ] || return 1
      descendant_payload ipwho
    }
    collect_ripestat() { printf 'ripe\n' >> "$DESCENDANT_STATE/starts"; sleep 0.05; descendant_payload ripe; }
    collect_cymru() { printf 'cymru\n' >> "$DESCENDANT_STATE/starts"; sleep 0.05; descendant_payload cymru; }
    collect_rdap() { printf 'rdap\n' >> "$DESCENDANT_STATE/starts"; sleep 0.05; descendant_payload rdap; }
    collect_proxycheck() { printf 'proxycheck\n' >> "$DESCENDANT_STATE/starts"; sleep 0.05; descendant_payload proxycheck; }
    collect_tor() { printf 'tor_project\n' >> "$DESCENDANT_STATE/starts"; sleep 0.05; descendant_payload tor_project; }
    check_ptr() { printf 'ptr\n' >> "$DESCENDANT_STATE/starts"; descendant_payload ptr; }
    check_dnsbl() { printf 'dnsbl\n' >> "$DESCENDANT_STATE/starts"; jq -cn '[]'; }
    check_smtp25() { printf 'mail\n' >> "$DESCENDANT_STATE/starts"; descendant_payload mail; }
    check_streaming_services() { printf 'streaming\n' >> "$DESCENDANT_STATE/starts"; descendant_payload streaming; }
    check_ai_services() { printf 'ai\n' >> "$DESCENDANT_STATE/starts"; descendant_payload ai; }
    check_neighbors() { printf 'neighbors\n' >> "$DESCENDANT_STATE/starts"; descendant_payload neighbors; }
    wait() {
      printf '%s\n' "$1" >> "$DESCENDANT_STATE/wait-attempts"
      if [ ! -e "$DESCENDANT_STATE/injected" ]; then
        while [ ! -e "$DESCENDANT_STATE/nested.active" ]; do sleep 0.01; done
        : > "$DESCENDANT_STATE/injected"
        handle_cancellation INT
        return 130
      fi
      builtin wait "$@"
    }
    run_parallel_collectors '203.0.113.109'
    descendant_status=$?
    : > "$DESCENDANT_STATE/launched"
    for descendant_pid in ${STARTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$descendant_pid" >> "$DESCENDANT_STATE/launched"; done
    : > "$DESCENDANT_STATE/accounted"
    for descendant_pid in ${ACCOUNTED_COLLECTOR_PIDS:-}; do printf '%s\n' "$descendant_pid" >> "$DESCENDANT_STATE/accounted"; done
    [ -d "$RUN_DIR" ] && : > "$DESCENDANT_STATE/run-dir-present-at-return"
    : > "$DESCENDANT_STATE/scheduler-returned"
    exit "$descendant_status"
  )
  descendant_status=$?
  assert_status "$descendant_status" 130 'nested-descendant cancellation returns INT status after draining'
  if [ -e "$tmp/state/nested.done" ] && [ -e "$tmp/state/scheduler-returned" ]; then pass 'nested command-substitution marker completes before scheduler return'; else fail 'nested command-substitution marker completes before scheduler return'; fi
  nested_pid=$(sed -n '1p' "$tmp/state/nested.pid" 2>/dev/null)
  if [ -n "$nested_pid" ] && ! kill -0 "$nested_pid" 2>/dev/null; then pass 'nested external marker PID is gone when scheduler returns'; else fail "nested external marker PID is gone when scheduler returns: got <$nested_pid>"; fi
  if [ ! -e "$tmp/state/cleanup-race" ]; then pass 'runtime cleanup never removes RUN_DIR while nested descendant is active'; else fail 'runtime cleanup never removes RUN_DIR while nested descendant is active'; fi
  if [ -e "$tmp/state/run-dir-present-at-return" ]; then pass 'RUN_DIR remains available through coordinated scheduler drain'; else fail 'RUN_DIR remains available through coordinated scheduler drain'; fi
  descendant_run_dir=$(sed -n '1p' "$tmp/state/run-path" 2>/dev/null)
  if [ -n "$descendant_run_dir" ] && [ ! -e "$descendant_run_dir" ]; then pass 'EXIT cleanup removes RUN_DIR only after drained scheduler returns'; else fail 'EXIT cleanup removes RUN_DIR only after drained scheduler returns'; fi
  if grep -Eq '^(ptr|dnsbl|mail|streaming|ai|neighbors)$' "$tmp/state/starts"; then fail 'nested cancellation starts no second-batch collector'; else pass 'nested cancellation starts no second-batch collector'; fi
  sort -u "$tmp/state/launched" > "$tmp/state/launched.unique"
  sort -u "$tmp/state/accounted" > "$tmp/state/accounted.unique"
  if cmp -s "$tmp/state/launched.unique" "$tmp/state/accounted.unique"; then pass 'nested cancellation accounts every launched wrapper PID'; else fail 'nested cancellation accounts every launched wrapper PID'; fi
  first_nested_pid=$(sed -n '1p' "$tmp/state/launched.unique")
  nested_wait_attempts=$(grep -Fxc "$first_nested_pid" "$tmp/state/wait-attempts" 2>/dev/null || true)
  if [ "$nested_wait_attempts" -ge 2 ]; then pass 'trap-interrupted nested wrapper wait is retried until reaped'; else fail "trap-interrupted nested wrapper wait is retried until reaped: got $nested_wait_attempts"; fi
  rm -rf "$tmp"
}

test_task7_atomic_result_ownership() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-atomic-owner-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/barrier"
  printf '0\n' > "$tmp/barrier/count"
  (
    RUN_DIR="$tmp/run"
    BARRIER_DIR="$tmp/barrier"
    json_text_has_expected_type() {
      while ! mkdir "$BARRIER_DIR/lock" 2>/dev/null; do sleep 0.01; done
      barrier_count=$(sed -n '1p' "$BARRIER_DIR/count")
      barrier_count=$((barrier_count + 1))
      printf '%s\n' "$barrier_count" > "$BARRIER_DIR/count"
      [ "$barrier_count" -ge 2 ] && : > "$BARRIER_DIR/release"
      rmdir "$BARRIER_DIR/lock"
      while [ ! -e "$BARRIER_DIR/release" ]; do sleep 0.01; done
      return 0
    }
    write_result ipwho '{"source":"first","status":"ok"}'
    printf '%s\n' "$?" > "$tmp/first.status"
  ) &
  first_writer=$!
  (
    RUN_DIR="$tmp/run"
    BARRIER_DIR="$tmp/barrier"
    json_text_has_expected_type() {
      while ! mkdir "$BARRIER_DIR/lock" 2>/dev/null; do sleep 0.01; done
      barrier_count=$(sed -n '1p' "$BARRIER_DIR/count")
      barrier_count=$((barrier_count + 1))
      printf '%s\n' "$barrier_count" > "$BARRIER_DIR/count"
      [ "$barrier_count" -ge 2 ] && : > "$BARRIER_DIR/release"
      rmdir "$BARRIER_DIR/lock"
      while [ ! -e "$BARRIER_DIR/release" ]; do sleep 0.01; done
      return 0
    }
    write_result ipwho '{"source":"second","status":"ok"}'
    printf '%s\n' "$?" > "$tmp/second.status"
  ) &
  second_writer=$!
  wait "$first_writer" 2>/dev/null || true
  wait "$second_writer" 2>/dev/null || true
  first_status=$(sed -n '1p' "$tmp/first.status")
  second_status=$(sed -n '1p' "$tmp/second.status")
  success_count=0
  [ "$first_status" = '0' ] && success_count=$((success_count + 1))
  [ "$second_status" = '0' ] && success_count=$((success_count + 1))
  if [ "$success_count" = '1' ]; then pass 'concurrent same-name writers yield exactly one successful owner'; else fail "concurrent same-name writers yield exactly one successful owner: statuses $first_status,$second_status"; fi
  final_owner=$(jq -r '.source' "$tmp/run/results/ipwho.json" 2>/dev/null)
  case "$final_owner" in first|second) pass 'atomic publication leaves one complete winning JSON object' ;; *) fail "atomic publication leaves one complete winning JSON object: got <$final_owner>" ;; esac
  if jq -e -s 'length == 1 and (.[0] | type) == "object"' "$tmp/run/results/ipwho.json" >/dev/null 2>&1; then pass 'concurrent publication cannot interleave or append JSON'; else fail 'concurrent publication cannot interleave or append JSON'; fi
  owner_artifacts=$(find "$tmp/run/results" -mindepth 1 \( -name '.ipwho.lock' -o -name '.ipwho.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$owner_artifacts" = '0' ]; then pass 'successful atomic publication cleans reservation and temporary files'; else fail "successful atomic publication cleans reservation and temporary files: got $owner_artifacts"; fi
  rm -rf "$tmp"
}

test_task7_exact_link_publication_races() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-link-race-test.XXXXXX") || return 1
  mkdir -p "$tmp/semantics/directory-target" "$tmp/semantics/outside"
  printf 'source\n' > "$tmp/semantics/source-file"
  if command -v link >/dev/null 2>&1; then pass 'POSIX link utility is available in the offline test environment'; else fail 'POSIX link utility is available in the offline test environment'; fi
  if command link "$tmp/semantics/source-file" "$tmp/semantics/directory-target" 2>/dev/null; then
    fail 'POSIX link treats an existing directory as the exact target pathname'
  else
    pass 'POSIX link treats an existing directory as the exact target pathname'
  fi
  if [ ! -e "$tmp/semantics/directory-target/source-file" ]; then pass 'POSIX link creates no basename hard link inside a target directory'; else fail 'POSIX link creates no basename hard link inside a target directory'; fi
  ln -s "$tmp/semantics/outside" "$tmp/semantics/symlink-target"
  if command link "$tmp/semantics/source-file" "$tmp/semantics/symlink-target" 2>/dev/null; then
    fail 'POSIX link does not follow a symlink-to-directory target pathname'
  else
    pass 'POSIX link does not follow a symlink-to-directory target pathname'
  fi
  if [ ! -e "$tmp/semantics/outside/source-file" ]; then pass 'POSIX link creates no basename hard link through a directory symlink'; else fail 'POSIX link creates no basename hard link through a directory symlink'; fi

  mkdir -p "$tmp/child-directory/run/results" "$tmp/child-directory/state"
  (
    RUN_DIR="$tmp/child-directory/run"
    LINK_RACE_STATE="$tmp/child-directory/state"
    link() {
      case "$1:$2" in
        */.ipwho.tmp.*:*/ipwho.json)
          printf '%s\n' "${1##*/}" > "$LINK_RACE_STATE/temp-base"
          mkdir "$2"
          ;;
      esac
      command link "$@"
    }
    write_result ipwho '{"source":"inside","status":"ok"}'
  )
  child_directory_status=$?
  if [ "$child_directory_status" -ne 0 ]; then pass 'child publication fails conservatively when a directory is raced into the final path'; else fail 'child publication fails conservatively when a directory is raced into the final path'; fi
  if [ -d "$tmp/child-directory/run/results/ipwho.json" ] && [ ! -L "$tmp/child-directory/run/results/ipwho.json" ]; then pass 'raced child directory is never replaced by a regular result'; else fail 'raced child directory is never replaced by a regular result'; fi
  child_directory_temp=$(sed -n '1p' "$tmp/child-directory/state/temp-base" 2>/dev/null)
  if [ -n "$child_directory_temp" ] && [ ! -e "$tmp/child-directory/run/results/ipwho.json/$child_directory_temp" ]; then pass 'child directory race creates no hidden temporary-basename hard link'; else fail 'child directory race creates no hidden temporary-basename hard link'; fi
  child_directory_artifacts=$(find "$tmp/child-directory/run/results" -mindepth 1 \( -name '.ipwho.lock' -o -name '.ipwho.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$child_directory_artifacts" = '0' ]; then pass 'child directory race cleans temporary and reservation state'; else fail "child directory race cleans temporary and reservation state: got $child_directory_artifacts"; fi

  mkdir -p "$tmp/child-symlink/run/results" "$tmp/child-symlink/outside" "$tmp/child-symlink/state"
  (
    RUN_DIR="$tmp/child-symlink/run"
    LINK_RACE_STATE="$tmp/child-symlink/state"
    link() {
      case "$1:$2" in
        */.ripe.tmp.*:*/ripe.json)
          printf '%s\n' "${1##*/}" > "$LINK_RACE_STATE/temp-base"
          ln -s "$LINK_RACE_STATE/../outside" "$2"
          ;;
      esac
      command link "$@"
    }
    write_result ripe '{"source":"inside","status":"ok"}'
  )
  child_symlink_status=$?
  if [ "$child_symlink_status" -ne 0 ]; then pass 'child publication fails conservatively when a directory symlink is raced into the final path'; else fail 'child publication fails conservatively when a directory symlink is raced into the final path'; fi
  if [ -L "$tmp/child-symlink/run/results/ripe.json" ] && [ ! -f "$tmp/child-symlink/run/results/ripe.json" ]; then pass 'raced child directory symlink is never replaced by a regular result'; else fail 'raced child directory symlink is never replaced by a regular result'; fi
  child_symlink_temp=$(sed -n '1p' "$tmp/child-symlink/state/temp-base" 2>/dev/null)
  if [ -n "$child_symlink_temp" ] && [ ! -e "$tmp/child-symlink/outside/$child_symlink_temp" ]; then pass 'child symlink race creates no outside temporary-basename hard link'; else fail 'child symlink race creates no outside temporary-basename hard link'; fi
  child_symlink_artifacts=$(find "$tmp/child-symlink/run/results" -mindepth 1 \( -name '.ripe.lock' -o -name '.ripe.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$child_symlink_artifacts" = '0' ]; then pass 'child symlink race cleans temporary and reservation state'; else fail "child symlink race cleans temporary and reservation state: got $child_symlink_artifacts"; fi

  mkdir -p "$tmp/parent-directory/run/results" "$tmp/parent-directory/state"
  (
    RUN_DIR="$tmp/parent-directory/run"
    LINK_RACE_STATE="$tmp/parent-directory/state"
    link() {
      case "$1:$2" in
        */.cymru.tmp.*:*/cymru.json)
          printf '%s\n' "${1##*/}" > "$LINK_RACE_STATE/temp-base"
          mkdir "$2"
          ;;
      esac
      command link "$@"
    }
    validate_result_file cymru
  )
  parent_directory_status=$?
  if [ "$parent_directory_status" -ne 0 ]; then pass 'parent repair fails conservatively when a directory is raced into publication'; else fail 'parent repair fails conservatively when a directory is raced into publication'; fi
  if [ -d "$tmp/parent-directory/run/results/cymru.json" ] && [ ! -L "$tmp/parent-directory/run/results/cymru.json" ]; then pass 'parent repair never replaces a raced directory with a regular result'; else fail 'parent repair never replaces a raced directory with a regular result'; fi
  parent_directory_temp=$(sed -n '1p' "$tmp/parent-directory/state/temp-base" 2>/dev/null)
  if [ -n "$parent_directory_temp" ] && [ ! -e "$tmp/parent-directory/run/results/cymru.json/$parent_directory_temp" ]; then pass 'parent directory race creates no hidden temporary-basename hard link'; else fail 'parent directory race creates no hidden temporary-basename hard link'; fi
  parent_directory_artifacts=$(find "$tmp/parent-directory/run/results" -mindepth 1 \( -name '.cymru.lock' -o -name '.cymru.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$parent_directory_artifacts" = '0' ]; then pass 'parent directory race cleans temporary and reservation state'; else fail "parent directory race cleans temporary and reservation state: got $parent_directory_artifacts"; fi

  mkdir -p "$tmp/parent-symlink/run/results" "$tmp/parent-symlink/outside" "$tmp/parent-symlink/state"
  (
    RUN_DIR="$tmp/parent-symlink/run"
    LINK_RACE_STATE="$tmp/parent-symlink/state"
    link() {
      case "$1:$2" in
        */.rdap.tmp.*:*/rdap.json)
          printf '%s\n' "${1##*/}" > "$LINK_RACE_STATE/temp-base"
          ln -s "$LINK_RACE_STATE/../outside" "$2"
          ;;
      esac
      command link "$@"
    }
    validate_result_file rdap
  )
  parent_symlink_status=$?
  if [ "$parent_symlink_status" -ne 0 ]; then pass 'parent repair fails conservatively when a directory symlink is raced into publication'; else fail 'parent repair fails conservatively when a directory symlink is raced into publication'; fi
  if [ -L "$tmp/parent-symlink/run/results/rdap.json" ] && [ ! -f "$tmp/parent-symlink/run/results/rdap.json" ]; then pass 'parent repair never replaces a raced directory symlink with a regular result'; else fail 'parent repair never replaces a raced directory symlink with a regular result'; fi
  parent_symlink_temp=$(sed -n '1p' "$tmp/parent-symlink/state/temp-base" 2>/dev/null)
  if [ -n "$parent_symlink_temp" ] && [ ! -e "$tmp/parent-symlink/outside/$parent_symlink_temp" ]; then pass 'parent symlink race creates no outside temporary-basename hard link'; else fail 'parent symlink race creates no outside temporary-basename hard link'; fi
  parent_symlink_artifacts=$(find "$tmp/parent-symlink/run/results" -mindepth 1 \( -name '.rdap.lock' -o -name '.rdap.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$parent_symlink_artifacts" = '0' ]; then pass 'parent symlink race cleans temporary and reservation state'; else fail "parent symlink race cleans temporary and reservation state: got $parent_symlink_artifacts"; fi

  mkdir -p "$tmp/unavailable/run/results"
  (
    RUN_DIR="$tmp/unavailable/run"
    link() { return 127; }
    write_result proxycheck '{"source":"inside","status":"ok"}'
  )
  unavailable_status=$?
  if [ "$unavailable_status" -ne 0 ]; then pass 'publication fails conservatively when link utility is unavailable'; else fail 'publication fails conservatively when link utility is unavailable'; fi
  if [ ! -e "$tmp/unavailable/run/results/proxycheck.json" ]; then pass 'unavailable link utility produces no final result'; else fail 'unavailable link utility produces no final result'; fi
  unavailable_artifacts=$(find "$tmp/unavailable/run/results" -mindepth 1 \( -name '.proxycheck.lock' -o -name '.proxycheck.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$unavailable_artifacts" = '0' ]; then pass 'unavailable link utility cleans temporary and reservation state'; else fail "unavailable link utility cleans temporary and reservation state: got $unavailable_artifacts"; fi
  rm -rf "$tmp"
}

test_task7_symlink_and_nonregular_result_safety() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-symlink-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results" "$tmp/outside-results"
  printf 'outside-regular\n' > "$tmp/outside-regular.json"
  ln -s "$tmp/outside-regular.json" "$tmp/run/results/ripe.json"
  (
    RUN_DIR="$tmp/run"
    write_result ripe '{"source":"inside","status":"ok"}'
  )
  regular_symlink_status=$?
  if [ "$regular_symlink_status" -ne 0 ]; then pass 'child ownership rejects a regular symlink result path'; else fail 'child ownership rejects a regular symlink result path'; fi
  if [ "$(cat "$tmp/outside-regular.json")" = 'outside-regular' ]; then pass 'regular symlink rejection never overwrites its target'; else fail 'regular symlink rejection never overwrites its target'; fi

  ln -s "$tmp/outside-dangling.json" "$tmp/run/results/cymru.json"
  (
    RUN_DIR="$tmp/run"
    write_result cymru '{"source":"inside","status":"ok"}'
  )
  dangling_symlink_status=$?
  if [ "$dangling_symlink_status" -ne 0 ]; then pass 'child ownership rejects a dangling symlink result path'; else fail 'child ownership rejects a dangling symlink result path'; fi
  if [ ! -e "$tmp/outside-dangling.json" ]; then pass 'dangling symlink rejection creates no outside target'; else fail 'dangling symlink rejection creates no outside target'; fi

  mkdir "$tmp/run/results/rdap.json"
  (
    RUN_DIR="$tmp/run"
    write_result rdap '{"source":"inside","status":"ok"}'
  )
  directory_entry_status=$?
  if [ "$directory_entry_status" -ne 0 ]; then pass 'child ownership rejects a non-regular directory entry'; else fail 'child ownership rejects a non-regular directory entry'; fi

  mkfifo "$tmp/run/results/proxycheck.json"
  (
    RUN_DIR="$tmp/run"
    write_result proxycheck '{"source":"inside","status":"ok"}'
  )
  fifo_entry_status=$?
  if [ "$fifo_entry_status" -ne 0 ]; then pass 'child ownership rejects a non-regular FIFO entry without opening it'; else fail 'child ownership rejects a non-regular FIFO entry without opening it'; fi

  mkdir -p "$tmp/outside-results/real"
  rm -rf "$tmp/run/results"
  ln -s "$tmp/outside-results/real" "$tmp/run/results"
  (
    RUN_DIR="$tmp/run"
    write_result tor_project '{"source":"inside","status":"ok"}'
  )
  results_symlink_status=$?
  if [ "$results_symlink_status" -ne 0 ]; then pass 'result writer rejects a symlinked results directory'; else fail 'result writer rejects a symlinked results directory'; fi
  if [ ! -e "$tmp/outside-results/real/tor_project.json" ]; then pass 'symlinked results directory receives no publication'; else fail 'symlinked results directory receives no publication'; fi
  rm -rf "$tmp"
}

test_task7_parent_result_repair() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-task7-parent-repair-test.XXXXXX") || return 1
  mkdir -p "$tmp/run/results"
  printf '{"source":' > "$tmp/run/results/ripe.json"
  printf '{} trailing\n' > "$tmp/run/results/cymru.json"
  printf '{}\n[]\n' > "$tmp/run/results/rdap.json"
  printf '[]\n' > "$tmp/run/results/proxycheck.json"
  printf '{}\n' > "$tmp/run/results/dnsbl.json"
  mkfifo "$tmp/run/results/mail.json"
  printf '{"source":"outside","status":"ok","is_tor_exit":false}\n' > "$tmp/outside-regular.json"
  ln -s "$tmp/outside-regular.json" "$tmp/run/results/tor_project.json"
  ln -s "$tmp/outside-dangling.json" "$tmp/run/results/ptr.json"
  (
    RUN_DIR="$tmp/run"
    validate_result_file ipwho
    validate_result_file ripe
    validate_result_file cymru
    validate_result_file rdap
    validate_result_file proxycheck
    validate_result_file dnsbl
    validate_result_file mail
    validate_result_file tor_project
    validate_result_file ptr
  )
  repair_status=$?
  assert_status "$repair_status" 0 'parent repair handles all repairable invalid and manipulated entries'
  for repaired_name in ipwho ripe cymru rdap proxycheck dnsbl mail tor_project ptr; do
    if [ -f "$tmp/run/results/$repaired_name.json" ] && [ ! -L "$tmp/run/results/$repaired_name.json" ]; then pass "parent repair publishes regular non-symlink $repaired_name result"; else fail "parent repair publishes regular non-symlink $repaired_name result"; fi
    expected_type=object
    [ "$repaired_name" = 'dnsbl' ] && expected_type=array
    if jq -e -s --arg expected "$expected_type" 'length == 1 and (.[0] | type) == $expected' "$tmp/run/results/$repaired_name.json" >/dev/null 2>&1; then pass "parent repair normalizes $repaired_name to exactly one expected JSON value"; else fail "parent repair normalizes $repaired_name to exactly one expected JSON value"; fi
  done
  assert_jq "$(cat "$tmp/run/results/ripe.json")" '.error' 'invalid collector JSON' 'parent repairs partial JSON'
  assert_jq "$(cat "$tmp/run/results/cymru.json")" '.error' 'invalid collector JSON' 'parent repairs valid JSON with trailing garbage'
  assert_jq "$(cat "$tmp/run/results/rdap.json")" '.error' 'invalid collector JSON' 'parent repairs multiple JSON values'
  assert_jq "$(cat "$tmp/run/results/proxycheck.json")" '.error' 'invalid collector JSON' 'parent repairs a wrong object top-level type'
  assert_jq "$(cat "$tmp/run/results/dnsbl.json")" '.[0].status' 'unknown' 'parent repairs a wrong DNSBL top-level type as an array'
  assert_jq "$(cat "$tmp/run/results/mail.json")" '.status' 'untested' 'parent safely unlinks and repairs a FIFO result entry'
  if [ "$(jq -r '.source' "$tmp/outside-regular.json")" = 'outside' ]; then pass 'parent repair never follows or modifies a regular symlink target'; else fail 'parent repair never follows or modifies a regular symlink target'; fi
  if [ ! -e "$tmp/outside-dangling.json" ]; then pass 'parent repair never creates a dangling symlink target'; else fail 'parent repair never creates a dangling symlink target'; fi
  repair_artifacts=$(find "$tmp/run/results" -mindepth 1 \( -name '.*.lock' -o -name '.*.tmp.*' \) | wc -l | tr -d ' ')
  if [ "$repair_artifacts" = '0' ]; then pass 'parent repair cleans atomic reservation and temporary artifacts'; else fail "parent repair cleans atomic reservation and temporary artifacts: got $repair_artifacts"; fi

  rm -f "$tmp/run/results/ipwho.json"
  mkdir "$tmp/run/results/ipwho.json"
  (
    RUN_DIR="$tmp/run"
    validate_result_file ipwho
  )
  unsafe_directory_status=$?
  if [ "$unsafe_directory_status" -ne 0 ]; then pass 'parent repair fails conservatively on an unsafe directory result entry'; else fail 'parent repair fails conservatively on an unsafe directory result entry'; fi
  if [ -d "$tmp/run/results/ipwho.json" ]; then pass 'conservative parent failure does not recursively remove an unsafe directory'; else fail 'conservative parent failure does not recursively remove an unsafe directory'; fi
  rm -rf "$tmp"
}

test_task7_static_orchestration_safety() {
  parallel_source=$(sed -n '/^run_parallel_collectors()/,/^}/p' "$SCRIPT")
  assert_contains "$parallel_source" 'batch_limit=6' 'scheduler source fixes the concurrency limit at six'
  assert_contains "$parallel_source" 'cancellation_requested' 'scheduler source checks shared cancellation state between batches'
  cancellation_source=$(sed -n '/^handle_cancellation()/,/^}/p' "$SCRIPT")
  assert_contains "$cancellation_source" 'record_cancellation' 'signal handler records shared cancellation without killing wrappers'
  if printf '%s\n' "$cancellation_source" | grep -F 'terminate_active_collectors' >/dev/null 2>&1; then fail 'signal handler does not kill only logical collector wrappers'; else pass 'signal handler does not kill only logical collector wrappers'; fi
  gate_source=$(sed -n '/^wait_for_collector_gate()/,/^}/p' "$SCRIPT")
  assert_contains "$gate_source" 'ready' 'collector wrapper start gate announces readiness before authorization'
  assert_contains "$gate_source" 'released' 'collector wrapper invokes no body before explicit gate release'
  publication_source=$(sed -n '/^publish_result_json()/,/^}/p' "$SCRIPT")
  assert_contains "$publication_source" 'mkdir "$lock_dir"' 'result ownership uses an atomic per-name reservation'
  assert_contains "$publication_source" 'link "$temp_file" "$result_file"' 'result publication uses exact-path POSIX link publication'
  if printf '%s\n' "$publication_source" | grep -F 'ln "$temp_file" "$result_file"' >/dev/null 2>&1; then fail 'result publication contains no unsafe raw ln fallback'; else pass 'result publication contains no unsafe raw ln fallback'; fi
  if grep -Eq 'wait[[:space:]]+-n|declare[[:space:]]+-A|(^|[[:space:]])mapfile([[:space:]]|$)|<[[:space:]]*\(' "$SCRIPT"; then
    fail 'production source avoids Bash-newer concurrency and collection constructs'
  else
    pass 'production source avoids Bash-newer concurrency and collection constructs'
  fi
  forbidden_a='check'; forbidden_b='.place'
  forbidden_c='ipapi'; forbidden_d='.is'
  forbidden_e='stop'; forbidden_f='forumspam'
  if grep -Fqi -e "$forbidden_a$forbidden_b" -e "$forbidden_c$forbidden_d" -e "$forbidden_e$forbidden_f" "$SCRIPT"; then
    fail 'production source contains no forbidden aggregate or API source'
  else
    pass 'production source contains no forbidden aggregate or API source'
  fi
  network_client='cu''rl'
  download_client='wg''et'
  pipe_shell='[|][[:space:]]*(ba)?sh'
  if grep -Ev '^[[:space:]]*#' "$SCRIPT" | grep -Ei "$network_client.*$pipe_shell|$download_client.*$pipe_shell" >/dev/null 2>&1; then
    fail 'production source contains no remote-code execution pipeline'
  else
    pass 'production source contains no remote-code execution pipeline'
  fi
  if grep -nE 'MAIL FROM|RCPT TO|DATA|VRFY|EXPN' "$SCRIPT" >/dev/null 2>&1; then
    fail 'production source contains no forbidden SMTP command'
  else
    pass 'production source contains no forbidden SMTP command'
  fi
}

test_run_deadline_and_timeout() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-run-timeout-test.XXXXXX") || return 1
  if [ "$(RUN_MAX_SECONDS=0 run_deadline_seconds)" = '0' ]; then
    pass 'zero disables the overall deadline'
  else
    fail "zero disables the overall deadline: got <$(RUN_MAX_SECONDS=0 run_deadline_seconds)>"
  fi
  if [ "$(RUN_MAX_SECONDS=90 run_deadline_seconds)" = '90' ]; then
    pass 'configured ninety-second deadline is kept'
  else
    fail "configured ninety-second deadline is kept: got <$(RUN_MAX_SECONDS=90 run_deadline_seconds)>"
  fi
  if [ "$(RUN_MAX_SECONDS=9999 run_deadline_seconds)" = '300' ]; then
    pass 'huge overall deadline clamps to five minutes'
  else
    fail "huge overall deadline clamps to five minutes: got <$(RUN_MAX_SECONDS=9999 run_deadline_seconds)>"
  fi

  (
    RUN_DIR=''
    CANCEL_REQUESTED=0
    CANCEL_STATUS=0
    WATCHDOG_PID=''
    init_runtime || exit 1
    RUN_MAX_SECONDS=1
    start_run_watchdog || exit 1
    elapsed=0
    while [ "$elapsed" -lt 50 ]; do
      run_timed_out && break
      sleep 0.2
      elapsed=$((elapsed + 1))
    done
    if run_timed_out && cancellation_requested; then
      printf 'watchdog-ok\n'
    else
      printf 'watchdog-miss\n'
    fi
    stop_run_watchdog
  ) > "$tmp/watchdog.out"
  if [ "$(sed -n '1p' "$tmp/watchdog.out")" = 'watchdog-ok' ]; then
    pass 'watchdog records a timeout after the deadline'
  else
    fail 'watchdog records a timeout after the deadline'
  fi

  (
    OUTPUT_MODE=json
    COLOR_MODE=never
    RUN_MAX_SECONDS=1
    require_commands() { return 0; }
    discover_ipv4() {
      elapsed=0
      while [ "$elapsed" -lt 40 ]; do
        cancellation_requested && break
        sleep 0.1
        elapsed=$((elapsed + 1))
      done
      jq -cn '{source:"fixture",status:"ok",ip:"203.0.113.109"}'
    }
    discover_ipv6() { jq -cn '{source:"fixture6",status:"unavailable"}'; }
    main --json
  ) > "$tmp/timeout.out" 2> "$tmp/timeout.err"
  timeout_status=$?
  assert_status "$timeout_status" 124 'main overall timeout exits 124'
  timeout_json=$(cat "$tmp/timeout.out")
  assert_single_json_object "$timeout_json" 'overall timeout emits exactly one fatal JSON object'
  assert_jq "$timeout_json" '.error.code' 'run_timeout' 'overall timeout uses the fixed fatal code'
  assert_contains "$(cat "$tmp/timeout.err")" '整体运行超时' 'overall timeout explains itself on stderr'
  rm -rf "$tmp"
}

test_review_fixes_regressions() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-review-fixes.XXXXXX") || return 1

  # 1. PTR with modern BIND 9 EDNS0 single-semicolon comment and RFC 2317 CNAME delegation
  result=$(
    dig() {
      if printf '%s\n' " $* " | grep -Fq ' -x '; then
        printf ';; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9001\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 1232\n;; ANSWER SECTION:\n4.3.2.1.in-addr.arpa.\t1800\tIN\tPTR\tmail.example.test.\n'
      else
        printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9002\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n\n;; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 1232\n;; ANSWER SECTION:\nmail.example.test.\t300\tIN\tA\t1.2.3.4\n'
      fi
    }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'ok' 'PTR NOERROR ignores single-semicolon EDNS0 diagnostic lines'
  assert_jq "$result" '.hostnames[0]' 'mail.example.test' 'PTR NOERROR with EDNS0 extracts hostname'
  assert_jq "$result" '.forward_confirmed' 'true' 'PTR NOERROR with EDNS0 confirms FCrDNS'

  result=$(
    dig() {
      if printf '%s\n' " $* " | grep -Fq ' -x '; then
        printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9003\n;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n4.3.2.1.in-addr.arpa.\t300\tIN\tCNAME\t4.0/25.3.2.1.in-addr.arpa.\n4.0/25.3.2.1.in-addr.arpa.\t300\tIN\tPTR\tvps.example.test.\n'
      else
        printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9004\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\nvps.example.test.\t300\tIN\tA\t1.2.3.4\n'
      fi
    }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'ok' 'PTR accepts RFC 2317 classless CNAME delegation'
  assert_jq "$result" '.hostnames[0]' 'vps.example.test' 'PTR RFC 2317 extracts delegated hostname'
  assert_jq "$result" '.forward_confirmed' 'true' 'PTR RFC 2317 supports FCrDNS'

  result=$(
    dig() {
      printf ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9005\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n5.3.2.1.in-addr.arpa.\t300\tIN\tPTR\twrong-owner.example.test.\n'
    }
    check_ptr '1.2.3.4'
  )
  assert_jq "$result" '.status' 'unknown' 'PTR rejects unrelated owner outside CNAME chain'

  # 2. Spamhaus ZEN real health codes (127.0.0.2 + 127.0.0.4 + 127.0.0.10), query-error health check, and Mailspike reputation codes
  result=$(
    dig() {
      query=''
      for dig_arg in "$@"; do query=$dig_arg; done
      if [ "$query" = '2.0.0.127.zen.spamhaus.org' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.4 127.0.0.10 127.0.0.2
      elif [ "${query#2.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      elif [ "${query#1.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NXDOMAIN "$query"
      elif [ "${query%.z.mailspike.net}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.18
      else
        mock_dig_a_response NXDOMAIN "$query"
      fi
    }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'map(select(.operator == "Spamhaus" and .status == "clean")) | length' '3' 'Spamhaus ZEN health check accepts real 127.0.0.2/4/10 multi-answer response'
  assert_jq "$result" 'map(select(.name == "Mailspike") | .status)[0]' 'clean' 'Mailspike good reputation code 127.0.0.18 is treated as clean'

  result=$(
    dig() {
      query=''
      for dig_arg in "$@"; do query=$dig_arg; done
      if [ "$query" = '2.0.0.127.zen.spamhaus.org' ]; then
        mock_dig_a_response NOERROR "$query" 127.255.255.254
      elif [ "${query#2.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      elif [ "${query#1.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NXDOMAIN "$query"
      elif [ "${query%.z.mailspike.net}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.10
      else
        mock_dig_a_response NXDOMAIN "$query"
      fi
    }
    check_dnsbl '1.2.3.4'
  )
  assert_jq "$result" 'map(select(.operator == "Spamhaus" and .reason == "Spamhaus query-error response code" and (.codes | index("127.255.255.254") != null))) | length' '3' 'Spamhaus open-resolver 127.255.255.254 during health check preserves query-error diagnostic'
  assert_jq "$result" 'map(select(.name == "Mailspike") | .status)[0]' 'listed' 'Mailspike bad reputation code 127.0.0.10 is treated as listed'

  # 3. Watchdog does not leave orphan sleep holding stdout, and interrupts a blocked collector on real timeout
  wd_start=$(date +%s)
  wd_out=$(
    bash -c '
      source "$1"
      RUN_MAX_SECONDS=10
      init_runtime || exit 1
      start_run_watchdog || exit 1
      stop_run_watchdog
      printf "watchdog-clean\n"
    ' bash "$SCRIPT"
  )
  wd_end=$(date +%s)
  wd_elapsed=$((wd_end - wd_start))
  if [ "$wd_out" = 'watchdog-clean' ] && [ "$wd_elapsed" -lt 4 ]; then
    pass 'stop_run_watchdog exits command substitution promptly without orphan sleep hang'
  else
    fail "stop_run_watchdog exits command substitution promptly without orphan sleep hang: elapsed=${wd_elapsed}s out=<$wd_out>"
  fi

  blocked_start=$(date +%s)
  (
    OUTPUT_MODE=json
    COLOR_MODE=never
    RUN_MAX_SECONDS=1
    require_commands() { return 0; }
    discover_ipv4() { jq -cn '{source:"fixture",status:"ok",ip:"203.0.113.109"}'; }
    discover_ipv6() { jq -cn '{source:"fixture6",status:"unavailable"}'; }
    collect_ipwho() { sleep 20; jq -cn '{source:"ipwho.is",status:"ok"}'; }
    collect_ripestat() { jq -cn '{source:"ripestat",status:"ok"}'; }
    collect_cymru() { jq -cn '{source:"team_cymru",status:"ok"}'; }
    collect_rdap() { jq -cn '{source:"rdap",status:"ok"}'; }
    collect_proxycheck() { jq -cn '{source:"proxycheck.io",status:"error"}'; }
    collect_tor() { jq -cn '{source:"tor_project",status:"ok",is_tor_exit:false}'; }
    main --json
  ) > "$tmp/blocked-timeout.out" 2> "$tmp/blocked-timeout.err"
  blocked_status=$?
  blocked_end=$(date +%s)
  blocked_elapsed=$((blocked_end - blocked_start))
  assert_status "$blocked_status" 124 'watchdog timeout interrupts a non-cooperative blocked collector with exit 124'
  if [ "$blocked_elapsed" -lt 6 ]; then
    pass 'watchdog timeout interrupts blocked collector promptly'
  else
    fail "watchdog timeout interrupts blocked collector promptly: elapsed=${blocked_elapsed}s"
  fi

  # 4. http_capture per-attempt retry avoids FIFO body concatenation and respects retry ceiling
  printf '0\n' > "$tmp/retry-count"
  result=$(
    RUN_DIR=$tmp
    HTTP_RETRIES=2
    RETRY_COUNT_FILE="$tmp/retry-count"
    curl() {
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then headers_file=$2; shift 2
        elif [ "$1" = '-o' ]; then body_file=$2; shift 2
        else shift
        fi
      done
      n=$(sed -n '1p' "$RETRY_COUNT_FILE")
      n=$((n + 1))
      printf '%s\n' "$n" > "$RETRY_COUNT_FILE"
      if [ "$n" -eq 1 ]; then
        printf 'HTTP/2 503\r\ncontent-type: text/html\r\n\r\n' > "$headers_file"
        printf '<html>transient 503 error</html>' > "$body_file"
        printf '503\thttps://example.test/api\ttext/html\n'
      else
        printf 'HTTP/2 200\r\ncontent-type: application/json\r\n\r\n' > "$headers_file"
        printf '{"ok":true}' > "$body_file"
        printf '200\thttps://example.test/api\tapplication/json\n'
      fi
    }
    http_capture retry_clean 'https://example.test/api'
  )
  assert_jq "$result" '.http_code' '200' 'http_capture retries transient HTTP 503 cleanly'
  assert_jq "$result" '.body_bytes' '11' 'retried response body is not concatenated with prior 503 error body'
  retried_body=$(cat "$(printf '%s' "$result" | jq -r '.body_file')")
  if [ "$retried_body" = '{"ok":true}' ]; then
    pass 'retried response stores only the final JSON payload'
  else
    fail "retried response stores only the final JSON payload: got <$retried_body>"
  fi

  # 5. YouTube large single-line extraction and LOGIN_REQUIRED preservation
  awk 'BEGIN { for (i = 0; i < 2000; i++) printf "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; printf "{\"playabilityStatus\":{\"status\":\"OK\"}}\n" }' > "$tmp/yt-large.html"
  yt_extracted=$(extract_youtube_playability_objects "$tmp/yt-large.html")
  assert_jq "$yt_extracted" '.status' 'OK' 'O(N) YouTube extractor handles large minified HTML lines cleanly'

  printf '<script>var x={"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you are not a bot"}};</script>\n' > "$tmp/yt-login-required.html"
  printf '{"title":"YouTube Demo","author_name":"Google Developers"}\n' > "$tmp/yt-oembed-ok.json"
  : > "$tmp/yt-login-calls.log"
  streaming=$(
    HTTP_LOG="$tmp/yt-login-calls.log"
    http_capture() {
      printf '%s|%s\n' "$1" "$2" >> "$HTTP_LOG"
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$FIXTURES/http/netflix-normal.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' ]; then
        service_http_meta "$tmp/yt-login-required.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$tmp/yt-oembed-ok.json" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$streaming" '.youtube.status' 'reachable_only' 'YouTube LOGIN_REQUIRED bot check is not masked as normal_flow via oembed'
  if grep -Fq '/oembed' "$tmp/yt-login-calls.log"; then
    fail 'YouTube LOGIN_REQUIRED suppresses oembed fallback'
  else
    pass 'YouTube LOGIN_REQUIRED suppresses oembed fallback'
  fi

  # 6. Non-2xx service response with brand keywords is not normal_flow
  result=$(classify_service_response grok 0 403 'https://grok.com/chat' "$FIXTURES/http/normal.headers" "$FIXTURES/http/grok-normal.html")
  assert_jq "$result" '.status' 'reachable_only' 'HTTP 403 Grok response cannot claim normal_flow'

  # 7. Scoring & consistency regressions: compromised/tor average, >=4 unknown DNSBL average, leased VPS & RIPE EU/MOAS
  for extra_avg in tor compromised; do
    jq --arg detection "$extra_avg" '
      .sources.tor_project.is_tor_exit = false |
      .sources.proxycheck.detections.proxy = false |
      .sources.proxycheck.detections.tor = false |
      .sources.proxycheck.detections.compromised = false |
      .sources.proxycheck.detections.vpn = false |
      .sources.proxycheck.detections.anonymous = false |
      .sources.proxycheck.detections.risk = 0 |
      .sources.proxycheck.detections.confidence = 0 |
      .sources.proxycheck.detections[$detection] = true
    ' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/avg-$extra_avg.json"
    summary=$(build_summary "$tmp/avg-$extra_avg.json")
    assert_jq "$summary" '.grade' 'average' "uncorroborated proxycheck $extra_avg produces average instead of good"
  done

  jq '.dnsbl |= map(.status = "unknown" | .codes = [] | .reason = "unavailable")' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/all-unknown-dnsbl.json"
  summary=$(build_summary "$tmp/all-unknown-dnsbl.json")
  assert_jq "$summary" '.grade' 'average' 'eight unknown DNSBL datasets cannot receive good grade'

  leased='{"ipwho":{"status":"ok","asn":64496,"country_code":"JP"},"ripe":{"status":"ok","asn":"64500","asns":["64500","64496"]},"cymru":{"status":"ok","asn":"64496","asns":["64496"]},"rdap":{"status":"ok","country":"US"},"proxycheck":{"status":"ok","network":{"asn":"AS64496"},"location":{"country_code":"JP"}}}'
  result=$(assess_ownership_consistency "$leased")
  assert_jq "$result" '.country_consistent' 'true' 'agreed geolocation sources are not marked conflicting by differing RIR RDAP registration country'
  assert_jq "$result" '.asn_consistent' 'true' 'RIPE multi-origin asns array matches other ASN sources'

  ripe_eu='{"ipwho":{"status":"ok","asn":64496,"country_code":"DE"},"ripe":{"status":"ok","asn":"64496"},"cymru":{"status":"error"},"rdap":{"status":"ok","country":"EU"},"proxycheck":{"status":"error"}}'
  result=$(assess_ownership_consistency "$ripe_eu")
  assert_jq "$result" '.country_consistent' 'true' 'RIPE regional placeholder EU does not create false country conflict'

  # 8. Grade colors, ANSI sanitization on third-party strings, and SCRIPT_VERSION in emit_fatal_error
  report_good=$(assemble_report "$FIXTURES/report/aggregate-hosting.json")
  printf '%s\n' "$report_good" > "$tmp/color-good.json"
  colored_good=$(COLOR_MODE=always OUTPUT_MODE=text render_text "$tmp/color-good.json")
  assert_contains "$colored_good" "$(printf '\033[1;32m')" 'good grade renders in green when color is enabled'

  report_poor=$(assemble_report "$FIXTURES/report/aggregate-poor.json")
  printf '%s\n' "$report_poor" > "$tmp/color-poor.json"
  colored_poor=$(COLOR_MODE=always OUTPUT_MODE=text render_text "$tmp/color-poor.json")
  assert_contains "$colored_poor" "$(printf '\033[1;31m')" 'poor grade renders in red when color is enabled'

  jq --arg evil "$(printf '\033[31mEVIL\033[0m\r\nFAKE_LINE')" '.sources.ipwho = {status:"ok",organization:$evil,country:"Japan",country_code:"JP"}' "$tmp/color-good.json" > "$tmp/ansi-org.json"
  sanitized_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/ansi-org.json")
  assert_not_contains "$sanitized_text" "$(printf '\033')" 'render_text strips ANSI escapes from untrusted third-party strings'
  assert_contains "$sanitized_text" 'EVIL FAKE_LINE' 'render_text flattens control newlines from untrusted third-party strings'

  fatal_custom=$(OUTPUT_MODE=json SCRIPT_VERSION='9.8.7' emit_fatal_error dependency_failure 2>/dev/null)
  assert_jq "$fatal_custom" '.meta.version' '9.8.7' 'emit_fatal_error reflects SCRIPT_VERSION dynamically'

  # 9. Cymru glob hardening, empty allocated field, multi-TXT longest prefix, and SMTP 550/451
  mkdir -p "$tmp/globdir"
  : > "$tmp/globdir/12345"
  result=$(
    cd "$tmp/globdir" || exit 1
    dig() { printf '"* | 203.0.113.0/24 | US | arin | 2020-01-01"\n'; }
    collect_cymru '203.0.113.109'
  )
  assert_jq "$result" '.status' 'error' 'Cymru validation rejects glob metacharacters without expanding files'

  result=$(
    dig() { printf '"64496 | 203.0.113.0/24 | US | arin | "\n'; }
    collect_cymru '203.0.113.109'
  )
  assert_jq "$result" '.status' 'ok' 'Cymru collector accepts empty allocated date field'

  result=$(
    dig() {
      printf '"64500 | 203.0.112.0/22 | US | arin | 2010-01-01"\n'
      printf '"64496 | 203.0.113.0/24 | US | arin | 2020-01-01"\n'
    }
    collect_cymru '203.0.113.109'
  )
  assert_jq "$result" '.status' 'ok' 'Cymru collector accepts multiple valid covering/specific TXT records'
  assert_jq "$result" '.prefix' '203.0.113.0/24' 'Cymru collector selects the most-specific prefix'

  printf '220 ready\n550 client host blocked\n' > "$tmp/smtp-550.txt"
  smtp=$(classify_smtp_transcript "$tmp/smtp-550.txt" 72)
  assert_jq "$smtp" '.status' 'remote_rejected' 'SMTP 550 rejection is classified as remote_rejected'

  printf '220 ready\n451 temporary greylist\n' > "$tmp/smtp-451.txt"
  smtp=$(classify_smtp_transcript "$tmp/smtp-451.txt" 72)
  assert_jq "$smtp" '.status' 'remote_rejected' 'SMTP 451 rejection is classified as remote_rejected'

  rm -rf "$tmp"
}

test_help
test_stdin_entrypoint
test_unknown_option
test_source_parsers
test_ownership_consistency
test_ipv4_validation
test_ipv6_validation
test_no_mandatory_perl
test_http_capture_bounds
test_http_capture_byte_exact
test_numeric_limit_canonicalization
test_http_prebody_failure_returns
test_http_limit_overrides
test_discovery_collectors
test_cymru_collector
test_collector_failures
test_strict_json_collectors
test_dns_parsing_and_score
test_dnsbl_queries_and_classification
test_spamhaus_codes_and_correlation
test_ptr_and_fcrdns
test_smtp_transcript_and_probe
test_service_classifiers
test_service_classifier_edges
test_service_fix_round_one_regressions
test_final_review_f3_challenge_origin_and_headers
test_service_result_normalization
test_service_collectors_and_safety
test_summary_scoring
test_final_review_f2_dnsbl_coverage_summary
test_summary_malformed_input
test_report_assembly_and_json_rendering
test_chinese_text_rendering
test_task6_fix_round_one_scoring
test_task6_renderer_invalid_inputs
test_task6_purity
test_task7_full_fixture_orchestration
test_task7_parallel_scheduler
test_task7_result_normalization_and_continuation
test_task7_result_name_safety
test_task7_main_order_and_failures
test_final_review_f1_fatal_contract
test_final_review_f5_partial_runtime_init_rollback
test_task7_main_json_text_fatal_and_renderer_paths
test_task7_signal_cancellation_and_pid_accounting
test_task7_main_stops_after_cancellation
test_task7_cancellation_start_gates
test_task7_preexisting_cancellation_interrupted_wait_drain
test_task7_gate_setup_failure_drains_launched_wrappers
test_task7_nested_descendant_cancellation_drain
test_task7_atomic_result_ownership
test_task7_exact_link_publication_races
test_task7_symlink_and_nonregular_result_safety
test_task7_parent_result_repair
test_task7_static_orchestration_safety
test_run_deadline_and_timeout
test_neighbor_quality_feature() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-neighbors-test.XXXXXX") || return 1

  # CLI flag & bounds
  help_out=$(bash "$SCRIPT" --help 2>&1)
  assert_contains "$help_out" '--no-neighbors' '--help documents --no-neighbors flag'
  if [ "$(NEIGHBORS_MODE=off neighbor_sample_size)" = '0' ]; then pass '--no-neighbors forces zero neighbor sample size'; else fail '--no-neighbors forces zero neighbor sample size'; fi
  if [ "$(NEIGHBORS_MODE=auto NEIGHBOR_SAMPLE_SIZE=999 neighbor_sample_size)" = '32' ]; then pass 'huge neighbor sample size clamps to 32'; else fail 'huge neighbor sample size clamps to 32'; fi
  if [ "$(NEIGHBORS_MODE=auto NEIGHBOR_SAMPLE_SIZE=bogus neighbor_sample_size)" = '12' ]; then pass 'invalid neighbor sample size falls back to 12'; else fail 'invalid neighbor sample size falls back to 12'; fi

  # Deterministic /24 neighbor selection
  selected=$(select_neighbor_ipv4s '203.0.113.109' 12)
  selected_count=$(printf '%s\n' "$selected" | awk 'NF {c++} END {print c + 0}')
  if [ "$selected_count" = '12' ]; then pass 'select_neighbor_ipv4s emits exact requested count'; else fail "select_neighbor_ipv4s emits exact requested count: got $selected_count"; fi
  if printf '%s\n' "$selected" | grep -Eq '^203\.0\.113\.(0|109|255)	'; then
    fail 'select_neighbor_ipv4s excludes self, network, and broadcast addresses'
  else
    pass 'select_neighbor_ipv4s excludes self, network, and broadcast addresses'
  fi
  assert_contains "$selected" "$(printf '203.0.113.108\tadjacent')" 'select_neighbor_ipv4s includes H-1 adjacent neighbor'
  assert_contains "$selected" "$(printf '203.0.113.110\tadjacent')" 'select_neighbor_ipv4s includes H+1 adjacent neighbor'
  unique_ips=$(printf '%s\n' "$selected" | awk -F '\t' '{print $1}' | sort -u | wc -l | tr -d ' ')
  if [ "$unique_ips" = '12' ]; then pass 'select_neighbor_ipv4s emits unique IPv4 neighbors'; else fail "select_neighbor_ipv4s emits unique IPv4 neighbors: got $unique_ips"; fi

  edge_selected=$(select_neighbor_ipv4s '203.0.113.1' 12)
  edge_count=$(printf '%s\n' "$edge_selected" | awk 'NF {c++} END {print c + 0}')
  if [ "$edge_count" = '12' ] && ! printf '%s\n' "$edge_selected" | grep -Eq '^203\.0\.113\.(0|1|255)	'; then
    pass 'select_neighbor_ipv4s handles .1 host boundary cleanly'
  else
    fail 'select_neighbor_ipv4s handles .1 host boundary cleanly'
  fi

  # Tor /24 subnet scan (zero network requests)
  printf '203.0.113.109\n203.0.113.5\n203.0.113.200\n198.51.100.9\n' > "$tmp/tor-list.txt"
  tor_scan=$(TOR_EXIT_LIST_FILE="$tmp/tor-list.txt" scan_tor_subnet_neighbors '203.0.113.109')
  assert_jq "$tor_scan" '.status' 'ok' 'Tor /24 scan succeeds on valid exit list'
  assert_jq "$tor_scan" '.other_exits_count' '2' 'Tor /24 scan counts other exits in same /24 excluding self'
  assert_jq "$tor_scan" '.sample_ips | join(",")' '203.0.113.5,203.0.113.200' 'Tor /24 scan returns same-subnet neighbor Tor IPs'

  printf '<html>not a tor list</html>\n' > "$tmp/tor-bad.txt"
  tor_bad=$(TOR_EXIT_LIST_FILE="$tmp/tor-bad.txt" scan_tor_subnet_neighbors '203.0.113.109')
  assert_jq "$tor_bad" '.status' 'unavailable' 'Tor /24 scan rejects invalid HTML content safely'

  # Skipped mode (--no-neighbors / NEIGHBOR_SAMPLE_SIZE=0) makes zero dig calls
  : > "$tmp/skipped-dig.log"
  skipped=$(
    DIG_LOG="$tmp/skipped-dig.log"
    NEIGHBORS_MODE=off
    dig() { printf '%s\n' "$*" >> "$DIG_LOG"; return 9; }
    check_neighbors '203.0.113.109'
  )
  assert_jq "$skipped" '.status' 'skipped' 'skipped neighbor check returns skipped status'
  if [ ! -s "$tmp/skipped-dig.log" ]; then pass 'skipped neighbor check performs zero dig calls'; else fail 'skipped neighbor check performs zero dig calls'; fi

  # Clean /24 (including Spamhaus PBL & Mailspike good reputation NOT counted as dirty!)
  printf '198.51.100.9\n' > "$tmp/tor-other.txt"
  clean_neighbors=$(
    TOR_EXIT_LIST_FILE="$tmp/tor-other.txt"
    NEIGHBOR_SAMPLE_SIZE=4
    dig() {
      query=''
      for dig_arg in "$@"; do query=$dig_arg; done
      if [ "$query" = '2.0.0.127.zen.spamhaus.org' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2 127.0.0.4 127.0.0.10
      elif [ "${query#2.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      elif [ "${query#1.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NXDOMAIN "$query"
      elif [ "$query" = '108.113.0.203.zen.spamhaus.org' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.10
      elif [ "$query" = '110.113.0.203.z.mailspike.net' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.18
      else
        mock_dig_a_response NXDOMAIN "$query"
      fi
    }
    check_neighbors '203.0.113.109'
  )
  assert_jq "$clean_neighbors" '.status' 'clean' 'clean /24 neighbors (including PBL and Mailspike good rep) classify as clean'
  assert_jq "$clean_neighbors" '.dnsbl.checked_count' '4' 'clean neighbor check records checked count'
  assert_jq "$clean_neighbors" '.dnsbl.listed_count' '0' 'clean neighbor check records zero listed neighbors'

  # Noisy /24: 1 adjacent neighbor listed on blocklist.de (1/8 = 12.5% < 25%, low risk)
  noisy_neighbors=$(
    TOR_EXIT_LIST_FILE="$tmp/tor-other.txt"
    NEIGHBOR_SAMPLE_SIZE=8
    dig() {
      query=''
      for dig_arg in "$@"; do query=$dig_arg; done
      if [ "$query" = '2.0.0.127.zen.spamhaus.org' ]; then
        mock_dig_a_response NOERROR "$query" 127.255.255.254
      elif [ "${query#2.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      elif [ "${query#1.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NXDOMAIN "$query"
      elif [ "$query" = '108.113.0.203.bl.blocklist.de' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      else
        mock_dig_a_response NXDOMAIN "$query"
      fi
    }
    check_neighbors '203.0.113.109'
  )
  assert_jq "$noisy_neighbors" '.status' 'noisy' 'one listed neighbor among eight classifies subnet as noisy'
  assert_jq "$noisy_neighbors" '.dnsbl.healthy_zones | index("zen.spamhaus.org") == null' 'true' 'unhealthy Spamhaus zone is skipped during neighbor sampling'
  assert_jq "$noisy_neighbors" '.dnsbl.listed_neighbors[0].ip' '203.0.113.108' 'noisy neighbor records dirty neighbor IP'
  assert_jq "$noisy_neighbors" '.dnsbl.listed_neighbors[0].relation' 'adjacent' 'noisy neighbor records adjacent relation'
  assert_jq "$noisy_neighbors" '.dnsbl.by_dataset["blocklist.de"]' '1' 'noisy neighbor records per-dataset hit distribution'

  # Bad /24: >= 25% listed or >= 2 Tor exits
  bad_neighbors=$(
    TOR_EXIT_LIST_FILE="$tmp/tor-list.txt"
    NEIGHBOR_SAMPLE_SIZE=4
    dig() {
      query=''
      for dig_arg in "$@"; do query=$dig_arg; done
      if [ "${query#2.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      elif [ "${query#1.0.0.127.}" != "$query" ]; then
        mock_dig_a_response NXDOMAIN "$query"
      elif [ "$query" = '108.113.0.203.truncate.gbudb.net' ] || [ "$query" = '110.113.0.203.bl.spamcop.net' ]; then
        mock_dig_a_response NOERROR "$query" 127.0.0.2
      else
        mock_dig_a_response NXDOMAIN "$query"
      fi
    }
    check_neighbors '203.0.113.109'
  )
  assert_jq "$bad_neighbors" '.status' 'bad' 'high neighbor hit rate and multiple Tor exits classify subnet as bad'
  assert_jq "$bad_neighbors" '.tor.other_exits_count' '2' 'bad subnet preserves Tor neighbor count'
  assert_jq "$bad_neighbors" '.dnsbl.listed_count' '2' 'bad subnet records listed neighbor count'
  assert_jq "$bad_neighbors" '.dnsbl.high_risk_listed_count' '1' 'bad subnet tracks high-risk listed neighbors'

  # All zones unhealthy and no Tor hits -> unknown
  unknown_neighbors=$(
    TOR_EXIT_LIST_FILE="$tmp/tor-other.txt"
    NEIGHBOR_SAMPLE_SIZE=4
    dig() { return 9; }
    check_neighbors '203.0.113.109'
  )
  assert_jq "$unknown_neighbors" '.status' 'unknown' 'neighbors classify as unknown when no healthy DNSBL zones exist'

  # Summary stays good (advisory limitation only, per user requirement) and render_text shows section 7
  jq --argjson nb "$bad_neighbors" '.neighbors = $nb' "$FIXTURES/report/aggregate-hosting.json" > "$tmp/agg-bad-neighbors.json"
  nb_summary=$(build_summary "$tmp/agg-bad-neighbors.json")
  assert_jq "$nb_summary" '.grade' 'good' 'bad neighbors do not downgrade own IP summary grade'
  assert_jq "$nb_summary" '.limitations | any(.[]; test("坏邻居密集"))' 'true' 'bad neighbors append advisory limitation to summary'

  nb_report=$(assemble_report "$tmp/agg-bad-neighbors.json")
  printf '%s\n' "$nb_report" > "$tmp/report-bad-neighbors.json"
  nb_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/report-bad-neighbors.json")
  assert_contains "$nb_text" '7. 同段邻居质量（/24）' 'text report renders section 7 for /24 neighbors'
  assert_contains "$nb_text" '网段：203.0.*.*/24' 'text report masks neighbor subnet by default'
  assert_contains "$nb_text" '邻居评价：较差（坏邻居密集）' 'text report renders bad neighbor label'
  assert_contains "$nb_text" '203.0.*.* [相邻: GBUdb Truncate]' 'text report masks abnormal neighbor IP by default'
  nb_full_text=$(FULL_IP=1 COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/report-bad-neighbors.json")
  assert_contains "$nb_full_text" '网段：203.0.113.0/24' 'FULL_IP=1 text report shows full neighbor subnet'
  assert_contains "$nb_full_text" '203.0.113.108 [相邻: GBUdb Truncate]' 'FULL_IP=1 text report lists full abnormal neighbor IP with relation and dataset'
  assert_contains "$nb_text" '8. 综合结论与限制' 'text report shifts summary to section 8'

  rm -rf "$tmp"
}

test_v2_enhancements() {
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/ip-quality-v2-test.XXXXXX") || return 1

  # 1. Case-insensitive organization consistency
  report_base=$(assemble_report "$FIXTURES/report/aggregate-hosting.json")
  printf '%s\n' "$report_base" | jq '
    .sources.ipwho = {status:"ok",asn:36352,organization:"Racknerd LLC",country:"United States",country_code:"US"} |
    .sources.rdap = {status:"ok",registrant:"RackNerd LLC",country:"US"} |
    .sources.proxycheck.network = {asn:"AS36352",range:"203.0.113.0/24",organisation:"RackNerd LLC"}
  ' > "$tmp/org-ci.json"
  org_ci_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/org-ci.json")
  assert_contains "$org_ci_text" '组织：RackNerd LLC' 'case-only organization difference renders as consistent preferred casing'
  assert_not_contains "$org_ci_text" '组织：不一致' 'case-only organization difference does not claim inconsistency'

  printf '%s\n' "$report_base" | jq '
    .sources.ipwho = {status:"ok",asn:36352,organization:"racknerd llc",country:"United States",country_code:"US"} |
    .sources.rdap = {status:"ok",registrant:"RackNerd LLC",country:"US"} |
    .sources.proxycheck.status = "error"
  ' > "$tmp/org-ci-tie.json"
  org_ci_tie=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/org-ci-tie.json")
  assert_contains "$org_ci_tie" '组织：RackNerd LLC' 'case-insensitive tie prefers RDAP casing'

  # 2. Default IP masking (IPv4, IPv6, CIDR, IP-embedded PTR) & -f/--full-ip flag
  printf '%s\n' "$report_base" | jq '
    .network.ipv4 = "203.0.113.109" |
    .network.ipv6 = "2001:db8:85a3::1" |
    .network.ipv6_status = "ok" |
    .reputation.ptr = {status:"ok",forward_confirmed:true,hostnames:["203-0-113-109.static.example.test"]}
  ' > "$tmp/mask-report.json"
  masked_text=$(FULL_IP=0 COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/mask-report.json")
  assert_contains "$masked_text" 'IPv4：203.0.*.*' 'default masked text hides IPv4 last two octets'
  assert_contains "$masked_text" 'IPv6：2001:db8:*:*' 'default masked text hides IPv6 trailing hextets'
  assert_contains "$masked_text" 'PTR：存在，正向确认（203-0-*-*.static.example.test）' 'default masked text scrubs embedded IPv4 from PTR hostname'
  assert_not_contains "$masked_text" '203.0.113.109' 'default masked text does not leak raw IPv4'

  unmasked_text=$(FULL_IP=1 COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/mask-report.json")
  assert_contains "$unmasked_text" 'IPv4：203.0.113.109' 'FULL_IP=1 shows full IPv4'
  assert_contains "$unmasked_text" 'IPv6：2001:db8:85a3::1' 'FULL_IP=1 shows full IPv6'
  assert_contains "$unmasked_text" 'PTR：存在，正向确认（203-0-113-109.static.example.test）' 'FULL_IP=1 shows full PTR hostname'

  (
    FULL_IP=0
    parse_args -f && [ "$FULL_IP" -eq 1 ]
  ) && pass '-f sets FULL_IP=1' || fail '-f sets FULL_IP=1'
  (
    FULL_IP=0
    parse_args --full-ip && [ "$FULL_IP" -eq 1 ]
  ) && pass '--full-ip sets FULL_IP=1' || fail '--full-ip sets FULL_IP=1'

  # 3. Proxy option (-x/--proxy) validation, curl wiring, SMTP skip, and no credential leak
  (
    PROXY_URL=''
    parse_args -x 'socks5h://127.0.0.1:1080' && [ "$PROXY_URL" = 'socks5h://127.0.0.1:1080' ]
  ) && pass '-x accepts valid socks5h proxy URL' || fail '-x accepts valid socks5h proxy URL'
  (
    PROXY_URL=''
    parse_args --proxy='http://user:secret@127.0.0.1:7890' && [ "$PROXY_URL" = 'http://user:secret@127.0.0.1:7890' ]
  ) && pass '--proxy= accepts valid HTTP proxy URL' || fail '--proxy= accepts valid HTTP proxy URL'

  bad_proxy_out=$(bash "$SCRIPT" -x 'ftp://127.0.0.1:21' 2>&1)
  bad_proxy_status=$?
  assert_status "$bad_proxy_status" 2 'unsupported proxy scheme exits 2'
  assert_contains "$bad_proxy_out" '无效代理地址' 'unsupported proxy scheme prints clear error'

  missing_proxy_out=$(bash "$SCRIPT" --proxy 2>&1)
  missing_proxy_status=$?
  assert_status "$missing_proxy_status" 2 'missing --proxy argument exits 2'

  proxy_curl_args="$tmp/proxy-curl.args"
  : > "$proxy_curl_args"
  (
    RUN_DIR=$tmp
    PROXY_URL='socks5h://127.0.0.1:1080'
    PROXY_ARGS_FILE=$proxy_curl_args
    curl() {
      printf '%s\n' "$@" > "$PROXY_ARGS_FILE"
      headers_file=''; body_file=''
      while [ "$#" -gt 0 ]; do
        if [ "$1" = '-D' ]; then headers_file=$2; shift 2
        elif [ "$1" = '-o' ]; then body_file=$2; shift 2
        else shift
        fi
      done
      printf 'HTTP/2 200\r\n\r\n' > "$headers_file"
      printf '{"ok":true}' > "$body_file"
      printf '200\thttps://example.test/\tapplication/json\n'
    }
    http_capture proxy_test 'https://example.test/' 4 >/dev/null
  )
  proxy_args_content=$(cat "$proxy_curl_args")
  assert_contains "$proxy_args_content" '--proxy' 'http_capture passes --proxy when PROXY_URL is set'
  assert_contains "$proxy_args_content" 'socks5h://127.0.0.1:1080' 'http_capture passes exact PROXY_URL value'
  if grep -Fxq -- '-4' "$proxy_curl_args"; then
    fail 'http_capture omits -4/-6 family flag when routing through proxy'
  else
    pass 'http_capture omits -4/-6 family flag when routing through proxy'
  fi

  rm -f "$tmp/proxy-smtp-marker"
  proxy_smtp=$(
    PROXY_URL='http://user:supersecret@127.0.0.1:7890'
    SMTP_MARKER="$tmp/proxy-smtp-marker"
    run_smtp25_handshake() { : > "$SMTP_MARKER"; return 0; }
    check_smtp25
  )
  assert_jq "$proxy_smtp" '.status' 'untested' 'SMTP 25 is untested in proxy mode'
  assert_contains "$proxy_smtp" 'proxy mode' 'SMTP 25 explains proxy mode skip'
  if [ ! -e "$tmp/proxy-smtp-marker" ]; then pass 'SMTP 25 makes no direct TCP connection in proxy mode'; else fail 'SMTP 25 makes no direct TCP connection in proxy mode'; fi

  proxy_v6=$(
    PROXY_URL='socks5h://127.0.0.1:1080'
    http_capture() { jq -cn '{curl_status:97,body_writer_status:0,body_status:"ok",body_bytes:0,body_limit:1024,http_code:"000",final_url:"https://api6.ipify.org?format=json",content_type:"",headers_file:"",body_file:"",error:"socks error"}'; }
    discover_ipv6
  )
  assert_jq "$proxy_v6" '.status' 'unavailable' 'IPv6 discovery classifies proxy SOCKS failure as unavailable'

  printf '%s\n' "$report_base" | jq '.meta.proxy_enabled = true | .mail = {source:"smtp25",host:"smtp.freesmtpservers.com",port:25,status:"untested",reason:"SMTP port 25 probe is skipped in proxy mode"}' > "$tmp/proxy-agg.json"
  proxy_summary=$(build_summary "$tmp/proxy-agg.json")
  assert_jq "$proxy_summary" '.limitations | any(.[]; test("代理模式"))' 'true' 'proxy mode appends SMTP skip advisory limitation'
  proxy_report=$(assemble_report "$tmp/proxy-agg.json")
  printf '%s\n' "$proxy_report" > "$tmp/proxy-report.json"
  proxy_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/proxy-report.json")
  assert_contains "$proxy_text" '探测模式：代理出口' 'text report marks proxy mode clearly'
  assert_contains "$proxy_text" 'SMTP 25：未测试（代理模式跳过）' 'text report marks SMTP 25 as skipped in proxy mode'

  # 4. Deep Netflix (full vs originals_only vs region) and YouTube (region, CN, Premium)
  printf 'HTTP/2 200\r\nx-originating-url: http://www.netflix.com/jp-en/title/70143836\r\n\r\n' > "$tmp/nf-jp.headers"
  printf '<title>Watch Breaking Bad | Netflix</title><a>Join Now</a>\n' > "$tmp/nf-bb-jp.html"
  printf '<title>Netflix</title><h1>Unlimited movies, TV shows, and more</h1>\n' > "$tmp/nf-home.html"
  printf 'HTTP/2 200\r\nx-originating-url: http://www.netflix.com/title/70143836\r\n\r\n' > "$tmp/nf-us.headers"
  printf '<div>Oh no! This title currently isn’t available to watch in your country.</div><h1>Breaking Bad</h1><script>{"country":"US"}</script>\n' > "$tmp/nf-bb-unavail.html"
  printf '<div>Oh no! This title currently isn'\''t available to watch in your country.</div><h1>LEGO Ninjago</h1><script>{"country":"US"}</script>\n' > "$tmp/nf-ninjago-unavail.html"
  printf '<title>YouTube</title><script>var x={"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you are not a bot"},"INNERTUBE_CONTEXT_GL":"US"};</script>\n' > "$tmp/yt-us-bot.html"
  printf '<title>YouTube</title><script>var x={"playabilityStatus":{"status":"OK"},"INNERTUBE_CONTEXT_GL":"CN"};</script>\n' > "$tmp/yt-cn-ok.html"
  printf '<title>YouTube Premium</title><script>{"INNERTUBE_CONTEXT_GL":"US"}</script><button>Try 1 month for $0</button>\n' > "$tmp/yt-prem-us.html"
  printf '<title>YouTube Premium</title><script>{"INNERTUBE_CONTEXT_GL":"CN"}</script><p>YouTube Premium is not available in your country</p>\n' > "$tmp/yt-prem-cn.html"

  nf_jp_stream=$(
    http_capture() {
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$tmp/nf-home.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/70143836' ]; then
        service_http_meta "$tmp/nf-bb-jp.html" "$tmp/nf-jp.headers" 200 'https://www.netflix.com/jp-en/title/70143836'
      elif [ "$2" = 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' ]; then
        service_http_meta "$tmp/yt-cn-ok.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.youtube.com/premium?hl=en' ]; then
        service_http_meta "$tmp/yt-prem-cn.html" "$FIXTURES/http/normal.headers" 200 "$2"
      else
        service_http_meta "$tmp/nf-home.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$nf_jp_stream" '.netflix.status' 'normal_flow' 'Netflix JP full catalog keeps normal_flow'
  assert_jq "$nf_jp_stream" '.netflix.catalog_access' 'full' 'Netflix JP full catalog reports full'
  assert_jq "$nf_jp_stream" '.netflix.region' 'JP' 'Netflix JP region extracted from x-originating-url header'
  assert_jq "$nf_jp_stream" '.youtube.status' 'normal_flow' 'YouTube CN watch page keeps normal_flow'
  assert_jq "$nf_jp_stream" '.youtube.region' 'CN' 'YouTube CN region extracted from INNERTUBE_CONTEXT_GL'
  assert_jq "$nf_jp_stream" '.youtube.premium_available' 'false' 'YouTube Premium unavailability detected on CN page'

  nf_orig_stream=$(
    http_capture() {
      if [ "$2" = 'https://www.netflix.com/' ]; then
        service_http_meta "$tmp/nf-home.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/70143836' ]; then
        service_http_meta "$tmp/nf-bb-unavail.html" "$tmp/nf-us.headers" 200 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/81280792' ]; then
        service_http_meta "$tmp/nf-ninjago-unavail.html" "$tmp/nf-us.headers" 200 "$2"
      elif [ "$2" = 'https://www.netflix.com/title/80018499' ]; then
        service_http_meta "$FIXTURES/http/netflix-normal.html" "$tmp/nf-us.headers" 200 "$2"
      elif [ "$2" = 'https://www.youtube.com/watch?v=M7lc1UVf-VE&hl=en' ]; then
        service_http_meta "$tmp/yt-us-bot.html" "$FIXTURES/http/normal.headers" 200 "$2"
      elif [ "$2" = 'https://www.youtube.com/premium?hl=en' ]; then
        service_http_meta "$tmp/yt-prem-us.html" "$FIXTURES/http/normal.headers" 200 "$2"
      fi
    }
    check_streaming_services
  )
  assert_jq "$nf_orig_stream" '.netflix.status' 'normal_flow' 'Netflix originals-only keeps normal_flow'
  assert_jq "$nf_orig_stream" '.netflix.catalog_access' 'originals_only' 'Netflix HTTP 200 Oh-no non-originals with working Test Patterns reports originals_only'
  assert_jq "$nf_orig_stream" '.netflix.region' 'US' 'Netflix originals-only extracts US region'
  assert_jq "$nf_orig_stream" '.youtube.status' 'reachable_only' 'YouTube LOGIN_REQUIRED stays reachable_only'
  assert_jq "$nf_orig_stream" '.youtube.region' 'US' 'YouTube LOGIN_REQUIRED still extracts US region'
  assert_jq "$nf_orig_stream" '.youtube.premium_available' 'true' 'YouTube Premium availability probed alongside LOGIN_REQUIRED watch page'

  printf '%s\n' "$report_base" | jq --argjson st "$nf_orig_stream" '.streaming = $st' > "$tmp/stream-orig-report.json"
  stream_orig_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/stream-orig-report.json")
  assert_contains "$stream_orig_text" 'Netflix：正常匿名流程（仅自制剧，地区：US）' 'text report renders Netflix originals-only and region'
  assert_contains "$stream_orig_text" 'YouTube：仅可达，无法确认完整功能（地区：US，Premium 可用）' 'text report renders YouTube region and Premium status'

  printf '%s\n' "$report_base" | jq --argjson st "$nf_jp_stream" '.streaming = $st' > "$tmp/stream-jp-report.json"
  stream_jp_text=$(COLOR_MODE=never OUTPUT_MODE=text render_text "$tmp/stream-jp-report.json")
  assert_contains "$stream_jp_text" 'Netflix：正常匿名流程（全片库，地区：JP）' 'text report renders Netflix full catalog and JP region'
  assert_contains "$stream_jp_text" 'YouTube：正常匿名流程（地区：CN/疑似送中，Premium 不可用）' 'text report highlights YouTube CN region and Premium unavailable'

  # 5. Tightened SMTP 25 timeout default & ceiling
  timeout_used_file="$tmp/smtp-timeout-used"
  (
    SMTP_TIMEOUT=''
    TIMEOUT_FILE=$timeout_used_file
    smtp_timeout_command() { printf 'mock_timeout\n'; }
    dig() { printf '203.0.113.25\n'; }
    mock_timeout() { printf '%s\n' "$1" > "$TIMEOUT_FILE"; return 124; }
    run_smtp25_handshake "$tmp/t.txt" "$tmp/e.txt"
  )
  if [ "$(sed -n '1p' "$timeout_used_file")" = '7' ]; then
    pass 'SMTP 25 defaults to tightened 7-second timeout'
  else
    fail "SMTP 25 defaults to tightened 7-second timeout: got <$(sed -n '1p' "$timeout_used_file")>"
  fi
  (
    SMTP_TIMEOUT='999'
    TIMEOUT_FILE=$timeout_used_file
    smtp_timeout_command() { printf 'mock_timeout\n'; }
    dig() { printf '203.0.113.25\n'; }
    mock_timeout() { printf '%s\n' "$1" > "$TIMEOUT_FILE"; return 124; }
    run_smtp25_handshake "$tmp/t.txt" "$tmp/e.txt"
  )
  if [ "$(sed -n '1p' "$timeout_used_file")" = '20' ]; then
    pass 'SMTP 25 timeout clamps at 20-second ceiling'
  else
    fail "SMTP 25 timeout clamps at 20-second ceiling: got <$(sed -n '1p' "$timeout_used_file")>"
  fi

  rm -rf "$tmp"
}

test_review_fixes_regressions
test_neighbor_quality_feature
test_v2_enhancements
printf '%s passed, %s failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
