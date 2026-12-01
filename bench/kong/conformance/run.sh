#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
KONG_TARGET_VERSION="${SOUNDCHECK_KONG_TARGET_VERSION:-3.9.3}"
case "$KONG_TARGET_VERSION" in
  3.9.3)
    KONG_IMAGE="kong:3.9.3@sha256:ca71c5591eabaf18de96d26b7eed5e2fdb590dac141e467a779c38017e5bdf81"
    ;;
  3.9.5)
    KONG_IMAGE="kong:3.9.5@sha256:e9b87ddd0e6087792586e2cbba5ce91eadcbdd3d3673249aa4606f7207408c0d"
    ;;
  *)
    echo "Unsupported Kong conformance target version: $KONG_TARGET_VERSION" >&2
    exit 2
    ;;
esac
CONTAINER_ID=""
MATRIX="${1:-all}"
EXACT_COUNT=0
CONSERVATIVE_COUNT=0
UNSUPPORTED_COUNT=0
if [[ $# -gt 1 || ( "$MATRIX" != all && "$MATRIX" != routing && "$MATRIX" != auth &&
      "$MATRIX" != supported && "$MATRIX" != paths && "$MATRIX" != sni && "$MATRIX" != acl && "$MATRIX" != boundaries && "$MATRIX" != plugins &&
      "$MATRIX" != ip && "$MATRIX" != termination && "$MATRIX" != oss-auth ) ]]; then
  echo "Usage: run.sh [all|routing|auth|supported|paths|sni|acl|boundaries|plugins|ip|termination|oss-auth]" >&2
  exit 2
fi

valid_ipv4() {
  local value="$1" octet
  local octets=()
  [[ "$value" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  IFS='.' read -r -a octets <<< "$value"
  for octet in "${octets[@]}"; do
    [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ && "$octet" -le 255 ]] || return 1
  done
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ "$status" -ne 0 ]]; then
    echo "Checks completed before failure: exact=$EXACT_COUNT conservative=$CONSERVATIVE_COUNT unsupported-boundary=$UNSUPPORTED_COUNT" >&2
  fi
  if [[ -n "$CONTAINER_ID" ]]; then
    if [[ "$status" -ne 0 ]]; then
      echo "Kong container diagnostics ($CONTAINER_ID):" >&2
      docker inspect --format '{{json .State}}' "$CONTAINER_ID" >&2 || true
      docker logs --tail 200 "$CONTAINER_ID" >&2 || true
    fi
    docker rm --force "$CONTAINER_ID" >/dev/null 2>&1 || true
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cd "$REPO_ROOT"
eval "$(opam env)"
dune build --root "$REPO_ROOT" bench/kong_model_oracle.exe
ORACLE="$REPO_ROOT/_build/default/bench/kong_model_oracle.exe"
echo "Kong differential conformance image: $KONG_IMAGE"

run_flavor() {
  local flavor="$1"
  local port="$2"
  local tls_port="$3"
  local matrix="$4"
  local config="$5"
  local probes="$6"
  local failures=0
  local probe_count=0
  local container_name="soundcheck-kong-conformance-${flavor}"
  # Keep this array nonempty for the macOS system Bash 3.x nounset behavior.
  local matrix_environment=(--env KONG_ALLOW_DEBUG_HEADER=on)
  if [[ "$matrix" == hosts ]]; then
    # Make the compatible router's omitted Host-port default independent of
    # Docker's published port: its advertised HTTP/HTTPS ports are explicitly
    # mapped to 80/443. Request destination ports remain outside the model.
    matrix_environment+=(--env KONG_PORT_MAPS=80:8000,443:8443)
  fi
  if [[ "$matrix" == ip || "$matrix" == termination ]]; then
    # Synthetic source addresses only, on this invocation's loopback container.
    # Trusting all transport peers is NOT a production recommendation. The
    # single reserved header is authored from the same field as the oracle IP.
    matrix_environment+=(--env KONG_TRUSTED_IPS=0.0.0.0/0
      --env KONG_REAL_IP_HEADER=X-Soundcheck-Client-IP --env KONG_REAL_IP_RECURSIVE=off)
  fi

  # Track only a container this invocation created. A name collision must not
  # make the exit trap remove another run's container. Keep creation separate
  # from startup so startup/port failures still leave an owned ID to clean up.
  CONTAINER_ID="$(docker create --name "$container_name" \
    --publish "127.0.0.1:${port}:8000" \
    --publish "127.0.0.1:${tls_port}:8443" \
    --volume "$config:/kong/declarative/kong.yml:ro" \
    --env KONG_DATABASE=off \
    --env KONG_DECLARATIVE_CONFIG=/kong/declarative/kong.yml \
    --env KONG_ROUTER_FLAVOR="$flavor" \
    "${matrix_environment[@]}" \
    "$KONG_IMAGE")"
  docker start "$CONTAINER_ID" >/dev/null

  local ready=false
  local attempt
  for attempt in {1..30}; do
    if curl --silent --noproxy '*' --output /dev/null --max-time 2 \
        "http://127.0.0.1:${port}/not-configured"; then
      ready=true
      break
    fi
    if [[ "$(docker inspect --format '{{.State.Running}}' "$CONTAINER_ID")" != "true" ]]; then
      break
    fi
    sleep 1
  done
  if [[ "$ready" != "true" ]]; then
    echo "Kong failed to become ready for router flavor $flavor" >&2
    return 1
  fi

  while IFS='|' read -r name scheme method path host sni principal headers expected_decision expected_route expected_service expected_status model_class flavors source_ip query extra; do
    [[ -z "$name" || "$name" == \#* ]] && continue
    if [[ -n "$extra" || -z "$expected_status" ||
          ( "$scheme" != http && "$scheme" != https ) ||
          ( "$principal" != anonymous && "$principal" != authenticated &&
            ! "$principal" =~ ^consumer:[a-zA-Z0-9_-]+$ ) ||
          ( "$expected_decision" != allow && "$expected_decision" != deny ) ||
          -z "$expected_route" || -z "$expected_service" ||
          ( "$expected_status" != - && ! "$expected_status" =~ ^[1-5][0-9][0-9]$ ) ||
          ( "$model_class" != exact && "$model_class" != conservative && "$model_class" != unsupported ) ||
          ( "$flavors" != both && "$flavors" != traditional && "$flavors" != traditional_compatible ) ||
          -z "$source_ip" || "$path" == *'?'* || "$path" == *'#'* ]]; then
      echo "Invalid probe metadata [$matrix/$name]" >&2
      return 1
    fi
    # The optional sixteenth field is transport-only. Query state is absent
    # from the symbolic request; conditional termination remains conservative.
    # Accept literal ASCII key=value pairs only, with no URL metacharacters,
    # escapes, whitespace, fragments, or curl glob syntax in names/values.
    if [[ -n "$query" && "$query" != - ]]; then
      local query_pattern='^[a-zA-Z0-9_-]+=[a-zA-Z0-9_-]*(&[a-zA-Z0-9_-]+=[a-zA-Z0-9_-]*)*$'
      if [[ "$matrix" != termination || ! "$query" =~ $query_pattern ]]; then
        echo "Invalid probe query [$matrix/$name]" >&2
        return 1
      fi
    fi
    if [[ "$source_ip" == - && ( "$matrix" == ip || "$matrix" == termination ) ]]; then
      echo "Missing probe source IP [$matrix/$name]" >&2
      return 1
    fi
    if [[ "$source_ip" != - ]]; then
      if ! valid_ipv4 "$source_ip" || [[ "$matrix" != ip && "$matrix" != termination ]]; then
        echo "Invalid probe source IP [$matrix/$name]: $source_ip" >&2
        return 1
      fi
    fi
    [[ "$flavors" == both || "$flavors" == "$flavor" ]] || continue
    probe_count=$((probe_count + 1))
    local host_value="127.0.0.1"
    local curl_args=(--silent --show-error --noproxy '*' --path-as-is \
      --connect-timeout 2 --max-time 10 --output /dev/null --dump-header - \
      --request "$method" --header "Kong-Debug: 1")
    local oracle_sni=""
    local request_url="http://127.0.0.1:${port}${path}"
    local oracle_args=()
    if [[ "$scheme" == "https" ]]; then
      local tls_name="127.0.0.1"
      if [[ "$sni" != "-" ]]; then
        tls_name="$sni"
        oracle_sni="$sni"
      fi
      request_url="https://${tls_name}:${tls_port}${path}"
      curl_args+=(--insecure --resolve "${tls_name}:${tls_port}:127.0.0.1")
    fi
    if [[ -n "$query" && "$query" != - ]]; then
      request_url+="?$query"
    fi
    if [[ "$host" != "-" ]]; then
      host_value="$host"
      curl_args+=(--header "Host: $host")
    fi
    local oracle_source_ip=0.0.0.0
    if [[ "$source_ip" != - ]]; then
      oracle_source_ip="$source_ip"
      curl_args+=(--header "X-Soundcheck-Client-IP: $source_ip")
    fi
    oracle_args=("$config" "$principal" "$scheme" "$method" "$path" "$host_value" "$oracle_sni" "$oracle_source_ip")
    if [[ "$headers" != "-" ]]; then
      local request_headers=()
      local header header_name
      IFS=';' read -r -a request_headers <<< "$headers"
      for header in "${request_headers[@]}"; do
        if [[ "$header" != *:* ]]; then
          echo "Invalid probe header [$matrix/$name]: $header" >&2
          return 1
        fi
        header_name="$(printf '%s' "${header%%:*}" | tr '[:upper:]' '[:lower:]')"
        if [[ ! "$header_name" =~ ^[a-z0-9_-]+$ ]]; then
          echo "Invalid probe header name [$matrix/$name]: $header_name" >&2
          return 1
        fi
        if [[ "$header_name" == x-soundcheck-client-ip ]]; then
          echo "Reserved source-IP header in probe [$matrix/$name]" >&2
          return 1
        fi
        curl_args+=(--header "$header")
        oracle_args+=("$header")
      done
    fi

    local response actual_status actual_route actual_service actual_upstream actual_decision expected model actual
    # curl canonicalizes URL hostnames before TLS. These authored cases
    # need the exact SNI bytes, including case and a final dot, so the raw TLS
    # transport sends them without URL normalization.
    if [[ "$matrix" == sni && "$scheme" == https &&
          ( "$name" == wild-sni-*-uppercase || "$name" == wild-sni-*-final-dot ||
            "$name" == sni-edge-uppercase || "$name" == sni-edge-final-dot ) ]]; then
      if ! response="$(python3 "$SCRIPT_DIR/raw_sni_request.py" \
                         "$tls_port" "$method" "$path" "$host_value" "$sni")"; then
        echo "Raw SNI request failed [$flavor/$matrix/$name]" >&2
        return 1
      fi
    elif ! response="$(curl "${curl_args[@]}" "$request_url")"; then
      echo "Request failed [$flavor/$matrix/$name] $scheme $method $path" >&2
      return 1
    fi
    actual_status="$(printf '%s\n' "$response" | awk \
      '/^HTTP\// { code=$2 } END { print code }')"
    if [[ ! "$actual_status" =~ ^[1-5][0-9][0-9]$ ]]; then
      echo "Invalid HTTP response [$flavor/$matrix/$name]" >&2
      return 1
    fi
    actual_route="$(printf '%s\n' "$response" | awk -F ': *' \
      'tolower($1) == "kong-route-name" { sub("\\r$", "", $2); print $2 }' | tail -1)"
    actual_service="$(printf '%s\n' "$response" | awk -F ': *' \
      'tolower($1) == "kong-service-name" { sub("\\r$", "", $2); print $2 }' | tail -1)"
    actual_upstream="$(printf '%s\n' "$response" | awk -F ': *' \
      'tolower($1) == "x-kong-upstream-latency" { sub("\\r$", "", $2); print $2 }' | tail -1)"
    actual_route="${actual_route:--}"
    actual_service="${actual_service:--}"
    if [[ -n "$actual_upstream" ]]; then
      actual_decision="allow"
    else
      actual_decision="deny"
    fi
    expected="${expected_decision}"$'\t'"${expected_route}"$'\t'"${expected_service}"
    actual="${actual_decision}"$'\t'"${actual_route}"$'\t'"${actual_service}"
    if ! model="$(SOUNDCHECK_KONG_ORACLE_TARGET_VERSION="$KONG_TARGET_VERSION" \
                    SOUNDCHECK_KONG_ORACLE_ROUTER_FLAVOR="$flavor" \
                    "$ORACLE" "${oracle_args[@]}")"; then
      echo "Model oracle failed [$flavor/$matrix/$name]" >&2
      return 1
    fi
    local model_ok=false model_kind model_may model_must model_extra
    IFS=$'\t' read -r model_kind model_may model_must model_extra <<< "${model%%$'\n'*}"
    if [[ "$model_kind" == unsupported ]]; then
      [[ "$model" == $'unsupported\tunknown' ]] || {
        echo "Invalid model response [$flavor/$matrix/$name]" >&2; return 1;
      }
      # This is a public Unknown + Unsupported boundary check, not a modeled
      # decision or evidence of differential agreement for this request.
      [[ "$model_class" != unsupported ]] || model_ok=true
    elif [[ "$model_kind" == supported && -z "$model_extra" &&
            ( "$model_may" == allow || "$model_may" == deny ) &&
            ( "$model_must" == allow || "$model_must" == deny ) &&
            "$model" == *$'\n'* &&
            ! ( "$model_must" == allow && "$model_may" == deny ) ]]; then
      local candidates="${model#*$'\n'}" candidate_route candidate_service candidate_extra
      local candidate_count=0 contains_target=false seen_candidates=$'\n'
      while IFS=$'\t' read -r candidate_route candidate_service candidate_extra; do
        if [[ -z "$candidate_route" || -z "$candidate_service" || -n "$candidate_extra" ]]; then
          echo "Invalid model candidates [$flavor/$matrix/$name]" >&2
          return 1
        fi
        if [[ "$seen_candidates" == *$'\n'"$candidate_route"$'\t'"$candidate_service"$'\n'* ]]; then
          echo "Duplicate model candidate [$flavor/$matrix/$name]" >&2
          return 1
        fi
        seen_candidates+="$candidate_route"$'\t'"$candidate_service"$'\n'
        candidate_count=$((candidate_count + 1))
        if [[ "$candidate_route" == "$actual_route" && "$candidate_service" == "$actual_service" ]]; then
          contains_target=true
        fi
      done <<< "$candidates"
      if [[ "$contains_target" == true ]]; then
        if [[ "$model_class" == exact && "$candidate_count" -eq 1 &&
              "$model_may" == "$actual_decision" && "$model_must" == "$actual_decision" ]]; then
          model_ok=true
        elif [[ "$model_class" == conservative &&
                ( "$candidate_count" -gt 1 || "$model_may" != "$model_must" ) &&
                ( "$actual_decision" != allow || "$model_may" == allow ) &&
                ( "$actual_decision" != deny || "$model_must" == deny ) ]]; then
          model_ok=true
        fi
      fi
    else
      echo "Invalid model response [$flavor/$matrix/$name]" >&2
      return 1
    fi
    # Fixed target expectations remain mandatory for every class. Conservative
    # checks require containment; unsupported checks never count as agreement.
    if [[ "$model_ok" != true || "$actual" != "$expected" ||
          ( "$expected_status" != - && "$actual_status" != "$expected_status" ) ]]; then
      echo "MISMATCH [$flavor/$matrix/$name] $scheme $method $path host=$host sni=$sni principal=$principal headers=$headers" >&2
      echo "  expected: $expected (HTTP $expected_status; model $model_class)" >&2
      echo "  model: $model" >&2
      echo "  Kong:  ${actual_decision}"$'\t'"${actual_route}"$'\t'"${actual_service} (HTTP ${actual_status})" >&2
      failures=$((failures + 1))
    else
      case "$model_class" in
        exact) EXACT_COUNT=$((EXACT_COUNT + 1)) ;;
        conservative) CONSERVATIVE_COUNT=$((CONSERVATIVE_COUNT + 1)) ;;
        unsupported) UNSUPPORTED_COUNT=$((UNSUPPORTED_COUNT + 1)) ;;
      esac
      echo "ok [$flavor/$matrix/$model_class] $name"
    fi
  done < "$probes"

  if [[ "$probe_count" -eq 0 ]]; then
    echo "No probes executed [$flavor/$matrix]" >&2
    return 1
  fi

  if [[ "$failures" -ne 0 ]]; then
    return 1
  fi
  docker rm --force "$CONTAINER_ID" >/dev/null
  CONTAINER_ID=""
}

for flavor in traditional traditional_compatible; do
  if [[ "$flavor" == traditional ]]; then
    port=18000
    tls_port=18443
  else
    port=18001
    tls_port=18444
  fi
  for matrix in routing auth paths mixed reducer category hosts sni acl acl-inverted acl-missing acl-scope boundaries ip termination oss-auth; do
    case "$MATRIX/$matrix" in
      all/*|routing/routing|auth/auth|supported/paths|supported/mixed|supported/reducer|supported/category|supported/hosts|supported/sni|supported/acl|paths/paths|sni/sni|acl/acl|acl/acl-inverted|acl/acl-missing|acl/acl-scope|boundaries/boundaries|plugins/auth|plugins/ip|plugins/termination|plugins/oss-auth|ip/ip|termination/termination|oss-auth/oss-auth) ;;
      *) continue ;;
    esac
    if [[ "$matrix" == routing ]]; then
      config="$SCRIPT_DIR/kong.yaml"
      probes="$SCRIPT_DIR/probes.tsv"
    elif [[ "$matrix" == sni && "$flavor" == traditional ]]; then
      config="$SCRIPT_DIR/sni-traditional.yaml"
      probes="$SCRIPT_DIR/sni-probes.tsv"
    else
      config="$SCRIPT_DIR/$matrix.yaml"
      probes="$SCRIPT_DIR/$matrix-probes.tsv"
    fi
    run_flavor "$flavor" "$port" "$tls_port" "$matrix" "$config" "$probes"
  done
done
if [[ "$MATRIX" == all || "$MATRIX" == supported || "$MATRIX" == sni ]]; then
  # This is a target config-validation observation, not a decision probe.
  # Require the exact schema reason so a Docker/entrypoint failure cannot pass.
  if rejection="$(docker run --rm --env KONG_DATABASE=off \
      --env KONG_ROUTER_FLAVOR=traditional \
      --volume "$SCRIPT_DIR/sni.yaml:/kong/declarative/kong.yml:ro" \
      "$KONG_IMAGE" kong config parse /kong/declarative/kong.yml 2>&1)"; then
    echo "Traditional Kong unexpectedly accepted wildcard route SNI" >&2
    exit 1
  fi
  if [[ "$rejection" != *"in 'snis':"* ||
        "$rejection" != *"invalid value: *.example.com"* ||
        "$rejection" != *"invalid value: api.*"* ]]; then
    echo "Traditional SNI rejection had an unexpected reason: $rejection" >&2
    exit 1
  fi
  echo "ok [traditional/sni/invalid-config] wildcard route SNI rejected"
fi
echo "Kong conformance checks passed (matrix: $MATRIX; exact=$EXACT_COUNT conservative=$CONSERVATIVE_COUNT unsupported-boundary=$UNSUPPORTED_COUNT)"
