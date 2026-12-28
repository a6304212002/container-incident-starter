#!/usr/bin/env bash
# Read-only Kubernetes incident snapshot. Bash 4+ required.
set -euo pipefail

CIK_VERSION="1.0.0"
CIK_TOOL="k8s_triage"
CIK_FORMAT="md"
CIK_NAMESPACE=""
CIK_ALL_NS=0
CIK_CONTEXT=""
CIK_POD=""
CIK_OUT=""
CIK_FORCE=0
CIK_SINCE="1h"
CIK_TIMEOUT="20s"
RB_OOM="runbooks/oomkilled.md"
RB_CRASH="runbooks/crashloopbackoff.md"
RB_PULL="runbooks/imagepullbackoff.md"
RB_PEND="runbooks/crashloopbackoff.md"
RB_PROBE="runbooks/crashloopbackoff.md"
RB_SVC="runbooks/crashloopbackoff.md"
RB_PVC="runbooks/crashloopbackoff.md"
RB_NODE="runbooks/crashloopbackoff.md"

declare -a FIND_ID=()
declare -a FIND_SEV=()
declare -a FIND_OBJ=()
declare -a FIND_EV=()
declare -a FIND_RB=()
declare -a MISS_VERB=()
declare -a MISS_RES=()
declare -a MISS_NS=()
declare -a ERR_LIST=()

K8S_NAME_RE='^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$'
CTX_RE='^[A-Za-z0-9][A-Za-z0-9_.:-]{0,250}$'
SINCE_RE='^[0-9]+[smh]$'
TIMEOUT_RE='^[0-9]+s$'

die3() {
  printf '%s\n' "$1" >&2
  exit 3
}

json_escape() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '%s' "$s"
}

redact_text() {
  local line in_pem=0
  local -a out=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ $in_pem -eq 0 && "$line" =~ -----BEGIN[[:space:]][A-Z[:space:]]{0,32}PRIVATE[[:space:]]KEY----- ]]; then
      out+=("[REDACTED PRIVATE KEY]")
      in_pem=1
      continue
    fi
    if [[ $in_pem -eq 1 ]]; then
      if [[ "$line" =~ -----END ]]; then
        in_pem=0
      fi
      continue
    fi
    line=$(printf '%s' "$line" | sed -E \
      -e 's#(://[^/[:space:]@: ]{1,256}:[^/[:space:]@]{1,256}@)#://[REDACTED]@#g' \
      -e 's#\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\b[[:space:]]*[:=][[:space:]]*\S{1,512}#\1=[REDACTED]#Ig' \
      -e 's#\bauthorization[[:space:]]*:[[:space:]]*\S{1,64}([[:space:]]+\S{1,512})?#\[REDACTED\]#Ig' \
      -e 's#\bbearer[[:space:]]+\S{1,512}#\[REDACTED\]#Ig' \
      -e 's#\bAKIA[0-9A-Z]{16}\b#[REDACTED]#g')
    out+=("$line")
  done
  if ((${#out[@]})); then
    printf '%s\n' "${out[@]}"
  fi
}

normalize_resource() {
  local item=$1
  item=${item%%/*}
  item=${item%%.*}
  printf '%s' "${item,,}"
}

is_structured_resource() {
  case "$1" in
    pods|pod|po|events|event|ev|nodes|node|no|services|service|svc|endpoints|endpoint|ep|endpointslices|endpointslice|persistentvolumeclaims|persistentvolumeclaim|pvc|persistentvolumes|persistentvolume|pv|deployments|deployment|deploy|replicasets|replicaset|rs)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

output_is_denied() {
  local fmt=${1,,}
  case "$fmt" in
    go-template|go-template-file|jsonpath-file|custom-columns-file)
      return 0
      ;;
    go-template=*|go-template-file=*|jsonpath-file=*|custom-columns-file=*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

output_is_structured() {
  local fmt=${1,,}
  case "$fmt" in
    yaml|json|wide|name|custom-columns|custom-columns=*|jsonpath|jsonpath=*|template|template=*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

validate_kubectl_args() {
  local -a args=("$@")
  local -a positional=()
  local token="" next="" output=""
  local i=0
  local structured=0
  local has_minify=0
  local verb="" sub="" resource_token="" norm="" item=""
  local -a resources=()

  if ((${#args[@]} == 0)); then
    printf '%s\n' "empty kubectl argument list" >&2
    return 3
  fi

  while (( i < ${#args[@]} )); do
    token="${args[$i]}"
    case "$token" in
      --overwrite|--force|--grace-period|--raw|--filename|--as|--as-group|-w|--watch|--watch-only|--follow|-f)
        printf '%s\n' "denied flag ${token}" >&2
        return 3
        ;;
      --grace-period=*|--filename=*|--as=*|--as-group=*|--watch=*|--watch-only=*|--follow=*)
        printf '%s\n' "denied flag ${token}" >&2
        return 3
        ;;
      --minify)
        has_minify=1
        ;;
      -o|--output)
        i=$((i + 1))
        if (( i >= ${#args[@]} )); then
          printf '%s\n' "missing output format" >&2
          return 3
        fi
        output="${args[$i]}"
        structured=1
        ;;
      -o=*|--output=*)
        output="${token#*=}"
        structured=1
        ;;
      --context|--namespace|--request-timeout|--kubeconfig|--container|--since|--tail|--timeout|--field-selector|--selector|--chunk-size|-n|-l|-c)
        i=$((i + 1))
        if (( i >= ${#args[@]} )); then
          printf '%s\n' "missing value for ${token}" >&2
          return 3
        fi
        next="${args[$i]}"
        if [[ "$next" == -* ]]; then
          printf '%s\n' "missing value for ${token}" >&2
          return 3
        fi
        ;;
      --context=*|--namespace=*|--request-timeout=*|--kubeconfig=*|--container=*|--since=*|--tail=*|--timeout=*|--field-selector=*|--selector=*|--chunk-size=*|--subresource=*|-n=*|-l=*)
        ;;
      --timestamps|--previous|--all-namespaces|-A|--ignore-not-found|--no-headers|--client|--show-kind)
        ;;
      --*)
        printf '%s\n' "denied or unknown flag ${token}" >&2
        return 3
        ;;
      -*)
        printf '%s\n' "denied or unknown flag ${token}" >&2
        return 3
        ;;
      *)
        positional+=("$token")
        ;;
    esac
    i=$((i + 1))
  done

  if [[ -n "$output" ]] && output_is_denied "$output"; then
    printf '%s\n' "denied output format ${output}" >&2
    return 3
  fi

  verb="${positional[0]:-}"
  if [[ -z "$verb" ]]; then
    printf '%s\n' "missing kubectl verb" >&2
    return 3
  fi

  case "$verb" in
    apply|create|delete|edit|patch|replace|scale|autoscale|rollout|set|label|annotate|taint|cordon|uncordon|drain|expose|run|exec|attach|cp|port-forward|proxy|debug|certificate|plugin|kustomize|wait)
      printf '%s\n' "denied verb ${verb}" >&2
      return 3
      ;;
    get|describe|logs|top|events|explain|api-resources|api-versions|version|cluster-info|config|auth)
      ;;
    *)
      printf '%s\n' "denied or unknown verb ${verb}" >&2
      return 3
      ;;
  esac

  sub="${positional[1]:-}"
  if [[ "$verb" == "cluster-info" && "$sub" == "dump" ]]; then
    printf '%s\n' "denied cluster-info dump" >&2
    return 3
  fi

  if [[ "$verb" == "config" ]]; then
    case "$sub" in
      current-context|get-contexts|view)
        ;;
      set|set-context|set-cluster|set-credentials|use-context|delete-context|delete-cluster|delete-user|unset|rename-context)
        printf '%s\n' "denied config mutation ${sub}" >&2
        return 3
        ;;
      *)
        printf '%s\n' "denied config subcommand ${sub}" >&2
        return 3
        ;;
    esac
    if [[ "$sub" == "view" && $has_minify -eq 0 ]]; then
      printf '%s\n' "config view requires --minify" >&2
      return 3
    fi
  fi

  if [[ "$verb" == "auth" ]]; then
    case "$sub" in
      can-i|whoami)
        return 0
        ;;
      *)
        printf '%s\n' "denied auth subcommand ${sub}" >&2
        return 3
        ;;
    esac
  fi

  if [[ "$verb" == "logs" ]]; then
    if [[ -n "$sub" && ! "$sub" =~ $K8S_NAME_RE ]]; then
      printf '%s\n' "invalid pod name" >&2
      return 3
    fi
    return 0
  fi

  if [[ "$verb" == "get" || "$verb" == "describe" || "$verb" == "top" || "$verb" == "explain" ]]; then
    if [[ -z "$sub" && "$verb" != "top" ]]; then
      printf '%s\n' "missing resource" >&2
      return 3
    fi
    resource_token="${sub}"
    if [[ "$verb" == "top" && -z "$resource_token" ]]; then
      resource_token="pods"
    fi
    IFS=',' read -r -a resources <<< "$resource_token"
    local saw_secret=0 saw_all=0
    for item in "${resources[@]}"; do
      [[ -z "$item" ]] && continue
      norm=$(normalize_resource "$item")
      if [[ "$norm" == "secret" || "$norm" == "secrets" ]]; then
        saw_secret=1
      fi
      if [[ "$norm" == "all" ]]; then
        saw_all=1
      fi
      if [[ "$verb" == "describe" || $structured -eq 1 ]]; then
        if [[ "$norm" == "all" ]] || ! is_structured_resource "$norm"; then
          printf '%s\n' "structured output or describe denied for ${item}" >&2
          return 3
        fi
      fi
    done
    if [[ $saw_secret -eq 1 ]]; then
      printf '%s\n' "secret resource rejected" >&2
      return 3
    fi
    if [[ $saw_all -eq 1 && ${#resources[@]} -gt 1 ]]; then
      printf '%s\n' "get all cannot be combined with other resources" >&2
      return 3
    fi
    if ((${#positional[@]} > 2)); then
      local name
      for name in "${positional[@]:2}"; do
        if [[ ! "$name" =~ $K8S_NAME_RE ]]; then
          printf '%s\n' "invalid object name" >&2
          return 3
        fi
      done
    fi
  fi
  return 0
}

ro_kubectl() {
  local rc=0
  validate_kubectl_args "$@" || return 3
  if [[ -n "${CIK_KUBECTL_BIN:-}" ]]; then
    "${CIK_KUBECTL_BIN}" "$@"
    return $?
  fi
  if [[ -n "${CIK_TIMEOUT:-}" ]]; then
    timeout "${CIK_TIMEOUT}" kubectl "$@"
    return $?
  fi
  kubectl "$@"
}

usage() {
  cat <<'EOF'
Usage: k8s_triage.sh [-n NAMESPACE | -A] [--context CTX] [--pod NAME] [--format md|json] [--out FILE] [--force-overwrite] [--since 1h] [--timeout 20s]
EOF
}

parse_cli() {
  while (($#)); do
    case "$1" in
      -n|--namespace)
        [[ $# -ge 2 ]] || die3 "missing namespace"
        [[ -n "$2" ]] || die3 "invalid namespace"
        CIK_NAMESPACE="$2"
        shift 2
        ;;
      -A|--all-namespaces)
        CIK_ALL_NS=1
        shift
        ;;
      --context)
        [[ $# -ge 2 ]] || die3 "missing context"
        CIK_CONTEXT="$2"
        shift 2
        ;;
      --pod)
        [[ $# -ge 2 ]] || die3 "missing pod"
        [[ -n "$2" ]] || die3 "invalid pod name"
        CIK_POD="$2"
        shift 2
        ;;
      --format)
        [[ $# -ge 2 ]] || die3 "missing format"
        CIK_FORMAT="$2"
        shift 2
        ;;
      --out)
        [[ $# -ge 2 ]] || die3 "missing output path"
        CIK_OUT="$2"
        shift 2
        ;;
      --force-overwrite)
        CIK_FORCE=1
        shift
        ;;
      --since)
        [[ $# -ge 2 ]] || die3 "missing since"
        CIK_SINCE="$2"
        shift 2
        ;;
      --timeout)
        [[ $# -ge 2 ]] || die3 "missing timeout"
        CIK_TIMEOUT="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die3 "invalid arguments"
        ;;
    esac
  done

  if [[ -n "$CIK_NAMESPACE" && $CIK_ALL_NS -eq 1 ]]; then
    die3 "use either -n or -A"
  fi
  if [[ -n "$CIK_NAMESPACE" && ! "$CIK_NAMESPACE" =~ $K8S_NAME_RE ]]; then
    die3 "invalid namespace"
  fi
  if [[ -n "$CIK_POD" && ! "$CIK_POD" =~ $K8S_NAME_RE ]]; then
    die3 "invalid pod name"
  fi
  if [[ -n "$CIK_CONTEXT" && ! "$CIK_CONTEXT" =~ $CTX_RE ]]; then
    die3 "invalid context"
  fi
  if [[ "$CIK_FORMAT" != "md" && "$CIK_FORMAT" != "json" ]]; then
    die3 "invalid format"
  fi
  if [[ ! "$CIK_SINCE" =~ $SINCE_RE ]]; then
    die3 "invalid --since"
  fi
  if [[ ! "$CIK_TIMEOUT" =~ $TIMEOUT_RE ]]; then
    die3 "invalid --timeout"
  fi
  if [[ $CIK_FORCE -eq 1 && -z "$CIK_OUT" ]]; then
    die3 "--force-overwrite requires --out"
  fi
  if [[ -n "$CIK_OUT" ]]; then
    if [[ "$CIK_OUT" == *[[:space:]]* || "$CIK_OUT" == *..* || "$CIK_OUT" == *[\;\|\&\$\`\<\>\(\)\{\}\\\!\*\?]* ]]; then
      die3 "invalid --out path"
    fi
    if [[ -e "$CIK_OUT" && $CIK_FORCE -eq 0 ]]; then
      die3 "refusing to overwrite existing file: ${CIK_OUT}"
    fi
  fi
}

require_kubectl() {
  local ver major minor
  if ! command -v kubectl >/dev/null 2>&1; then
    printf '%s\n' "cannot reach cluster API: kubectl not found" >&2
    exit 2
  fi
  ver=$(kubectl version --client -o json 2>/dev/null | sed -n 's/.*"gitVersion"[[:space:]]*:[[:space:]]*"v\{0,1\}\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1 || true)
  if [[ -z "$ver" ]]; then
    ver=$(kubectl version --client 2>/dev/null | sed -n 's/.*v\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1 || true)
  fi
  major=${ver%% *}
  minor=${ver##* }
  if [[ -z "${major}" || -z "${minor}" || "$major" == "$minor" ]]; then
    die3 "cannot parse kubectl version"
  fi
  if (( major < 1 || (major == 1 && minor < 27) )); then
    die3 "kubectl >= 1.27 is required"
  fi
}

kubectl_base_args() {
  local -a extra=()
  if [[ -n "$CIK_CONTEXT" ]]; then
    extra+=(--context "$CIK_CONTEXT")
  fi
  extra+=(--request-timeout "$CIK_TIMEOUT")
  printf '%s\0' "${extra[@]}"
}

add_finding() {
  FIND_ID+=("$1")
  FIND_SEV+=("$2")
  FIND_OBJ+=("$3")
  FIND_EV+=("$(redact_text <<< "$4" | head -c 1800)")
  FIND_RB+=("$5")
}

add_missing() {
  local verb=$1 resource=$2 ns=$3
  local i
  for i in "${!MISS_VERB[@]}"; do
    if [[ "${MISS_VERB[$i]}" == "$verb" && "${MISS_RES[$i]}" == "$resource" && "${MISS_NS[$i]}" == "$ns" ]]; then
      return 0
    fi
  done
  MISS_VERB+=("$verb")
  MISS_RES+=("$resource")
  MISS_NS+=("$ns")
  printf 'MISSING PERMISSION: %s %s in %s\n' "$verb" "$resource" "$ns" >&2
}

record_error() {
  ERR_LIST+=("$(redact_text <<< "$1" | head -c 500)")
}

ns_scope() {
  if [[ $CIK_ALL_NS -eq 1 || -z "$CIK_NAMESPACE" ]]; then
    printf '*'
  else
    printf '%s' "$CIK_NAMESPACE"
  fi
}

can_i() {
  local verb=$1 resource=$2
  local ns
  ns=$(ns_scope)
  local -a args=(auth can-i "$verb" "$resource")
  if [[ "$resource" == "pods/log" ]]; then
    args=(auth can-i get pods --subresource=log)
  fi
  if [[ "$ns" != "*" ]]; then
    args+=(-n "$ns")
  fi
  local out rc=0
  set +e
  out=$(ro_kubectl "${args[@]}" 2>&1)
  rc=$?
  set -e
  if [[ $rc -ne 0 && "$out" =~ [Uu]nable\ to\ connect|[Cc]onnection\ refused|[Dd]ial\ tcp|context\ deadline|the\ server\ has\ asked ]]; then
    printf '%s\n' "cannot reach cluster API" >&2
    exit 2
  fi
  if [[ "$out" == *yes* ]]; then
    return 0
  fi
  add_missing "$verb" "$resource" "$ns"
  return 1
}

reach_cluster() {
  local out rc=0
  set +e
  if [[ -n "$CIK_CONTEXT" ]]; then
    out=$(ro_kubectl --context "$CIK_CONTEXT" cluster-info 2>&1)
  else
    out=$(ro_kubectl cluster-info 2>&1)
  fi
  rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    if [[ "$out" =~ [Ff]orbidden ]]; then
      record_error "cluster-info forbidden"
      return 0
    fi
    printf '%s\n' "cannot reach cluster API" >&2
    exit 2
  fi
}

collect_pods() {
  local -a args=(get pods)
  if [[ $CIK_ALL_NS -eq 1 ]]; then
    args+=(-A)
  elif [[ -n "$CIK_NAMESPACE" ]]; then
    args+=(-n "$CIK_NAMESPACE")
  fi
  if [[ -n "$CIK_CONTEXT" ]]; then
    args+=(--context "$CIK_CONTEXT")
  fi
  args+=(--request-timeout "$CIK_TIMEOUT")
  args+=(-o jsonpath='{range .items[*]}{.metadata.namespace}{"|"}{.metadata.name}{"|"}{.status.phase}{"|"}{range .status.containerStatuses[*]}{.name}{","}{.ready}{","}{.restartCount}{","}{.state.waiting.reason}{","}{.state.terminated.reason}{","}{.state.terminated.exitCode}{","}{.lastState.terminated.reason}{","}{.lastState.terminated.exitCode}{";"}{end}{"\n"}{end}')
  local raw rc=0
  set +e
  raw=$(ro_kubectl "${args[@]}" 2>&1)
  rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    if [[ "$raw" =~ [Ff]orbidden ]]; then
      add_missing "list" "pods" "$(ns_scope)"
      return 0
    fi
    if [[ "$raw" =~ [Uu]nable\ to\ connect|[Cc]onnection\ refused ]]; then
      printf '%s\n' "cannot reach cluster API" >&2
      exit 2
    fi
    record_error "pod list failed: ${raw}"
    return 0
  fi
  local line ns name phase rest cname ready restarts waiting term exitc lastreason lastexit
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    ns=${line%%|*}
    local rest1=${line#*|}
    name=${rest1%%|*}
    local rest2=${rest1#*|}
    phase=${rest2%%|*}
    rest=${rest2#*|}
    if [[ -n "$CIK_POD" && "$name" != "$CIK_POD" ]]; then
      continue
    fi
    if [[ "$phase" == "Pending" ]]; then
      add_finding "K-PEND-001" "warning" "${ns}/${name}" "phase=Pending" "$RB_PEND"
    fi
    local -a containers=()
    local saved_ifs=$IFS
    IFS=';'
    read -r -a containers <<< "$rest"
    IFS=$saved_ifs
    local c
    for c in "${containers[@]}"; do
      [[ -z "$c" ]] && continue
      IFS=',' read -r cname ready restarts waiting term exitc lastreason lastexit <<< "$c"
      local obj="${ns}/${name}/${cname}"
      if [[ "$phase" == "Running" && "$ready" == "false" ]]; then
        add_finding "K-PROBE-001" "warning" "$obj" "ready=false phase=Running" "$RB_PROBE"
      fi
      if [[ "$waiting" == "CrashLoopBackOff" || ( ${restarts:-0} -ge 1 && ( "$waiting" == "Error" || "$term" == "Error" || "$lastreason" == "Error" ) ) ]]; then
        add_finding "K-CRASH-001" "critical" "$obj" "waiting=${waiting} terminated=${term} restarts=${restarts} last=${lastreason} exit=${lastexit}" "$RB_CRASH"
      fi
      if [[ "$waiting" == "ImagePullBackOff" || "$waiting" == "ErrImagePull" ]]; then
        add_finding "K-PULL-001" "critical" "$obj" "waiting=${waiting}" "$RB_PULL"
      fi
      if [[ "$term" == "OOMKilled" || "$lastreason" == "OOMKilled" || "$exitc" == "137" || "$lastexit" == "137" ]]; then
        add_finding "K-OOM-001" "critical" "$obj" "terminated=${term} exit=${exitc} last=${lastreason} lastExit=${lastexit}" "$RB_OOM"
      fi
      if [[ "${restarts:-0}" -ge 3 && "$waiting" != "CrashLoopBackOff" ]]; then
        add_finding "K-RESTART-001" "warning" "$obj" "restarts=${restarts}" "$RB_CRASH"
      fi
    done
    local need_logs=0
    if [[ "$phase" != "Running" && "$phase" != "Succeeded" ]]; then
      need_logs=1
    fi
    local fi_idx
    for fi_idx in "${!FIND_OBJ[@]}"; do
      if [[ "${FIND_OBJ[$fi_idx]}" == "${ns}/${name}" || "${FIND_OBJ[$fi_idx]}" == "${ns}/${name}/"* ]]; then
        need_logs=1
      fi
    done
    if [[ $need_logs -eq 1 ]]; then
      describe_and_logs "$ns" "$name"
    fi
  done <<< "$raw"
}

fetch_pod_logs() {
  local ns=$1 name=$2
  local out="" rc=0
  local -a args=(logs "$name" -n "$ns" --tail=200 --timestamps --request-timeout "$CIK_TIMEOUT")
  if [[ -n "$CIK_CONTEXT" ]]; then
    args+=(--context "$CIK_CONTEXT")
  fi
  set +e
  out=$(ro_kubectl "${args[@]}" --previous 2>/dev/null)
  rc=$?
  set -e
  if [[ $rc -ne 0 || -z "$out" ]]; then
    set +e
    out=$(ro_kubectl "${args[@]}" 2>/dev/null)
    rc=$?
    set -e
  fi
  if [[ $rc -ne 0 ]]; then
    return 0
  fi
  redact_text <<< "$out"
}

append_logs_to_findings() {
  local ns=$1 name=$2 logs=$3
  local i prefix="${ns}/${name}"
  local clipped
  [[ -z "$logs" ]] && return 0
  clipped=$(printf '%s' "$logs" | head -c 1200)
  for i in "${!FIND_OBJ[@]}"; do
    if [[ "${FIND_OBJ[$i]}" == "$prefix" || "${FIND_OBJ[$i]}" == "$prefix/"* ]]; then
      FIND_EV[$i]="${FIND_EV[$i]} logs=${clipped}"
      FIND_EV[$i]=$(printf '%s' "${FIND_EV[$i]}" | head -c 1800)
    fi
  done
}

describe_and_logs() {
  local ns=$1 name=$2
  local desc rc=0 logs=""
  set +e
  desc=$(ro_kubectl describe pod "$name" -n "$ns" --request-timeout "$CIK_TIMEOUT" ${CIK_CONTEXT:+--context "$CIK_CONTEXT"} 2>&1)
  rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    local snippet
    snippet=$(printf '%s\n' "$desc" | head -n 40)
    if printf '%s\n' "$desc" | grep -q 'Readiness probe failed\|Liveness probe failed\|Unhealthy'; then
      add_finding "K-PROBE-001" "warning" "${ns}/${name}" "$snippet" "$RB_PROBE"
    fi
  else
    record_error "describe ${ns}/${name} failed"
  fi
  logs=$(fetch_pod_logs "$ns" "$name")
  append_logs_to_findings "$ns" "$name" "$logs"
  if [[ -n "$logs" ]]; then
    local matched=0 i
    for i in "${!FIND_OBJ[@]}"; do
      if [[ "${FIND_OBJ[$i]}" == "${ns}/${name}" || "${FIND_OBJ[$i]}" == "${ns}/${name}/"* ]]; then
        matched=1
      fi
    done
    if [[ $matched -eq 0 ]]; then
      add_finding "K-LOG-001" "info" "${ns}/${name}" "logs=${logs}" "$RB_CRASH"
    fi
  fi
}

collect_events() {
  local -a args=(get events)
  if [[ $CIK_ALL_NS -eq 1 ]]; then
    args+=(-A)
  elif [[ -n "$CIK_NAMESPACE" ]]; then
    args+=(-n "$CIK_NAMESPACE")
  fi
  if [[ -n "$CIK_CONTEXT" ]]; then
    args+=(--context "$CIK_CONTEXT")
  fi
  args+=(--request-timeout "$CIK_TIMEOUT" --no-headers)
  local raw rc=0
  set +e
  raw=$(ro_kubectl "${args[@]}" 2>&1)
  rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    if [[ "$raw" =~ [Ff]orbidden ]]; then
      add_missing "list" "events" "$(ns_scope)"
    else
      record_error "events failed"
    fi
    return 0
  fi
  if printf '%s\n' "$raw" | grep -q 'FailedScheduling\|Unschedulable'; then
    add_finding "K-SCHED-001" "warning" "$(ns_scope)/events" "FailedScheduling present in events" "$RB_PEND"
  fi
  if printf '%s\n' "$raw" | grep -q 'FailedMount\|FailedAttachVolume'; then
    add_finding "K-VOL-001" "warning" "$(ns_scope)/events" "volume attach or mount failure in events" "$RB_PVC"
  fi
}

render_json() {
  local ctx=$1 complete=$2
  local i
  printf '{\n'
  printf '  "tool": "%s",\n' "$CIK_TOOL"
  printf '  "version": "%s",\n' "$CIK_VERSION"
  printf '  "generated_at": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '  "target": {"context": "%s"},\n' "$(json_escape "$ctx")"
  printf '  "privilege": {"complete": %s, "missing": [' "$([[ $complete -eq 1 ]] && printf true || printf false)"
  for i in "${!MISS_VERB[@]}"; do
    [[ $i -gt 0 ]] && printf ','
    printf '{"verb":"%s","resource":"%s","namespace":"%s"}' "$(json_escape "${MISS_VERB[$i]}")" "$(json_escape "${MISS_RES[$i]}")" "$(json_escape "${MISS_NS[$i]}")"
  done
  printf ']},\n'
  printf '  "findings": ['
  for i in "${!FIND_ID[@]}"; do
    [[ $i -gt 0 ]] && printf ','
    printf '{"id":"%s","severity":"%s","object":"%s","evidence":"%s","runbook":"%s"}' \
      "$(json_escape "${FIND_ID[$i]}")" "$(json_escape "${FIND_SEV[$i]}")" "$(json_escape "${FIND_OBJ[$i]}")" "$(json_escape "${FIND_EV[$i]}")" "$(json_escape "${FIND_RB[$i]}")"
  done
  printf '],\n'
  printf '  "errors": ['
  for i in "${!ERR_LIST[@]}"; do
    [[ $i -gt 0 ]] && printf ','
    printf '"%s"' "$(json_escape "${ERR_LIST[$i]}")"
  done
  printf ']\n}\n'
}

render_md() {
  local ctx=$1 complete=$2
  local i
  printf '# Incident snapshot\n\n'
  printf -- '- tool: %s\n' "$CIK_TOOL"
  printf -- '- version: %s\n' "$CIK_VERSION"
  printf -- '- generated_at: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf -- '- context: %s\n' "$ctx"
  printf -- '- privilege.complete: %s\n\n' "$([[ $complete -eq 1 ]] && printf true || printf false)"
  printf '## Findings\n\n'
  if ((${#FIND_ID[@]} == 0)); then
    printf 'No findings.\n'
  fi
  for i in "${!FIND_ID[@]}"; do
    printf '### %s (%s)\n' "${FIND_ID[$i]}" "${FIND_SEV[$i]}"
    printf -- '- object: %s\n' "${FIND_OBJ[$i]}"
    printf -- '- runbook: %s\n' "${FIND_RB[$i]}"
    printf -- '- evidence: %s\n\n' "${FIND_EV[$i]}"
  done
  if ((${#MISS_VERB[@]})); then
    printf '## Missing permissions\n\n'
    for i in "${!MISS_VERB[@]}"; do
      printf -- '- %s %s in %s\n' "${MISS_VERB[$i]}" "${MISS_RES[$i]}" "${MISS_NS[$i]}"
    done
    printf '\n'
  fi
  if ((${#ERR_LIST[@]})); then
    printf '## Errors\n\n'
    for i in "${!ERR_LIST[@]}"; do
      printf -- '- %s\n' "${ERR_LIST[$i]}"
    done
    printf '\n'
  fi
}

main() {
  parse_cli "$@"
  require_kubectl
  export CIK_TIMEOUT
  reach_cluster
  local ctx="current"
  local ctx_out rc=0
  set +e
  if [[ -n "$CIK_CONTEXT" ]]; then
    ctx="$CIK_CONTEXT"
  else
    ctx_out=$(ro_kubectl config current-context 2>&1)
    rc=$?
    if [[ $rc -eq 0 ]]; then
      ctx="$ctx_out"
    fi
  fi
  set -e
  can_i list pods || true
  can_i get pods/log || true
  can_i list events || true
  collect_pods
  collect_events
  local complete=1
  if ((${#MISS_VERB[@]})); then
    complete=0
  fi
  local rendered
  if [[ "$CIK_FORMAT" == "json" ]]; then
    rendered=$(render_json "$ctx" "$complete")
  else
    rendered=$(render_md "$ctx" "$complete")
  fi
  printf '%s\n' "$rendered"
  if [[ -n "$CIK_OUT" ]]; then
    if [[ -e "$CIK_OUT" && $CIK_FORCE -eq 0 ]]; then
      die3 "refusing to overwrite existing file: ${CIK_OUT}"
    fi
    printf '%s\n' "$rendered" > "$CIK_OUT"
  fi
  if ((${#MISS_VERB[@]})); then
    exit 4
  fi
  if ((${#FIND_ID[@]})); then
    exit 1
  fi
  exit 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
