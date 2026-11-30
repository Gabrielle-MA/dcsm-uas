#!/bin/bash
# Runs on the Linux Podman builder. Never uses the live cluster or its PVCs.
set -euo pipefail
cd "$(dirname "$0")/.."
image=localhost/dcsm:lab-v1
podman image exists "$image"
for id in storage-a storage-b storage-c gateway; do test -d ".runtime/pki/$id"; done
name="dcsm-t08-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:10])')"
network="$name-net"
a="$name-a"
b="$name-b"
c="$name-c"
probe="$name-probe"
scratch=$(mktemp -d)
resources=()
cleanup() {
  local status=$?
  trap - EXIT
  set +e
  podman rm -f --ignore "$probe" "$a" "$b" "$c" >/dev/null
  if ((${#resources[@]})); then podman volume rm "${resources[@]}" >/dev/null; fi
  podman network rm "$network" >/dev/null 2>&1
  rm -f "$scratch/t08-crash.py"
  rmdir "$scratch"
  exit "$status"
}
trap cleanup EXIT
# Rootless Podman needs the script readable by image UID 10001.
chmod 755 "$scratch"
install -m 0644 scripts/t08-crash.py "$scratch/t08-crash.py"
podman network create "$network" >/dev/null
for role in a b c; do
  podman volume create "$name-$role" >/dev/null
  resources+=("$name-$role")
done
start() {
  local role=$1 point=${2:-} node="storage-$1" container="$name-$1"
  local args=(--name "$container" --network "$network" --network-alias "$node" -e "NODE=$node"
    -v "$PWD/.runtime/pki/$node:/tls:ro" -v "$name-$role:/data:U")
  if [[ -n $point ]]; then
    podman run -d "${args[@]}" -e DCSM_DISPOSABLE_FAULT_TEST=yes \
      -v "$scratch/t08-crash.py:/opt/dcsm/t08-crash.py:ro" "$image" python t08-crash.py "$point" >/dev/null
  else
    podman run -d "${args[@]}" "$image" python -m app.storage.main >/dev/null
  fi
}
client() {
  podman run --rm --name "$probe" --network "$network" \
    -v "$PWD/.runtime/pki/gateway:/tls:ro" \
    -v "$scratch/t08-crash.py:/opt/dcsm/t08-crash.py:ro" "$image" python t08-crash.py "$@"
}
ready() {
  local container=$1
  for ((i=0; i<20; ++i)); do
    if podman exec "$container" python -c 'import socket; socket.create_connection(("127.0.0.1",8443),1).close()' 2>/dev/null; then return; fi
    sleep 1
  done
  podman logs "$container" >&2
  return 1
}
start b; start c; ready "$b"; ready "$c"
for point in before after; do
  oid=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
  start a "$point"; ready "$a"
  echo "T08 $point object=$oid"
  client write "$oid"
  actual=$(timeout 10 podman wait "$a")
  expected=81; visibility=absent
  if [[ $point = after ]]; then expected=82; visibility=present; fi
  [[ $actual = "$expected" ]]
  podman logs "$a" 2>&1 | grep -F "T08 crash $point; real ACK"
  podman rm "$a" >/dev/null
  start a; ready "$a"
  client "$visibility" "$oid"
  podman exec "$a" python -c 'import sqlite3,sys; id_,expected=sys.argv[1:]; conn=sqlite3.connect("file:/data/storage.sqlite3?mode=ro",uri=True); rows=conn.execute("SELECT version,committed FROM journal WHERE id=?",(id_,)).fetchall(); assert rows==[(1,int(expected))],rows; print("Primary persisted exactly one journal row:", rows)' "$oid" "$((expected-81))"
  podman rm -f "$a" >/dev/null
done
