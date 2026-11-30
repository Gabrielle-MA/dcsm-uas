#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
image=$1
pki=$2
k() { microk8s kubectl --context microk8s "$@"; }
if [ "$image" = rollback ]; then
  k -n dcsm delete ingress web --ignore-not-found
  k -n dcsm scale deploy/web deploy/gateway sts/storage-a sts/storage-b sts/storage-c --replicas=0
  exit
fi
k get nodes
k -n ingress rollout status ds/traefik --timeout=30s
k -n metallb-system rollout status ds/speaker --timeout=30s
umask 077
mkdir -p .runtime
python3 deploy/k8s/render.py --image "$image" > .runtime/manifest.json
# Admission needs the target namespace before the full List dry-run.
k create namespace dcsm --dry-run=client -o yaml | k apply -f -
k apply --dry-run=server -f .runtime/manifest.json >/dev/null
for id in storage-a storage-b storage-c gateway web; do
  k -n dcsm create secret generic "$id-tls" --from-file=ca.crt="$pki/$id/ca.crt" --from-file=tls.crt="$pki/$id/tls.crt" --from-file=tls.key="$pki/$id/tls.key" --dry-run=client -o yaml | k apply --server-side -f -
done
k -n dcsm create secret tls browser-tls --cert="$pki/browser/tls.crt" --key="$pki/browser/tls.key" --dry-run=client -o yaml | k apply --server-side -f -
k apply -f .runtime/manifest.json
for deployment in deploy/gateway deploy/web sts/storage-a sts/storage-b sts/storage-c; do
  k -n dcsm rollout status "$deployment" --timeout=100s
done
k -n dcsm get pods,pvc -o wide
