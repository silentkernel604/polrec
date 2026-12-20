#!/usr/bin/env bash
# Local lab: kind + Cilium (Hubble, policy audit mode) + Online Boutique.
# Needs docker, kind, kubectl, cilium CLI and hubble CLI.
#   hack/lab.sh up       create the cluster and install Cilium
#   hack/lab.sh demo     deploy Online Boutique into namespace shop
#   hack/lab.sh down     delete the cluster
set -euo pipefail
cd "$(dirname "$0")"
CLUSTER=polrec
NS=shop

case "${1:-}" in
up)
  kind create cluster --name "$CLUSTER" --config kind.yaml
  # Audit mode: policies are evaluated and reported (verdict AUDIT) but
  # never drop traffic, so generated policies can be tried safely.
  cilium install \
    --set hubble.relay.enabled=true \
    --set hubble.ui.enabled=true \
    --set policyAuditMode=true
  cilium status --wait
  echo "Next: hack/lab.sh demo"
  ;;
demo)
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n "$NS" apply -f https://raw.githubusercontent.com/GoogleCloudPlatform/microservices-demo/main/release/kubernetes-manifests.yaml
  kubectl -n "$NS" apply -f dns-visibility.yaml
  kubectl -n "$NS" wait --for=condition=available deployment --all --timeout=10m
  # Pods started before the DNS policy keep cached answers; restart them
  # so that every lookup goes through the DNS proxy.
  kubectl -n "$NS" rollout restart deployment
  kubectl -n "$NS" wait --for=condition=available deployment --all --timeout=10m
  cat <<MSG
The load generator now drives traffic. In another terminal:
  cilium hubble port-forward
Then record and generate:
  go run ./cmd/polrec record -n $NS --duration 10m -o flows.jsonl
  go run ./cmd/polrec generate -f flows.jsonl -n $NS -o policies/ -v
MSG
  ;;
down)
  kind delete cluster --name "$CLUSTER"
  ;;
*)
  sed -n '2,6p' "$0"; exit 1
  ;;
esac
