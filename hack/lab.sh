#!/usr/bin/env bash
# Local lab: kind + Cilium (Hubble, policy audit mode) + Online Boutique.
# Needs docker, kind, kubectl, cilium CLI and hubble CLI.
#   hack/lab.sh up       create the cluster and install Cilium
#   hack/lab.sh demo     deploy Online Boutique into namespace shop
#   hack/lab.sh tetragon install Tetragon and the polrec quarantine policies
#   hack/lab.sh attack   simulate an attacker in the frontend pod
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
  kubectl -n "$NS" apply -f dns-visibility.yaml -f http-visibility.yaml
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
Before enforcing the generated policies, delete the visibility policies,
which allow everything:
  kubectl -n $NS delete cnp dns-visibility http-visibility
MSG
  ;;
tetragon)
  helm repo add cilium https://helm.cilium.io >/dev/null
  helm upgrade --install tetragon cilium/tetragon -n kube-system --wait
  kubectl apply -f ../deploy/quarantine.yaml -f ../deploy/tracingpolicy-sensitive-files.yaml
  cat <<MSG
Tetragon is running. To see quarantine block traffic, Cilium must enforce:
  cilium config set policy-audit-mode false
In another terminal, watch for attacks (report only, add --quarantine to act):
  kubectl logs -n kube-system ds/tetragon -c export-stdout -f | go run ./cmd/polrec respond -f -
Then: hack/lab.sh attack
MSG
  ;;
attack)
  # The frontend image has no shell, so attack from a debug container that
  # shares the pod's network. It shows up as entering the pod from outside.
  POD=$(kubectl -n "$NS" get pod -l app=frontend -o name | head -1)
  kubectl -n "$NS" debug "$POD" --image=busybox:1.37 --target=server -- \
    sh -c 'cat /etc/shadow >/dev/null; cp /bin/busybox /tmp/payload; /tmp/payload nc -w 2 example.com 80 </dev/null; sleep 30'
  echo "Check: kubectl -n $NS get pod -L polrec.io/quarantine"
  ;;
down)
  kind delete cluster --name "$CLUSTER"
  ;;
*)
  sed -n '2,8p' "$0"; exit 1
  ;;
esac
