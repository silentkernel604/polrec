# polrec

Recommends least-privilege **CiliumNetworkPolicies** from the traffic Hubble actually observes in your cluster.

Writing network policies by hand is where most clusters stall: nobody knows every connection their services make, and one missing rule breaks production. polrec watches real traffic and writes one policy per workload that allows exactly what it saw.

```text
Hubble flows ──► connection graph ──► one CiliumNetworkPolicy per workload
(file or Relay)  (dedup, drop replies)   (label selectors, entities, FQDNs, CIDRs)
```

## Quick start

```sh
cilium hubble port-forward &                                   # Hubble Relay on localhost:4245
go run ./cmd/polrec record -n shop --duration 1h -o flows.jsonl
go run ./cmd/polrec generate -f flows.jsonl -n shop -o policies/ -v
```

`generate` also reads output of `hubble observe -o jsonpb`, or Hubble's buffer directly with `--from-relay --since 1h`. Hubble only keeps the most recent flows, so for real use run `record` over a full business cycle.

To try it on a laptop, `hack/lab.sh up` and `hack/lab.sh demo` create a kind cluster running Cilium in policy audit mode with Online Boutique.

## What it generates

For each workload (Deployment, StatefulSet, DaemonSet, ...) in scope:

| Observed peer | Rule |
| --- | --- |
| Pod in the same namespace | `fromEndpoints` / `toEndpoints` with the workload's labels |
| Pod in another namespace | the same, plus `k8s:io.kubernetes.pod.namespace` |
| Node, kubelet probes, API server, remote nodes | `fromEntities` / `toEntities`: `host`, `kube-apiserver`, `remote-node`, ... |
| Client outside the cluster | `fromEntities: [world]` |
| External destination with a DNS name | `toFQDNs` `matchName`, plus a DNS proxy rule on the workload's DNS egress |
| External destination without a name | `toCIDR` with the single address |

Selectors use one well-known label (`app.kubernetes.io/name`, `app`, `k8s-app`, `name`) when it selects only that workload, otherwise all of its stable labels. Labels that change between pods or rollouts, such as `pod-template-hash`, are never used. DNS over UDP also allows DNS over TCP, which resolvers use for large answers.

Flows that are replies, drops, ICMP, or between unknown endpoints are skipped. The summary on stderr counts each reason. `kube-system` gets no policies unless you change `--exclude-namespace`.

## Rolling out safely

1. Record with DNS visibility on (`hack/dns-visibility.yaml`), or external destinations are allowed only by IP address.
2. Apply the policies with Cilium in **policy audit mode** (`policyAuditMode=true`).
3. Run `hubble observe -n shop --verdict AUDIT`. Each flow there would have been dropped: record longer or add the rule.
4. When no unexpected `AUDIT` verdicts remain, turn audit mode off.

## Limits

- **It allows only what it saw.** Rare traffic such as a monthly batch job or a failover path is missing unless it happened while recording. Review every policy.
- **Directions without traffic stay open.** A workload with no observed egress gets no egress section, so its egress is not restricted.
- External IPs without DNS names (`toCIDR`) break when the IP changes.
- A selector is checked only against workloads seen in the flows, so an unseen workload with the same labels is also selected.
- Policies are L3/L4 (plus DNS). HTTP-level rules are not generated.

## Development

```sh
go test ./...                  # unit, golden-file and Cilium-validation tests
go test ./... -update          # accept changes to testdata/policies.golden.yaml
```

Every generated policy in the tests is parsed and validated by Cilium's own `CiliumNetworkPolicy` code, so a policy Cilium would reject fails the build. `testdata/flows.jsonl` holds the sample flows used by the tests.
