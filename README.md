# polrec

Recommends least-privilege **CiliumNetworkPolicies** from the traffic Hubble actually observes in your cluster, and quarantines pods that Tetragon catches misbehaving.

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
| HTTP or gRPC requests seen on a port | `rules.http` with methods and generalized paths (see below) |

Selectors use one well-known label (`app.kubernetes.io/name`, `app`, `k8s-app`, `name`) when it selects only that workload, otherwise all of its stable labels. Labels that change between pods or rollouts, such as `pod-template-hash`, are never used. DNS over UDP also allows DNS over TCP, which resolvers use for large answers.

### HTTP rules

Where Hubble saw HTTP requests on a port, the ingress rule for that peer and port also lists the methods and paths it used:

```yaml
toPorts:
  - ports:
      - port: "8080"
        protocol: TCP
    rules:
      http:
        - method: GET
          path: /product/[^/]+     # seen: /product/OLJCESPC7Z, /product/66VCHSJNUP
        - method: GET
          path: /cart(\?.*)?       # seen with a query string
        - method: POST
          path: /hipstershop\.CartService/GetCart   # gRPC works the same way
```

- Path segments that look like IDs (numbers, UUIDs, hex, product codes) become `[^/]+`. Everything else is matched literally.
- Cilium matches a path rule against the whole request target, including the query string. Paths seen with a query string therefore end in `(\?.*)?`.
- Above `--max-http-rules` (20) patterns for one peer and port, the rule allows only the methods, and a warning says so.
- Hubble only sees HTTP on ports where L7 visibility is on, so all other ports stay L3/L4. In the lab, `hack/http-visibility.yaml` turns it on for Online Boutique's ports. Turn HTTP rules off with `--l7-http=false`.

**Delete the DNS and HTTP visibility policies before you enforce.** They allow all traffic, and Cilium combines policies by adding up what they allow.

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
- HTTP rules cover only requests seen during recording, so an endpoint that was never called gets a 403 from Cilium's proxy.

## Detect and respond with Tetragon

`polrec respond` watches Tetragon's process events for signs of an attacker inside a pod. It prints each finding as a JSON line. With `--quarantine`, it also cuts the pod off from the network.

```text
Tetragon events ──► detection rules ──► finding (JSON) ──► label pod polrec.io/quarantine=true
(export log/gRPC)                       high severity only    └► deploy/quarantine.yaml denies all its traffic
```

```sh
kubectl apply -f deploy/quarantine.yaml -f deploy/tracingpolicy-sensitive-files.yaml
kubectl logs -n kube-system ds/tetragon -c export-stdout -f | polrec respond -f -   # report only
kubectl port-forward -n kube-system ds/tetragon 54321 &
polrec respond --tetragon localhost:54321 --quarantine                             # act
```

| Rule | Severity | Fires when |
| --- | --- | --- |
| `shell-spawned-by-app` | high | A non-shell process in a container starts a shell. This is typical of remote code execution. |
| `exec-from-writable-path` | high | A binary runs from `/tmp`, `/var/tmp`, `/dev/shm` or `/run/user`. |
| `network-tool` | high | `nc`, `ncat`, `socat`, `nmap` or `masscan` runs. |
| `policy:<name>` | high | A TracingPolicy named `polrec-*` reports an event, e.g. a read of `/etc/shadow` or the service account token. |
| `exec-into-container` | medium | A process enters the container from outside, such as `kubectl exec`. Kubelet exec probes are ignored. |
| `package-manager` | medium | `apt`, `apk`, `pip`, ... runs in a running container. |

Only high-severity findings quarantine a pod. Quarantining adds a label and an annotation with the reason. It does not delete or restart the pod, so the pod stays in place for investigation, and its Deployment does not replace it. The quarantine policy uses deny rules, which take precedence over every allow rule, including the ones `generate` writes.

Before trusting it:

- Without `--quarantine` nothing changes. Run in report mode first and tune with `--allow-shell-parent` (e.g. `tini`) and `--exclude-namespace`.
- Cilium must enforce policy. In policy audit mode the quarantine is only reported.
- Quarantine stops new traffic. Depending on your Cilium settings, it can also block kubelet health probes, and a failing liveness probe restarts the container.
- Detection depends on Tetragon reporting pod information, and on `in_init_tree` for `exec-into-container`.
- `hack/lab.sh tetragon` and `hack/lab.sh attack` run the whole loop in the lab.

## Development

```sh
go test ./...                  # unit, golden-file, fake-API and Cilium-validation tests
go test ./... -update          # accept changes to testdata/policies.golden.yaml
```

Every generated policy in the tests is parsed and validated by Cilium's own `CiliumNetworkPolicy` code, so a policy Cilium would reject fails the build. `testdata/flows.jsonl` and `testdata/tetragon-events.jsonl` hold the sample Hubble flows and Tetragon events used by the tests.
