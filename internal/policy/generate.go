package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/silentkernel604/polrec/internal/graph"
)

// NamespaceLabel is the label Cilium gives every pod for its namespace.
const NamespaceLabel = "k8s:io.kubernetes.pod.namespace"

// Options controls which workloads get policies.
type Options struct {
	// Namespaces limits policies to these namespaces. Empty means all.
	Namespaces []string
	// Exclude never gets policies, e.g. kube-system.
	Exclude []string
	// Prefix starts every policy name.
	Prefix string
	// HTTP adds HTTP method and path rules to ingress ports where Hubble
	// saw HTTP requests.
	HTTP bool
	// MaxHTTPRules per peer and port; beyond it only methods are allowed.
	MaxHTTPRules int
}

// Warning explains something a reader must check in the result.
type Warning struct {
	Workload string
	Message  string
}

// Result is the generated policies and what to check about them.
type Result struct {
	Policies []CNP
	Warnings []Warning
}

// Labels identifying a workload, best first. When one of these selects only
// the workload's pods, the selector uses it alone, as a person would.
var preferredKeys = []string{"app.kubernetes.io/name", "app", "k8s-app", "name"}

var dnsPort = map[string]bool{"53/UDP": true, "53/TCP": true}

type subject struct {
	peer    graph.Peer
	ingress map[string]*peerPorts
	egress  map[string]*peerPorts
}

type peerPorts struct {
	peer  graph.Peer
	ports map[string]graph.Port
	http  map[string]map[string]graph.HTTPRequest // by port
}

// Generate builds one CiliumNetworkPolicy per workload in scope. Each
// policy allows the connections seen in the graph, to and from that
// workload, and nothing else in the directions where traffic was seen.
func Generate(g *graph.Graph, opt Options) Result {
	var res Result
	edges := g.Edges()
	selectors, warnings := chooseSelectors(edges)
	res.Warnings = append(res.Warnings, warnings...)

	subjects := map[string]*subject{}
	get := func(p graph.Peer) *subject {
		s, ok := subjects[p.Key()]
		if !ok {
			s = &subject{peer: p, ingress: map[string]*peerPorts{}, egress: map[string]*peerPorts{}}
			subjects[p.Key()] = s
		}
		return s
	}
	add := func(m map[string]*peerPorts, peer graph.Peer, port graph.Port) *peerPorts {
		pp, ok := m[peer.Key()]
		if !ok {
			pp = &peerPorts{peer: peer, ports: map[string]graph.Port{}, http: map[string]map[string]graph.HTTPRequest{}}
			m[peer.Key()] = pp
		}
		pp.ports[port.String()] = port
		return pp
	}
	for _, e := range edges {
		if e.Src.Kind == graph.Pod && inScope(e.Src.Namespace, opt) {
			add(get(e.Src).egress, e.Dst, e.Port)
			if e.Port == (graph.Port{Protocol: "UDP", Number: 53}) {
				// Resolvers retry over TCP when an answer is too large.
				add(get(e.Src).egress, e.Dst, graph.Port{Protocol: "TCP", Number: 53})
			}
		}
		if e.Dst.Kind == graph.Pod && inScope(e.Dst.Namespace, opt) {
			pp := add(get(e.Dst).ingress, e.Src, e.Port)
			if opt.HTTP && len(e.HTTP) > 0 {
				reqs := pp.http[e.Port.String()]
				if reqs == nil {
					reqs = map[string]graph.HTTPRequest{}
					pp.http[e.Port.String()] = reqs
				}
				for k, r := range e.HTTP {
					r.Query = r.Query || reqs[k].Query
					reqs[k] = r
				}
			}
		}
	}

	keys := make([]string, 0, len(subjects))
	for k := range subjects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	names := map[string]bool{}
	for _, k := range keys {
		s := subjects[k]
		sel, ok := selectors[k]
		if !ok {
			res.Warnings = append(res.Warnings, Warning{s.peer.String(), "pods have no labels: no policy written"})
			continue
		}
		name := policyName(opt.Prefix, s.peer.Workload)
		for i := 2; names[s.peer.Namespace+"/"+name]; i++ {
			name = policyName(opt.Prefix, s.peer.Workload) + "-" + strconv.Itoa(i)
		}
		names[s.peer.Namespace+"/"+name] = true
		cnp := CNP{
			APIVersion: "cilium.io/v2",
			Kind:       "CiliumNetworkPolicy",
			Metadata: Metadata{
				Name:      name,
				Namespace: s.peer.Namespace,
				Labels:    map[string]string{"app.kubernetes.io/managed-by": "polrec"},
			},
			Spec: Spec{
				Description:      "Traffic observed by Hubble for " + s.peer.Workload,
				EndpointSelector: Selector{MatchLabels: sel},
			},
		}
		for _, pp := range sorted(s.ingress) {
			rule, collapsed := ingressRule(pp, s.peer.Namespace, selectors, opt.MaxHTTPRules)
			for _, port := range collapsed {
				res.Warnings = append(res.Warnings, Warning{s.peer.String(), fmt.Sprintf(
					"more than %d HTTP paths from %s on %s: allowed by method only", opt.MaxHTTPRules, pp.peer, port)})
			}
			cnp.Spec.Ingress = append(cnp.Spec.Ingress, rule)
		}
		cnp.Spec.Ingress = mergeIngressEntities(cnp.Spec.Ingress)
		usesFQDN := false
		for _, pp := range s.egress {
			usesFQDN = usesFQDN || pp.peer.Kind == graph.FQDN
		}
		sawDNS := false
		for _, pp := range sorted(s.egress) {
			rule, dns := egressRule(pp, s.peer.Namespace, selectors, usesFQDN)
			sawDNS = sawDNS || dns
			cnp.Spec.Egress = append(cnp.Spec.Egress, rule)
		}
		cnp.Spec.Egress = mergeEgressEntities(cnp.Spec.Egress)
		if usesFQDN && !sawDNS {
			// toFQDNs only works when lookups go through Cilium's DNS proxy.
			cnp.Spec.Egress = append(cnp.Spec.Egress, kubeDNSRule())
			res.Warnings = append(res.Warnings, Warning{s.peer.String(),
				"no DNS traffic seen: added a rule allowing kube-dns in kube-system, check it matches your cluster"})
		}
		res.Policies = append(res.Policies, cnp)
	}
	return res
}

func inScope(ns string, opt Options) bool {
	for _, x := range opt.Exclude {
		if ns == x {
			return false
		}
	}
	if len(opt.Namespaces) == 0 {
		return true
	}
	for _, x := range opt.Namespaces {
		if ns == x {
			return true
		}
	}
	return false
}

// chooseSelectors picks, for every workload seen, labels that select its
// pods. It prefers one well-known label, but only if no other workload seen
// in the same namespace also carries it; otherwise it uses all stable labels.
func chooseSelectors(edges []*graph.Edge) (map[string]map[string]string, []Warning) {
	workloads := map[string]graph.Peer{}
	for _, e := range edges {
		for _, p := range []graph.Peer{e.Src, e.Dst} {
			if p.Kind == graph.Pod {
				if _, ok := workloads[p.Key()]; !ok {
					workloads[p.Key()] = p
				}
			}
		}
	}
	matchesOther := func(self graph.Peer, sel map[string]string) bool {
		for _, other := range workloads {
			if other.Key() == self.Key() || other.Namespace != self.Namespace {
				continue
			}
			labels := other.Labels.Map()
			match := true
			for k, v := range sel {
				if labels[k] != v {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
		return false
	}
	out := map[string]map[string]string{}
	var warnings []Warning
	keys := make([]string, 0, len(workloads))
	for k := range workloads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := workloads[k]
		if len(p.Labels) == 0 {
			continue
		}
		labels := p.Labels.Map()
		var sel map[string]string
		for _, key := range preferredKeys {
			if v, ok := labels[key]; ok {
				if candidate := map[string]string{key: v}; !matchesOther(p, candidate) {
					sel = candidate
				}
				break
			}
		}
		if sel == nil {
			sel = labels
			if matchesOther(p, sel) {
				warnings = append(warnings, Warning{p.String(),
					"its labels also select another workload: the policy covers both"})
			}
		}
		out[k] = sel
	}
	return out, warnings
}

func peerSelector(p graph.Peer, policyNS string, selectors map[string]map[string]string) Selector {
	m := map[string]string{}
	for k, v := range selectors[p.Key()] {
		m[k] = v
	}
	if len(m) == 0 {
		// Unlabeled pods: the best available is their namespace.
		m[NamespaceLabel] = p.Namespace
	}
	if p.Namespace != policyNS {
		// Without it, Cilium only matches pods in the policy's namespace.
		m[NamespaceLabel] = p.Namespace
	}
	return Selector{MatchLabels: m}
}

func ingressRule(pp *peerPorts, ns string, selectors map[string]map[string]string, maxHTTP int) (IngressRule, []string) {
	var r IngressRule
	switch pp.peer.Kind {
	case graph.Pod:
		r.FromEndpoints = []Selector{peerSelector(pp.peer, ns, selectors)}
	default:
		r.FromEntities = []string{pp.peer.Name}
	}
	if plain := portList(pp.ports, func(p string) bool { return len(pp.http[p]) == 0 }); len(plain) > 0 {
		r.ToPorts = append(r.ToPorts, PortRule{Ports: plain})
	}
	// Each HTTP port gets its own L7 rules.
	var collapsed []string
	for _, port := range portList(pp.ports, func(p string) bool { return len(pp.http[p]) > 0 }) {
		key := port.Port + "/" + port.Protocol
		rules, all := httpRules(pp.http[key], maxHTTP)
		if !all {
			collapsed = append(collapsed, key)
		}
		r.ToPorts = append(r.ToPorts, PortRule{Ports: []PortProtocol{port}, Rules: &L7Rules{HTTP: rules}})
	}
	return r, collapsed
}

func egressRule(pp *peerPorts, ns string, selectors map[string]map[string]string, usesFQDN bool) (EgressRule, bool) {
	var r EgressRule
	switch pp.peer.Kind {
	case graph.Pod:
		r.ToEndpoints = []Selector{peerSelector(pp.peer, ns, selectors)}
	case graph.Entity:
		r.ToEntities = []string{pp.peer.Name}
	case graph.FQDN:
		r.ToFQDNs = []FQDN{{MatchName: pp.peer.Name}}
	case graph.CIDR:
		r.ToCIDR = []string{pp.peer.Name}
	}
	// DNS to an in-cluster resolver gets an L7 rule when the workload has
	// FQDN rules, so that Cilium learns the IPs behind the names.
	dns := usesFQDN && pp.peer.Kind == graph.Pod
	other := portList(pp.ports, func(p string) bool { return !dns || !dnsPort[p] })
	if dns {
		if ports := portList(pp.ports, func(p string) bool { return dnsPort[p] }); len(ports) > 0 {
			r.ToPorts = append(r.ToPorts, PortRule{Ports: ports, Rules: &L7Rules{DNS: []DNSRule{{MatchPattern: "*"}}}})
		} else {
			dns = false
		}
	}
	if len(other) > 0 {
		r.ToPorts = append(r.ToPorts, PortRule{Ports: other})
	}
	return r, dns
}

func kubeDNSRule() EgressRule {
	return EgressRule{
		ToEndpoints: []Selector{{MatchLabels: map[string]string{NamespaceLabel: "kube-system", "k8s-app": "kube-dns"}}},
		ToPorts: []PortRule{{
			Ports: []PortProtocol{{Port: "53", Protocol: "UDP"}, {Port: "53", Protocol: "TCP"}},
			Rules: &L7Rules{DNS: []DNSRule{{MatchPattern: "*"}}},
		}},
	}
}

func portList(ports map[string]graph.Port, keep func(string) bool) []PortProtocol {
	list := make([]graph.Port, 0, len(ports))
	for k, p := range ports {
		if keep == nil || keep(k) {
			list = append(list, p)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Number != list[j].Number {
			return list[i].Number < list[j].Number
		}
		return list[i].Protocol < list[j].Protocol
	})
	out := make([]PortProtocol, len(list))
	for i, p := range list {
		out[i] = PortProtocol{Port: strconv.Itoa(int(p.Number)), Protocol: p.Protocol}
	}
	return out
}

func sorted(m map[string]*peerPorts) []*peerPorts {
	out := make([]*peerPorts, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].peer.Key() < out[j].peer.Key() })
	return out
}

var invalidName = regexp.MustCompile(`[^a-z0-9-]+`)

// policyName makes a valid Kubernetes object name from a workload name.
func policyName(prefix, workload string) string {
	kind, name, _ := strings.Cut(workload, "/")
	s := strings.Trim(invalidName.ReplaceAllString(strings.ToLower(prefix+name), "-"), "-")
	if kind == "Pod" {
		s += "-pod"
	}
	if len(s) > 253 {
		s = s[:253]
	}
	if s == "" {
		s = fmt.Sprintf("%spolicy", prefix)
	}
	return s
}

// mergeIngressEntities joins entity rules that allow the same ports, so that
// "from host and world on 8080" is one rule.
func mergeIngressEntities(rules []IngressRule) []IngressRule {
	var out []IngressRule
	seen := map[string]int{}
	for _, r := range rules {
		if len(r.FromEntities) == 0 {
			out = append(out, r)
			continue
		}
		key := portsKey(r.ToPorts)
		if i, ok := seen[key]; ok {
			out[i].FromEntities = append(out[i].FromEntities, r.FromEntities...)
			continue
		}
		seen[key] = len(out)
		out = append(out, r)
	}
	return out
}

func mergeEgressEntities(rules []EgressRule) []EgressRule {
	var out []EgressRule
	seen := map[string]int{}
	for _, r := range rules {
		if len(r.ToEntities) == 0 {
			out = append(out, r)
			continue
		}
		key := portsKey(r.ToPorts)
		if i, ok := seen[key]; ok {
			out[i].ToEntities = append(out[i].ToEntities, r.ToEntities...)
			continue
		}
		seen[key] = len(out)
		out = append(out, r)
	}
	return out
}

func portsKey(rules []PortRule) string {
	var b strings.Builder
	for _, r := range rules {
		for _, p := range r.Ports {
			b.WriteString(p.Port + "/" + p.Protocol + ",")
		}
		if r.Rules != nil {
			fmt.Fprintf(&b, "%v", *r.Rules)
		}
		b.WriteString("|")
	}
	return b.String()
}
