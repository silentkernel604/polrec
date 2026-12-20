// Package graph turns Hubble flows into a deduplicated set of connections
// ("edges") between workloads, Cilium entities and external destinations.
package graph

import (
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	flowpb "github.com/cilium/cilium/api/v1/flow"
)

// PeerKind says what is on one side of an edge.
type PeerKind int

const (
	// Pod is a Kubernetes workload, selected by its labels.
	Pod PeerKind = iota
	// Entity is a Cilium reserved entity such as host or world.
	Entity
	// FQDN is an external destination known by DNS name.
	FQDN
	// CIDR is an external destination known only by IP address.
	CIDR
)

// Peer is one side of an edge.
type Peer struct {
	Kind      PeerKind
	Namespace string // Pod only
	Workload  string // Pod only, e.g. "Deployment/frontend"
	Labels    Labels // Pod only: stable Kubernetes labels, without the namespace
	Name      string // Entity name, DNS name or CIDR
}

// Key identifies a peer uniquely.
func (p Peer) Key() string {
	switch p.Kind {
	case Pod:
		return "pod:" + p.Namespace + "/" + p.Workload
	case Entity:
		return "entity:" + p.Name
	case FQDN:
		return "fqdn:" + p.Name
	default:
		return "cidr:" + p.Name
	}
}

func (p Peer) String() string {
	if p.Kind == Pod {
		return p.Namespace + "/" + p.Workload
	}
	return p.Key()
}

// Labels is a sorted list of key=value pairs.
type Labels []Label

// Label is one Kubernetes label.
type Label struct{ Key, Value string }

// Map returns the labels as a map.
func (l Labels) Map() map[string]string {
	m := make(map[string]string, len(l))
	for _, kv := range l {
		m[kv.Key] = kv.Value
	}
	return m
}

// Port is a destination port and its L4 protocol.
type Port struct {
	Protocol string // TCP, UDP or SCTP
	Number   uint32
}

func (p Port) String() string { return strconv.Itoa(int(p.Number)) + "/" + p.Protocol }

// Edge is a connection initiated by Src towards Dst on Port.
type Edge struct {
	Src, Dst Peer
	Port     Port
	Flows    int
	// HTTP holds the requests seen on this connection, by "METHOD path".
	// It is empty unless Cilium's proxy reported HTTP for the port.
	HTTP map[string]HTTPRequest
}

// HTTPRequest is one method and path seen, without the query string.
type HTTPRequest struct {
	Method string
	Path   string // as sent, still percent-encoded
	Query  bool   // some requests carried a query string
}

// Stats counts what happened to the flows given to the graph.
type Stats struct {
	Seen    int
	Used    int
	Skipped map[string]int // by reason
}

// Graph is the set of observed edges.
type Graph struct {
	edges map[string]*Edge
	Stats Stats
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{edges: map[string]*Edge{}, Stats: Stats{Skipped: map[string]int{}}}
}

func (g *Graph) skip(reason string) { g.Stats.Skipped[reason]++ }

// Add records one flow. Flows that do not describe a new, allowed
// connection between known peers are counted as skipped.
func (g *Graph) Add(f *flowpb.Flow) {
	g.Stats.Seen++
	switch f.GetVerdict() {
	case flowpb.Verdict_FORWARDED, flowpb.Verdict_AUDIT, flowpb.Verdict_REDIRECTED, flowpb.Verdict_TRACED:
	default:
		g.skip("verdict " + f.GetVerdict().String())
		return
	}
	if isReply(f) {
		g.skip("reply")
		return
	}
	port, ok := destPort(f)
	if !ok {
		g.skip("no TCP/UDP/SCTP port")
		return
	}
	src, ok := peerOf(f.GetSource(), f.GetIP().GetSource(), false)
	if !ok {
		g.skip("unknown source")
		return
	}
	dsts := []Peer{}
	if isWorld(f.GetDestination()) {
		for _, name := range f.GetDestinationNames() {
			name = strings.TrimSuffix(strings.ToLower(name), ".")
			if name != "" {
				dsts = append(dsts, Peer{Kind: FQDN, Name: name})
			}
		}
	}
	if len(dsts) == 0 {
		dst, ok := peerOf(f.GetDestination(), f.GetIP().GetDestination(), true)
		if !ok {
			g.skip("unknown destination")
			return
		}
		dsts = append(dsts, dst)
	}
	g.Stats.Used++
	req, isHTTP := httpRequest(f)
	for _, dst := range dsts {
		key := src.Key() + "|" + dst.Key() + "|" + port.String()
		e, ok := g.edges[key]
		if ok {
			e.Flows++
		} else {
			e = &Edge{Src: src, Dst: dst, Port: port, Flows: 1}
			g.edges[key] = e
		}
		if isHTTP {
			if e.HTTP == nil {
				e.HTTP = map[string]HTTPRequest{}
			}
			k := req.Method + " " + req.Path
			req.Query = req.Query || e.HTTP[k].Query
			e.HTTP[k] = req
		}
	}
}

// httpRequest returns the request of an HTTP request flow.
func httpRequest(f *flowpb.Flow) (HTTPRequest, bool) {
	h := f.GetL7().GetHttp()
	if h == nil || f.GetL7().GetType() != flowpb.L7FlowType_REQUEST || h.GetMethod() == "" {
		return HTTPRequest{}, false
	}
	req := HTTPRequest{Method: strings.ToUpper(h.GetMethod()), Path: "/"}
	if u, err := url.Parse(h.GetUrl()); err == nil {
		if p := u.EscapedPath(); p != "" {
			req.Path = p
		}
		req.Query = u.RawQuery != ""
	}
	return req, true
}

// Edges returns all edges in a stable order.
func (g *Graph) Edges() []*Edge {
	out := make([]*Edge, 0, len(g.edges))
	for _, e := range g.edges {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Src.Key() != b.Src.Key() {
			return a.Src.Key() < b.Src.Key()
		}
		if a.Dst.Key() != b.Dst.Key() {
			return a.Dst.Key() < b.Dst.Key()
		}
		return a.Port.String() < b.Port.String()
	})
	return out
}

func isReply(f *flowpb.Flow) bool {
	// An L7 response comes from the server, whatever is_reply says.
	if l7 := f.GetL7(); l7 != nil && l7.GetType() == flowpb.L7FlowType_RESPONSE {
		return true
	}
	if r := f.GetIsReply(); r != nil {
		return r.GetValue()
	}
	// Direction unknown: a SYN-ACK is always the server answering.
	flags := f.GetL4().GetTCP().GetFlags()
	return flags.GetSYN() && flags.GetACK()
}

func destPort(f *flowpb.Flow) (Port, bool) {
	l4 := f.GetL4()
	switch {
	case l4.GetTCP() != nil:
		return Port{"TCP", l4.GetTCP().GetDestinationPort()}, l4.GetTCP().GetDestinationPort() != 0
	case l4.GetUDP() != nil:
		return Port{"UDP", l4.GetUDP().GetDestinationPort()}, l4.GetUDP().GetDestinationPort() != 0
	case l4.GetSCTP() != nil:
		return Port{"SCTP", l4.GetSCTP().GetDestinationPort()}, l4.GetSCTP().GetDestinationPort() != 0
	}
	return Port{}, false
}

// Reserved identity numbers, used when a flow carries no labels.
var reservedIdentities = map[uint32]string{
	1: "host", 2: "world", 4: "health", 6: "remote-node",
	7: "kube-apiserver", 8: "ingress", 9: "world", 10: "world",
}

// Entities that become rules, checked in this order: kube-apiserver
// identities can also carry host or world labels.
var entityOrder = []string{"kube-apiserver", "host", "remote-node", "health", "ingress", "world"}

func entityOf(ep *flowpb.Endpoint) string {
	reserved := map[string]bool{}
	for _, l := range ep.GetLabels() {
		if name, ok := strings.CutPrefix(l, "reserved:"); ok {
			if name == "world-ipv4" || name == "world-ipv6" {
				name = "world"
			}
			reserved[name] = true
		}
	}
	for _, name := range entityOrder {
		if reserved[name] {
			return name
		}
	}
	if len(ep.GetLabels()) == 0 {
		return reservedIdentities[ep.GetIdentity()]
	}
	return ""
}

func isWorld(ep *flowpb.Endpoint) bool { return entityOf(ep) == "world" }

func peerOf(ep *flowpb.Endpoint, ip string, isDst bool) (Peer, bool) {
	if ep == nil {
		return Peer{}, false
	}
	if entity := entityOf(ep); entity != "" {
		// A destination outside the cluster without a DNS name is
		// allowed by address; a source outside the cluster can be any
		// client, so it is allowed as the world entity.
		if entity == "world" && isDst {
			if addr, err := netip.ParseAddr(ip); err == nil {
				return Peer{Kind: CIDR, Name: netip.PrefixFrom(addr, addr.BitLen()).String()}, true
			}
		}
		return Peer{Kind: Entity, Name: entity}, true
	}
	if ep.GetNamespace() == "" {
		return Peer{}, false
	}
	labels := stableLabels(ep.GetLabels())
	return Peer{
		Kind:      Pod,
		Namespace: ep.GetNamespace(),
		Workload:  workloadOf(ep, labels),
		Labels:    labels,
	}, true
}

// workloadOf names the pod's owner. Without owner information from Hubble,
// pods with the same stable labels are taken to be one workload.
func workloadOf(ep *flowpb.Endpoint, labels Labels) string {
	if w := ep.GetWorkloads(); len(w) > 0 && w[0].GetName() != "" {
		return w[0].GetKind() + "/" + w[0].GetName()
	}
	if len(labels) > 0 {
		parts := make([]string, len(labels))
		for i, l := range labels {
			parts[i] = l.Key + "=" + l.Value
		}
		return "Labels/" + strings.Join(parts, ",")
	}
	return "Pod/" + ep.GetPodName()
}

// Labels that change between pods or rollouts of the same workload, or that
// Cilium derives from other objects. They never go into a selector.
var unstableKeys = map[string]bool{
	"pod-template-hash":                        true,
	"controller-revision-hash":                 true,
	"pod-template-generation":                  true,
	"statefulset.kubernetes.io/pod-name":       true,
	"apps.kubernetes.io/pod-index":             true,
	"controller-uid":                           true,
	"batch.kubernetes.io/controller-uid":       true,
	"job-name":                                 true,
	"batch.kubernetes.io/job-name":             true,
	"batch.kubernetes.io/job-completion-index": true,
}

func stableLabels(raw []string) Labels {
	var out Labels
	for _, l := range raw {
		kv, ok := strings.CutPrefix(l, "k8s:")
		if !ok {
			continue
		}
		key, value, _ := strings.Cut(kv, "=")
		if unstableKeys[key] || strings.HasPrefix(key, "io.kubernetes.pod.namespace") ||
			strings.HasPrefix(key, "io.cilium.") {
			continue
		}
		out = append(out, Label{key, value})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
