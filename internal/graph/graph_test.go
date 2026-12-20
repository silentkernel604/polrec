package graph

import (
	"testing"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func pod(ns, app string) *flowpb.Endpoint {
	return &flowpb.Endpoint{Namespace: ns, PodName: app + "-abc",
		Labels:    []string{"k8s:app=" + app, "k8s:pod-template-hash=123", "k8s:io.kubernetes.pod.namespace=" + ns},
		Workloads: []*flowpb.Workload{{Kind: "Deployment", Name: app}}}
}

func tcp(port uint32, syn, ack bool) *flowpb.Layer4 {
	return &flowpb.Layer4{Protocol: &flowpb.Layer4_TCP{TCP: &flowpb.TCP{DestinationPort: port,
		Flags: &flowpb.TCPFlags{SYN: syn, ACK: ack}}}}
}

func TestAdd(t *testing.T) {
	world := &flowpb.Endpoint{Identity: 2, Labels: []string{"reserved:world"}}
	cases := []struct {
		name string
		flow *flowpb.Flow
		want string // edge key, or "" when skipped
	}{
		{"pod to pod", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, Source: pod("a", "x"), Destination: pod("a", "y"), L4: tcp(80, true, false)},
			"pod:a/Deployment/x|pod:a/Deployment/y|80/TCP"},
		{"reply", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, IsReply: wrapperspb.Bool(true), Source: pod("a", "y"), Destination: pod("a", "x"), L4: tcp(80, false, true)}, ""},
		{"syn-ack without direction", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, Source: pod("a", "y"), Destination: pod("a", "x"), L4: tcp(80, true, true)}, ""},
		{"dropped", &flowpb.Flow{Verdict: flowpb.Verdict_DROPPED, Source: pod("a", "x"), Destination: pod("a", "y"), L4: tcp(80, true, false)}, ""},
		{"audit counts", &flowpb.Flow{Verdict: flowpb.Verdict_AUDIT, Source: pod("a", "x"), Destination: pod("a", "z"), L4: tcp(81, true, false)},
			"pod:a/Deployment/x|pod:a/Deployment/z|81/TCP"},
		{"world by name", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, Source: pod("a", "x"), Destination: world, DestinationNames: []string{"Example.COM."},
			IP: &flowpb.IP{Destination: "192.0.2.1"}, L4: tcp(443, true, false)}, "pod:a/Deployment/x|fqdn:example.com|443/TCP"},
		{"world by address", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, Source: pod("a", "x"), Destination: world,
			IP: &flowpb.IP{Destination: "2001:db8::1"}, L4: tcp(443, true, false)}, "pod:a/Deployment/x|cidr:2001:db8::1/128|443/TCP"},
		{"http response marked as not a reply", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, IsReply: wrapperspb.Bool(false), Source: pod("a", "y"), Destination: pod("a", "x"),
			L4: tcp(80, false, true), L7: &flowpb.Layer7{Type: flowpb.L7FlowType_RESPONSE, Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{Code: 200}}}}, ""},
		{"world client", &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, Source: world, Destination: pod("a", "x"),
			IP: &flowpb.IP{Source: "192.0.2.9"}, L4: tcp(8080, true, false)}, "entity:world|pod:a/Deployment/x|8080/TCP"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := New()
			g.Add(c.flow)
			edges := g.Edges()
			switch {
			case c.want == "" && len(edges) != 0:
				t.Errorf("want skipped, got %s", edges[0].Src.Key()+"|"+edges[0].Dst.Key())
			case c.want != "" && len(edges) != 1:
				t.Errorf("want %s, got %d edges, skipped %v", c.want, len(edges), g.Stats.Skipped)
			case c.want != "":
				if got := edges[0].Src.Key() + "|" + edges[0].Dst.Key() + "|" + edges[0].Port.String(); got != c.want {
					t.Errorf("got %s, want %s", got, c.want)
				}
			}
		})
	}
}

func TestStableLabels(t *testing.T) {
	got := stableLabels([]string{"k8s:app=x", "k8s:pod-template-hash=1", "k8s:io.kubernetes.pod.namespace=a",
		"k8s:io.cilium.k8s.policy.serviceaccount=x", "reserved:init", "k8s:tier=web"})
	if len(got) != 2 || got[0] != (Label{"app", "x"}) || got[1] != (Label{"tier", "web"}) {
		t.Errorf("got %v", got)
	}
}

func TestWorkloadWithoutOwner(t *testing.T) {
	a, b := pod("a", "x"), pod("a", "x")
	a.Workloads, b.Workloads = nil, nil
	a.PodName, b.PodName = "x-1", "x-2"
	pa, _ := peerOf(a, "", false)
	pb, _ := peerOf(b, "", false)
	if pa.Key() != pb.Key() || pa.Workload != "Labels/app=x" {
		t.Errorf("pods of one workload split: %s, %s", pa.Key(), pb.Key())
	}
}

func TestHTTPRequests(t *testing.T) {
	g := New()
	req := func(method, url string) *flowpb.Flow {
		return &flowpb.Flow{Verdict: flowpb.Verdict_FORWARDED, Source: pod("a", "x"), Destination: pod("a", "y"), L4: tcp(80, false, false),
			L7: &flowpb.Layer7{Type: flowpb.L7FlowType_REQUEST, Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{Method: method, Url: url}}}}
	}
	g.Add(req("get", "http://y/items?page=2"))
	g.Add(req("GET", "http://y/items"))
	g.Add(req("POST", "http://y"))
	edges := g.Edges()
	if len(edges) != 1 {
		t.Fatalf("%d edges, want 1", len(edges))
	}
	want := map[string]HTTPRequest{
		"GET /items": {Method: "GET", Path: "/items", Query: true},
		"POST /":     {Method: "POST", Path: "/"},
	}
	if len(edges[0].HTTP) != len(want) {
		t.Fatalf("HTTP = %v", edges[0].HTTP)
	}
	for k, v := range want {
		if edges[0].HTTP[k] != v {
			t.Errorf("%s = %+v, want %+v", k, edges[0].HTTP[k], v)
		}
	}
}
