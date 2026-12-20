package policy_test

import (
	"bytes"
	"flag"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"sigs.k8s.io/yaml"

	"github.com/silentkernel604/polrec/internal/flows"
	"github.com/silentkernel604/polrec/internal/graph"
	"github.com/silentkernel604/polrec/internal/policy"
)

var update = flag.Bool("update", false, "rewrite golden files")

func load(t *testing.T) *graph.Graph {
	t.Helper()
	f, err := os.Open("../../testdata/flows.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g := graph.New()
	if err := flows.ReadFile(f, func(fl *flowpb.Flow) { g.Add(fl) }); err != nil {
		t.Fatal(err)
	}
	return g
}

func defaults() policy.Options {
	return policy.Options{Exclude: []string{"kube-system"}, Prefix: "polrec-", HTTP: true, MaxHTTPRules: 20}
}

func TestGolden(t *testing.T) {
	res := policy.Generate(load(t), defaults())
	var buf bytes.Buffer
	if err := policy.WriteStream(&buf, res.Policies); err != nil {
		t.Fatal(err)
	}
	const golden = "../../testdata/policies.golden.yaml"
	if *update {
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("output differs from %s (run go test ./... -update to accept):\n%s", golden, buf.String())
	}
}

// Every policy must be accepted by Cilium's own parser and validation.
func TestCiliumAcceptsPolicies(t *testing.T) {
	res := policy.Generate(load(t), defaults())
	if len(res.Policies) == 0 {
		t.Fatal("no policies")
	}
	for _, p := range res.Policies {
		b, err := policy.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var cnp ciliumv2.CiliumNetworkPolicy
		if err := yaml.UnmarshalStrict(b, &cnp); err != nil {
			t.Errorf("%s: not a valid CiliumNetworkPolicy: %v", p.Metadata.Name, err)
			continue
		}
		rules, err := cnp.Parse(slog.New(slog.NewTextHandler(io.Discard, nil)), "default")
		if err != nil {
			t.Errorf("%s: rejected by Cilium: %v\n%s", p.Metadata.Name, err, b)
			continue
		}
		if len(rules) != 1 {
			t.Errorf("%s: %d rules, want 1", p.Metadata.Name, len(rules))
		}
	}
}

func TestScopeAndSelectors(t *testing.T) {
	opt := defaults()
	opt.Namespaces = []string{"shop"}
	res := policy.Generate(load(t), opt)
	byName := map[string]policy.CNP{}
	for _, p := range res.Policies {
		if p.Metadata.Namespace != "shop" {
			t.Errorf("policy %s in namespace %s, want only shop", p.Metadata.Name, p.Metadata.Namespace)
		}
		byName[p.Metadata.Name] = p
	}
	// Two StatefulSets share app=redis, so their selectors need role too.
	for name, role := range map[string]string{"polrec-redis-master": "master", "polrec-redis-replica": "replica"} {
		sel := byName[name].Spec.EndpointSelector.MatchLabels
		if sel["app"] != "redis" || sel["role"] != role {
			t.Errorf("%s selector = %v", name, sel)
		}
		for k := range sel {
			if strings.Contains(k, "pod-name") || strings.Contains(k, "hash") {
				t.Errorf("%s selector has unstable label %s", name, k)
			}
		}
	}
	// Only app is needed when it is unique.
	if sel := byName["polrec-frontend"].Spec.EndpointSelector.MatchLabels; len(sel) != 1 || sel["app"] != "frontend" {
		t.Errorf("frontend selector = %v", sel)
	}
}

// The lab's visibility policies must also be valid.
func TestLabPolicies(t *testing.T) {
	for _, path := range []string{"../../hack/dns-visibility.yaml", "../../hack/http-visibility.yaml"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cnp ciliumv2.CiliumNetworkPolicy
		if err := yaml.UnmarshalStrict(b, &cnp); err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		cnp.Namespace = "shop"
		if _, err := cnp.Parse(slog.New(slog.NewTextHandler(io.Discard, nil)), "default"); err != nil {
			t.Errorf("%s: rejected by Cilium: %v", path, err)
		}
	}
}
