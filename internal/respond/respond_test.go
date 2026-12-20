package respond_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	"github.com/silentkernel604/polrec/internal/detect"
	"github.com/silentkernel604/polrec/internal/respond"
)

var t0 = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

func finding(ns, pod string, sev detect.Severity, at time.Duration) detect.Finding {
	return detect.Finding{Time: t0.Add(at), Namespace: ns, Pod: pod, Rule: "network-tool", Severity: sev, Binary: "/usr/bin/nc", Detail: "nc"}
}

func actions(out *bytes.Buffer) []string {
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r respond.Report
		json.Unmarshal([]byte(line), &r)
		got = append(got, r.Action)
	}
	return got
}

func TestQuarantine(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-1", Labels: map[string]string{"app": "web"}}})
	var out bytes.Buffer
	r := respond.New(respond.Options{Quarantine: true, Exclude: []string{"kube-system"}, Repeat: time.Minute},
		client, &out, func(string, ...any) {})

	r.Handle(ctx, finding("shop", "web-1", detect.High, 0))
	if r.Handle(ctx, finding("shop", "web-1", detect.High, 10*time.Second)) {
		t.Error("repeat within a minute was not suppressed")
	}
	r.Handle(ctx, finding("shop", "web-1", detect.High, 2*time.Minute))
	r.Handle(ctx, finding("shop", "web-2", detect.Medium, 0))
	r.Handle(ctx, finding("kube-system", "dns", detect.High, 0))
	r.Handle(ctx, finding("shop", "gone", detect.High, 0))

	want := "quarantined already-quarantined reported excluded quarantine-failed"
	if got := strings.Join(actions(&out), " "); got != want {
		t.Errorf("actions = %s, want %s", got, want)
	}
	pod, err := client.CoreV1().Pods("shop").Get(ctx, "web-1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pod.Labels[respond.QuarantineLabel] != "true" || pod.Labels["app"] != "web" {
		t.Errorf("labels = %v: want quarantine label added, others kept", pod.Labels)
	}
	if !strings.HasPrefix(pod.Annotations[respond.ReasonAnnotation], "network-tool") {
		t.Errorf("annotations = %v", pod.Annotations)
	}
}

func TestReportOnly(t *testing.T) {
	var out bytes.Buffer
	r := respond.New(respond.Options{Repeat: time.Minute}, nil, &out, func(string, ...any) {})
	r.Handle(context.Background(), finding("shop", "web-1", detect.High, 0))
	if got := actions(&out); len(got) != 1 || got[0] != "would-quarantine" {
		t.Errorf("actions = %v", got)
	}
}

// The quarantine policy must select the label the responder sets, and
// Cilium must accept it.
func TestQuarantinePolicy(t *testing.T) {
	b, err := os.ReadFile("../../deploy/quarantine.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var ccnp ciliumv2.CiliumClusterwideNetworkPolicy
	if err := yaml.UnmarshalStrict(b, &ccnp); err != nil {
		t.Fatal(err)
	}
	rules, err := ccnp.Parse(slog.New(slog.NewTextHandler(io.Discard, nil)), "default")
	if err != nil {
		t.Fatalf("rejected by Cilium: %v", err)
	}
	if len(rules) != 1 || len(rules[0].IngressDeny) != 1 || len(rules[0].EgressDeny) != 1 {
		t.Fatalf("want one rule denying ingress and egress, got %+v", rules)
	}
	// Cilium stores the key as any:<label>, meaning any label source.
	if v := ccnp.Spec.EndpointSelector.MatchLabels["any:"+respond.QuarantineLabel]; v != "true" {
		t.Errorf("policy selects %v, not %s=true", ccnp.Spec.EndpointSelector.MatchLabels, respond.QuarantineLabel)
	}
}
