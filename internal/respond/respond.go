// Package respond reports findings and quarantines the pods they come from.
package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/silentkernel604/polrec/internal/detect"
)

const (
	// QuarantineLabel is selected by the polrec-quarantine Cilium policy,
	// which denies all traffic to and from the pod.
	QuarantineLabel = "polrec.io/quarantine"
	// ReasonAnnotation records why a pod was quarantined.
	ReasonAnnotation = "polrec.io/quarantine-reason"
)

// Options controls the response.
type Options struct {
	// Quarantine labels pods with High findings. Off means report only.
	Quarantine bool
	// Exclude namespaces are never quarantined, e.g. kube-system.
	Exclude []string
	// Repeat suppresses the same finding for the same pod for this long.
	Repeat time.Duration
}

// Responder handles findings. It is safe for concurrent use.
type Responder struct {
	opt    Options
	client kubernetes.Interface // nil when not quarantining
	out    io.Writer            // findings, one JSON object per line
	log    func(format string, args ...any)

	mu          sync.Mutex
	lastSeen    map[string]time.Time
	quarantined map[string]bool
}

// New returns a responder. client may be nil when opt.Quarantine is off.
func New(opt Options, client kubernetes.Interface, out io.Writer, log func(string, ...any)) *Responder {
	return &Responder{opt: opt, client: client, out: out, log: log,
		lastSeen: map[string]time.Time{}, quarantined: map[string]bool{}}
}

// Report is what happened to a finding.
type Report struct {
	detect.Finding
	Action string `json:"action"` // reported, quarantined, would-quarantine, already-quarantined, excluded
}

// Handle reports a finding and, if needed, quarantines its pod. It returns
// false when the finding was a repeat and was suppressed.
func (r *Responder) Handle(ctx context.Context, f detect.Finding) bool {
	podKey := f.Namespace + "/" + f.Pod
	r.mu.Lock()
	key := podKey + "|" + f.Rule + "|" + f.Binary
	if last, ok := r.lastSeen[key]; ok && f.Time.Sub(last) < r.opt.Repeat && f.Time.Sub(last) >= 0 {
		r.mu.Unlock()
		return false
	}
	r.lastSeen[key] = f.Time
	r.mu.Unlock()

	action := "reported"
	if f.Severity == detect.High {
		action = r.quarantine(ctx, f, podKey)
	}
	b, _ := json.Marshal(Report{Finding: f, Action: action})
	r.mu.Lock()
	fmt.Fprintf(r.out, "%s\n", b)
	r.mu.Unlock()
	return true
}

func (r *Responder) quarantine(ctx context.Context, f detect.Finding, podKey string) string {
	for _, ns := range r.opt.Exclude {
		if f.Namespace == ns {
			return "excluded"
		}
	}
	r.mu.Lock()
	done := r.quarantined[podKey]
	r.mu.Unlock()
	if done {
		return "already-quarantined"
	}
	if !r.opt.Quarantine {
		return "would-quarantine"
	}
	// A pod with an extra label still belongs to its ReplicaSet, so it is
	// kept for investigation instead of being replaced.
	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{
		"labels":      map[string]string{QuarantineLabel: "true"},
		"annotations": map[string]string{ReasonAnnotation: f.Rule + ": " + f.Detail},
	}})
	_, err := r.client.CoreV1().Pods(f.Namespace).Patch(ctx, f.Pod, types.StrategicMergePatchType, patch, metav1.PatchOptions{FieldManager: "polrec"})
	if err != nil {
		r.log("quarantine %s failed: %v", podKey, err)
		return "quarantine-failed"
	}
	r.mu.Lock()
	r.quarantined[podKey] = true
	r.mu.Unlock()
	r.log("quarantined %s (%s)", podKey, f.Rule)
	return "quarantined"
}
