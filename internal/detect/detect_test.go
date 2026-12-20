package detect_test

import (
	"context"
	"os"
	"strings"
	"testing"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"

	"github.com/silentkernel604/polrec/internal/detect"
	"github.com/silentkernel604/polrec/internal/tetragonsrc"
)

func TestDetectFixture(t *testing.T) {
	f, err := os.Open("../../testdata/tetragon-events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var got []string
	warnings := 0
	opt := detect.Options{PolicyPrefix: "polrec-"}
	err = tetragonsrc.ReadFile(context.Background(), f, func(ev *tetragon.GetEventsResponse) {
		for _, fd := range detect.Detect(ev, opt) {
			got = append(got, string(fd.Severity)+" "+fd.Rule+" "+fd.Pod)
		}
	}, func(error) { warnings++ })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"high shell-spawned-by-app frontend-6d4f-abcde",
		"high shell-spawned-by-app frontend-6d4f-abcde", // repeats are suppressed by the responder, not here
		"medium exec-into-container frontend-6d4f-abcde",
		"high exec-from-writable-path frontend-6d4f-abcde",
		"high network-tool frontend-6d4f-abcde",
		"medium package-manager cart-1",
		"high network-tool coredns-1",
		"high policy:polrec-sensitive-files frontend-6d4f-abcde",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if warnings != 1 {
		t.Errorf("%d warnings for non-JSON lines, want 1", warnings)
	}
}

func TestAllowShellParent(t *testing.T) {
	c := &tetragon.Container{Id: "c1"}
	p := &tetragon.Pod{Namespace: "a", Name: "p", Container: c}
	ev := &tetragon.GetEventsResponse{Event: &tetragon.GetEventsResponse_ProcessExec{ProcessExec: &tetragon.ProcessExec{
		Process: &tetragon.Process{Binary: "/bin/sh", Pod: p},
		Parent:  &tetragon.Process{Binary: "/sbin/tini", Pod: p},
	}}}
	if n := len(detect.Detect(ev, detect.Options{})); n != 1 {
		t.Fatalf("%d findings without allowlist, want 1", n)
	}
	if n := len(detect.Detect(ev, detect.Options{AllowShellParents: []string{"tini"}})); n != 0 {
		t.Errorf("%d findings with tini allowed, want 0", n)
	}
}
