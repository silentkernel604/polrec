// Package detect finds suspicious behaviour in Tetragon events.
package detect

import (
	"path"
	"strconv"
	"strings"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
)

// Severity orders findings. Only High findings trigger a quarantine.
type Severity string

const (
	Medium Severity = "medium"
	High   Severity = "high"
)

// Finding is one detection, with enough context to investigate it.
type Finding struct {
	Time      time.Time `json:"time"`
	Node      string    `json:"node,omitempty"`
	Rule      string    `json:"rule"`
	Severity  Severity  `json:"severity"`
	Detail    string    `json:"detail"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod"`
	Workload  string    `json:"workload,omitempty"`
	Container string    `json:"container,omitempty"`
	Image     string    `json:"image,omitempty"`
	Binary    string    `json:"binary"`
	Arguments string    `json:"arguments,omitempty"`
	Parent    string    `json:"parent,omitempty"`
}

// Options tunes the rules.
type Options struct {
	// PolicyPrefix: kprobe events from TracingPolicies whose name starts
	// with it are findings.
	PolicyPrefix string
	// AllowShellParents may start shells without a finding, e.g.
	// an entrypoint wrapper ("tini").
	AllowShellParents []string
}

var (
	shells          = set("sh", "bash", "dash", "ash", "zsh", "ksh")
	networkTools    = set("nc", "ncat", "netcat", "socat", "nmap", "masscan")
	packageManagers = set("apt", "apt-get", "dpkg", "apk", "yum", "dnf", "rpm", "pip", "pip3")
	writablePaths   = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/"}
)

func set(items ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range items {
		m[s] = true
	}
	return m
}

// Detect returns the findings for one event. Events from processes outside
// pods return none.
func Detect(ev *tetragon.GetEventsResponse, opt Options) []Finding {
	switch {
	case ev.GetProcessExec() != nil:
		e := ev.GetProcessExec()
		return detectExec(ev, e.GetProcess(), e.GetParent(), opt)
	case ev.GetProcessKprobe() != nil:
		return detectKprobe(ev, ev.GetProcessKprobe(), opt)
	}
	return nil
}

func detectExec(ev *tetragon.GetEventsResponse, p, parent *tetragon.Process, opt Options) []Finding {
	pod := p.GetPod()
	if pod == nil || pod.GetContainer().GetMaybeExecProbe() {
		return nil
	}
	name := path.Base(p.GetBinary())
	parentName := path.Base(parent.GetBinary())
	sameContainer := parent.GetPod().GetContainer().GetId() != "" &&
		parent.GetPod().GetContainer().GetId() == pod.GetContainer().GetId()
	var out []Finding
	add := func(rule string, sev Severity, detail string) {
		out = append(out, newFinding(ev, p, parent, rule, sev, detail))
	}

	if shells[name] && sameContainer && !shells[parentName] && !contains(opt.AllowShellParents, parentName) {
		add("shell-spawned-by-app", High, parentName+" started a shell: typical of remote code execution")
	}
	// The container's own entrypoint also starts from outside it, but is in
	// the init tree. Without that information, stay quiet.
	if !sameContainer && p.GetInInitTree() != nil && !p.GetInInitTree().GetValue() {
		add("exec-into-container", Medium, "process started from outside the container, e.g. kubectl exec")
	}
	for _, prefix := range writablePaths {
		if strings.HasPrefix(p.GetBinary(), prefix) {
			add("exec-from-writable-path", High, "binary runs from "+prefix+": typical of a downloaded payload")
			break
		}
	}
	if networkTools[name] {
		add("network-tool", High, name+" is used for reverse shells and scanning")
	}
	if packageManagers[name] {
		add("package-manager", Medium, "software installed in a running container")
	}
	return out
}

func detectKprobe(ev *tetragon.GetEventsResponse, k *tetragon.ProcessKprobe, opt Options) []Finding {
	if k.GetProcess().GetPod() == nil || opt.PolicyPrefix == "" ||
		!strings.HasPrefix(k.GetPolicyName(), opt.PolicyPrefix) {
		return nil
	}
	detail := k.GetFunctionName()
	if k.GetMessage() != "" {
		detail = k.GetMessage() + " (" + detail + ")"
	}
	for _, a := range k.GetArgs() {
		if s := argString(a); s != "" {
			detail += " " + s
		}
	}
	return []Finding{newFinding(ev, k.GetProcess(), k.GetParent(), "policy:"+k.GetPolicyName(), High, detail)}
}

func argString(a *tetragon.KprobeArgument) string {
	switch {
	case a.GetFileArg() != nil:
		return a.GetFileArg().GetPath()
	case a.GetPathArg() != nil:
		return a.GetPathArg().GetPath()
	case a.GetStringArg() != "":
		return a.GetStringArg()
	case a.GetSockArg() != nil:
		s := a.GetSockArg()
		return s.GetDaddr() + ":" + strconv.Itoa(int(s.GetDport()))
	}
	return ""
}

func newFinding(ev *tetragon.GetEventsResponse, p, parent *tetragon.Process, rule string, sev Severity, detail string) Finding {
	pod := p.GetPod()
	f := Finding{
		Time:      ev.GetTime().AsTime(),
		Node:      ev.GetNodeName(),
		Rule:      rule,
		Severity:  sev,
		Detail:    detail,
		Namespace: pod.GetNamespace(),
		Pod:       pod.GetName(),
		Container: pod.GetContainer().GetName(),
		Image:     pod.GetContainer().GetImage().GetName(),
		Binary:    p.GetBinary(),
		Arguments: p.GetArguments(),
		Parent:    parent.GetBinary(),
	}
	if pod.GetWorkload() != "" {
		f.Workload = pod.GetWorkloadKind() + "/" + pod.GetWorkload()
	}
	return f
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
