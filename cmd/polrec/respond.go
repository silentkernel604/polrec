package main

import (
	"fmt"
	"os"
	"time"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/spf13/cobra"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/silentkernel604/polrec/internal/detect"
	"github.com/silentkernel604/polrec/internal/respond"
	"github.com/silentkernel604/polrec/internal/tetragonsrc"
)

func respondCmd() *cobra.Command {
	var (
		files      []string
		address    string
		kubeconfig string
		detectOpt  detect.Options
		opt        respond.Options
	)
	cmd := &cobra.Command{
		Use:   "respond",
		Short: "Detect attacks in Tetragon events and quarantine the pods involved",
		Long: `Reads Tetragon process events, reports suspicious behaviour as JSON lines on
stdout and, with --quarantine, labels the pod behind each high-severity
finding so that the polrec-quarantine Cilium policy (deploy/quarantine.yaml)
cuts it off from the network. Without --quarantine nothing is changed.`,
		Example: `  kubectl logs -n kube-system ds/tetragon -c export-stdout -f | polrec respond -f -
  kubectl port-forward -n kube-system ds/tetragon 54321 &
  polrec respond --tetragon localhost:54321 --quarantine`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(files) == 0 && address == "" {
				return fmt.Errorf("give event files with -f, or --tetragon")
			}
			logf := func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }
			var client kubernetes.Interface
			if opt.Quarantine {
				rules := clientcmd.NewDefaultClientConfigLoadingRules()
				rules.ExplicitPath = kubeconfig
				cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, nil).ClientConfig()
				if err != nil {
					return fmt.Errorf("kubernetes config: %w", err)
				}
				if client, err = kubernetes.NewForConfig(cfg); err != nil {
					return err
				}
				logf("quarantine mode: high-severity findings label their pod %s=true", respond.QuarantineLabel)
			} else {
				logf("report mode: nothing is changed, use --quarantine to act")
			}
			r := respond.New(opt, client, os.Stdout, logf)
			ctx := cmd.Context()
			events, findings := 0, 0
			handle := func(ev *tetragon.GetEventsResponse) {
				events++
				for _, f := range detect.Detect(ev, detectOpt) {
					if r.Handle(ctx, f) {
						findings++
					}
				}
			}
			defer func() { logf("%d events read, %d findings", events, findings) }()
			for _, path := range files {
				in := os.Stdin
				if path != "-" {
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					in = f
				}
				warn := func(err error) { logf("%s: skipped %v", path, err) }
				if err := tetragonsrc.ReadFile(ctx, in, handle, warn); err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
			}
			if address != "" {
				return tetragonsrc.Stream(ctx, address, handle)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringSliceVarP(&files, "file", "f", nil, "Tetragon JSON events, - for stdin (repeatable)")
	f.StringVar(&address, "tetragon", "", "stream events from a Tetragon agent's gRPC address, e.g. localhost:54321")
	f.BoolVar(&opt.Quarantine, "quarantine", false, "label pods with high-severity findings (default: report only)")
	f.StringSliceVar(&opt.Exclude, "exclude-namespace", []string{"kube-system"}, "never quarantine pods in these namespaces")
	f.DurationVar(&opt.Repeat, "repeat", time.Minute, "report the same finding for the same pod at most once per this interval")
	f.StringVar(&detectOpt.PolicyPrefix, "policy-prefix", "polrec-", "kprobe events from TracingPolicies with this name prefix are findings")
	f.StringSliceVar(&detectOpt.AllowShellParents, "allow-shell-parent", nil, "binaries (base name) allowed to start shells, e.g. tini")
	f.StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig file (default: in-cluster or ~/.kube/config)")
	return cmd
}
