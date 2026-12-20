// Command polrec recommends CiliumNetworkPolicies from traffic observed by
// Hubble.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/silentkernel604/polrec/internal/flows"
	"github.com/silentkernel604/polrec/internal/graph"
	"github.com/silentkernel604/polrec/internal/policy"
)

func main() {
	root := &cobra.Command{
		Use:           "polrec",
		Short:         "Recommend CiliumNetworkPolicies from traffic observed by Hubble",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(recordCmd(), generateCmd(), respondCmd())
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func recordCmd() *cobra.Command {
	var (
		opt      flows.RelayOptions
		output   string
		duration time.Duration
	)
	cmd := &cobra.Command{
		Use:   "record",
		Short: "Save flows from Hubble Relay to a file, for an observation window longer than Hubble's buffer",
		Example: `  cilium hubble port-forward &
  polrec record -n shop --duration 24h -o flows.jsonl`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if duration > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, duration)
				defer cancel()
			}
			f, err := os.OpenFile(output, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			defer f.Close()
			w := bufio.NewWriter(f)
			defer w.Flush()
			n := 0
			lastReport := time.Now()
			opt.Follow = true
			err = flows.StreamRelay(ctx, opt, func(resp *observerpb.GetFlowsResponse) {
				b, err := protojson.Marshal(resp)
				if err != nil {
					return
				}
				w.Write(b)
				w.WriteByte('\n')
				n++
				if time.Since(lastReport) > 10*time.Second {
					w.Flush()
					fmt.Fprintf(os.Stderr, "%d flows recorded\n", n)
					lastReport = time.Now()
				}
			})
			fmt.Fprintf(os.Stderr, "%d flows recorded to %s\n", n, output)
			return err
		},
	}
	cmd.Flags().StringVar(&opt.Address, "relay", "localhost:4245", "Hubble Relay address")
	cmd.Flags().StringSliceVarP(&opt.Namespaces, "namespace", "n", nil, "only flows from or to these namespaces (repeatable)")
	cmd.Flags().DurationVar(&opt.Since, "since", 0, "also save flows from this far back in Hubble's buffer")
	cmd.Flags().DurationVar(&duration, "duration", 0, "stop after this long (default: until Ctrl+C)")
	cmd.Flags().StringVarP(&output, "output", "o", "flows.jsonl", "file to append flows to")
	return cmd
}

func generateCmd() *cobra.Command {
	var (
		inputs  []string
		relay   flows.RelayOptions
		useHub  bool
		opt     policy.Options
		outDir  string
		verbose bool
	)
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Write CiliumNetworkPolicies that allow the observed traffic",
		Example: `  polrec generate -f flows.jsonl -n shop -o policies/
  hubble observe -n shop --since 1h -o jsonpb > flows.jsonl && polrec generate -f flows.jsonl
  polrec generate --from-relay --since 1h -n shop`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(inputs) == 0 && !useHub {
				return fmt.Errorf("give flow files with -f, or --from-relay")
			}
			g := graph.New()
			add := func(f *flowpb.Flow) { g.Add(f) }
			for _, path := range inputs {
				in := os.Stdin
				if path != "-" {
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					in = f
				}
				if err := flows.ReadFile(in, add); err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
			}
			if useHub {
				relay.Namespaces = opt.Namespaces
				err := flows.StreamRelay(cmd.Context(), relay, func(r *observerpb.GetFlowsResponse) { add(r.GetFlow()) })
				if err != nil {
					return err
				}
			}
			res := policy.Generate(g, opt)
			if outDir != "" {
				paths, err := policy.WriteDir(outDir, res.Policies)
				for _, p := range paths {
					fmt.Fprintln(os.Stderr, "wrote", p)
				}
				if err != nil {
					return err
				}
			} else if err := policy.WriteStream(os.Stdout, res.Policies); err != nil {
				return err
			}
			report(g, res, verbose)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringSliceVarP(&inputs, "file", "f", nil, "flow file from `hubble observe -o jsonpb` or `polrec record`, - for stdin (repeatable)")
	f.BoolVar(&useHub, "from-relay", false, "read flows from Hubble Relay's buffer")
	f.StringVar(&relay.Address, "relay", "localhost:4245", "Hubble Relay address")
	f.DurationVar(&relay.Since, "since", time.Hour, "with --from-relay, how far back to read")
	f.StringSliceVarP(&opt.Namespaces, "namespace", "n", nil, "write policies only for these namespaces (repeatable, default all)")
	f.StringSliceVar(&opt.Exclude, "exclude-namespace", []string{"kube-system"}, "never write policies for these namespaces")
	f.StringVar(&opt.Prefix, "prefix", "polrec-", "start of every policy name")
	f.BoolVar(&opt.HTTP, "l7-http", true, "add HTTP method and path rules where Hubble saw HTTP requests")
	f.IntVar(&opt.MaxHTTPRules, "max-http-rules", 20, "HTTP rules per peer and port before falling back to methods only")
	f.StringVarP(&outDir, "output-dir", "o", "", "write one file per policy here instead of to stdout")
	f.BoolVarP(&verbose, "verbose", "v", false, "also list every observed connection")
	return cmd
}

func report(g *graph.Graph, res policy.Result, verbose bool) {
	e := os.Stderr
	s := g.Stats
	fmt.Fprintf(e, "\n%d flows read, %d used, %d connections, %d policies\n",
		s.Seen, s.Used, len(g.Edges()), len(res.Policies))
	reasons := make([]string, 0, len(s.Skipped))
	for r := range s.Skipped {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		fmt.Fprintf(e, "  skipped %d: %s\n", s.Skipped[r], r)
	}
	if verbose {
		fmt.Fprintln(e, "\nconnections:")
		for _, edge := range g.Edges() {
			fmt.Fprintf(e, "  %s -> %s %s (%d flows)\n", edge.Src, edge.Dst, edge.Port, edge.Flows)
			keys := make([]string, 0, len(edge.HTTP))
			for k := range edge.HTTP {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(e, "      %s\n", k)
			}
		}
	}
	if len(res.Warnings) > 0 {
		fmt.Fprintln(e, "\ncheck:")
		for _, w := range res.Warnings {
			fmt.Fprintf(e, "  %s: %s\n", w.Workload, w.Message)
		}
	}
	if s.Seen > 0 && s.Used == 0 {
		fmt.Fprintln(e, "\nno usable flows: is Hubble enabled, and did traffic run during the window?")
	}
}
