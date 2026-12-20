// Package flows reads Hubble flows from a file or from Hubble Relay.
package flows

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var unmarshal = protojson.UnmarshalOptions{DiscardUnknown: true}

// ReadFile reads flows written one JSON object per line, as by
// `hubble observe -o jsonpb` (or -o json) or `polrec record`, and calls fn
// for each. Blank lines are ignored.
func ReadFile(r io.Reader, fn func(*flowpb.Flow)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	line := 0
	for sc.Scan() {
		line++
		b := sc.Bytes()
		if len(b) == 0 {
			continue
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(b, &top); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		f := &flowpb.Flow{}
		if raw, ok := top["flow"]; ok {
			// A GetFlowsResponse.
			b = raw
		} else if _, ok := top["node_status"]; ok {
			continue
		} else if _, ok := top["nodeStatus"]; ok {
			continue
		}
		if err := unmarshal.Unmarshal(b, f); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		fn(f)
	}
	return sc.Err()
}

// RelayOptions selects flows from Hubble Relay.
type RelayOptions struct {
	Address    string        // host:port, e.g. localhost:4245
	Since      time.Duration // how far back in Hubble's buffer to start, 0 for now
	Follow     bool          // keep streaming new flows
	Namespaces []string      // only flows from or to these namespaces
}

// StreamRelay reads flows from Hubble Relay until the buffer is exhausted,
// or, with Follow, until ctx is done. fn receives every flow and its
// GetFlowsResponse, so that callers can save it unchanged.
func StreamRelay(ctx context.Context, opt RelayOptions, fn func(*observerpb.GetFlowsResponse)) error {
	conn, err := grpc.NewClient(opt.Address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	req := &observerpb.GetFlowsRequest{Follow: opt.Follow}
	if opt.Since > 0 {
		req.Since = timestamppb.New(time.Now().Add(-opt.Since))
	}
	for _, ns := range opt.Namespaces {
		// Filters in a whitelist are ORed.
		req.Whitelist = append(req.Whitelist,
			&flowpb.FlowFilter{SourcePod: []string{ns + "/"}},
			&flowpb.FlowFilter{DestinationPod: []string{ns + "/"}})
	}
	stream, err := observerpb.NewObserverClient(conn).GetFlows(ctx, req)
	if err != nil {
		return fmt.Errorf("hubble relay %s: %w", opt.Address, err)
	}
	for {
		resp, err := stream.Recv()
		if errors.Is(err, io.EOF) || ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("hubble relay %s: %w", opt.Address, err)
		}
		if resp.GetFlow() != nil {
			fn(resp)
		}
	}
}
