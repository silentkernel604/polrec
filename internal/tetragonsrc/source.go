// Package tetragonsrc reads Tetragon events from its export log or its
// gRPC API.
package tetragonsrc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
)

var unmarshal = protojson.UnmarshalOptions{DiscardUnknown: true}

// ReadFile reads events written one JSON object per line, as in Tetragon's
// export log (`kubectl logs ds/tetragon -c export-stdout`) or `tetra getevents
// -o json`. Lines that are not JSON are reported and skipped, since piped
// logs can contain other output.
func ReadFile(ctx context.Context, r io.Reader, fn func(*tetragon.GetEventsResponse), warn func(error)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	line := 0
	for sc.Scan() {
		if ctx.Err() != nil {
			return nil
		}
		line++
		b := sc.Bytes()
		if len(b) == 0 {
			continue
		}
		ev := &tetragon.GetEventsResponse{}
		if err := unmarshal.Unmarshal(b, ev); err != nil {
			warn(fmt.Errorf("line %d: %w", line, err))
			continue
		}
		fn(ev)
	}
	return sc.Err()
}

// Stream reads process exec and kprobe events from a Tetragon agent's gRPC
// API until ctx is done.
func Stream(ctx context.Context, address string, fn func(*tetragon.GetEventsResponse)) error {
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer conn.Close()
	req := &tetragon.GetEventsRequest{AllowList: []*tetragon.Filter{{
		EventSet: []tetragon.EventType{tetragon.EventType_PROCESS_EXEC, tetragon.EventType_PROCESS_KPROBE},
	}}}
	stream, err := tetragon.NewFineGuidanceSensorsClient(conn).GetEvents(ctx, req)
	if err != nil {
		return fmt.Errorf("tetragon %s: %w", address, err)
	}
	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) || ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tetragon %s: %w", address, err)
		}
		fn(ev)
	}
}
