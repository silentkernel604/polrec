package flows

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	observerpb "github.com/cilium/cilium/api/v1/observer"
	relaypb "github.com/cilium/cilium/api/v1/relay"
	"google.golang.org/grpc"
)

type fakeRelay struct {
	observerpb.UnimplementedObserverServer
	got *observerpb.GetFlowsRequest
}

func (f *fakeRelay) GetFlows(req *observerpb.GetFlowsRequest, s observerpb.Observer_GetFlowsServer) error {
	f.got = req
	s.Send(&observerpb.GetFlowsResponse{ResponseTypes: &observerpb.GetFlowsResponse_NodeStatus{NodeStatus: &relaypb.NodeStatusEvent{}}})
	for i := 0; i < 3; i++ {
		s.Send(&observerpb.GetFlowsResponse{ResponseTypes: &observerpb.GetFlowsResponse_Flow{Flow: &flowpb.Flow{Uuid: "f"}}})
	}
	return nil
}

func TestStreamRelay(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	relay := &fakeRelay{}
	observerpb.RegisterObserverServer(srv, relay)
	go srv.Serve(lis)
	defer srv.Stop()

	n := 0
	err = StreamRelay(context.Background(), RelayOptions{Address: lis.Addr().String(), Since: time.Hour, Namespaces: []string{"shop"}},
		func(*observerpb.GetFlowsResponse) { n++ })
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("got %d flows, want 3 (node status must be ignored)", n)
	}
	if relay.got.GetSince() == nil || len(relay.got.GetWhitelist()) != 2 ||
		relay.got.GetWhitelist()[0].GetSourcePod()[0] != "shop/" {
		t.Errorf("unexpected request %v", relay.got)
	}
}

func TestReadFileFormats(t *testing.T) {
	in := strings.Join([]string{
		`{"flow":{"verdict":"FORWARDED","uuid":"a"},"node_name":"n1"}`, // hubble observe -o jsonpb
		`{"verdict":"DROPPED","uuid":"b"}`,                             // a bare flow
		``,
		`{"node_status":{"state_change":"NODE_CONNECTED"}}`,
	}, "\n")
	var got []string
	if err := ReadFile(strings.NewReader(in), func(f *flowpb.Flow) { got = append(got, f.GetUuid()+f.GetVerdict().String()) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "aFORWARDED,bDROPPED" {
		t.Errorf("got %v", got)
	}
	if err := ReadFile(strings.NewReader("not json"), func(*flowpb.Flow) {}); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("want a line-numbered error, got %v", err)
	}
}
