package tetragonsrc

import (
	"context"
	"net"
	"testing"

	tetragon "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
)

type fakeAgent struct {
	tetragon.UnimplementedFineGuidanceSensorsServer
	got *tetragon.GetEventsRequest
}

func (f *fakeAgent) GetEvents(req *tetragon.GetEventsRequest, s tetragon.FineGuidanceSensors_GetEventsServer) error {
	f.got = req
	for i := 0; i < 2; i++ {
		s.Send(&tetragon.GetEventsResponse{Event: &tetragon.GetEventsResponse_ProcessExec{
			ProcessExec: &tetragon.ProcessExec{Process: &tetragon.Process{Binary: "/bin/sh"}}}})
	}
	return nil
}

func TestStream(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	agent := &fakeAgent{}
	tetragon.RegisterFineGuidanceSensorsServer(srv, agent)
	go srv.Serve(lis)
	defer srv.Stop()

	n := 0
	if err := Stream(context.Background(), lis.Addr().String(), func(ev *tetragon.GetEventsResponse) {
		if ev.GetProcessExec().GetProcess().GetBinary() == "/bin/sh" {
			n++
		}
	}); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("got %d events, want 2", n)
	}
	if set := agent.got.GetAllowList()[0].GetEventSet(); len(set) != 2 {
		t.Errorf("event filter = %v", set)
	}
}
