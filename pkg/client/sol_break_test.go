package client

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bougou/go-ipmi/pkg/bmc"
	"github.com/bougou/go-ipmi/pkg/command/transport"
	"github.com/bougou/go-ipmi/pkg/hal/mock"
	"github.com/bougou/go-ipmi/pkg/protocol"
	"github.com/bougou/go-ipmi/pkg/types"
)

type breakConsole struct {
	*mock.FakeConsoleConn
	wrote     chan struct{}
	breakSeen chan struct{}
	writeOnce sync.Once
	breakOnce sync.Once
	mu        sync.RWMutex
	tx        []byte
	breaks    int
}

func newBreakConsole() *breakConsole {
	return &breakConsole{
		FakeConsoleConn: &mock.FakeConsoleConn{},
		wrote:           make(chan struct{}),
		breakSeen:       make(chan struct{}),
	}
}

func (f *breakConsole) Write(p []byte) (int, error) {
	n, err := f.FakeConsoleConn.Write(p)
	f.mu.Lock()
	f.tx = append(f.tx, p[:n]...)
	f.mu.Unlock()
	f.writeOnce.Do(func() { close(f.wrote) })
	return n, err
}

func (f *breakConsole) SendBreak(ctx context.Context) error {
	err := f.FakeConsoleConn.SendBreak(ctx)
	f.mu.Lock()
	f.breaks++
	f.mu.Unlock()
	f.breakOnce.Do(func() { close(f.breakSeen) })
	return err
}

func (f *breakConsole) snapshot() (string, int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return string(f.tx), f.breaks
}

func startBreakStream(t *testing.T, c *Client) (*solStream, *io.PipeWriter, chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if _, err := c.ActivatePayload(ctx, &transport.ActivatePayloadRequest{
		PayloadType: types.PayloadTypeSOL, PayloadInstance: 1,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = c.DeactivatePayload(context.Background(), &transport.DeactivatePayloadRequest{
			PayloadType: types.PayloadTypeSOL, PayloadInstance: 1,
		})
	})
	inR, inW := io.Pipe()
	t.Cleanup(func() { _ = inW.Close() })
	solErr := make(chan error, 1)
	go func() { solErr <- c.SOLStream(ctx, inR, &lockedBuffer{}) }()
	var stream *solStream
	waitForCondition(t, "SOL stream registration", func() bool {
		c.lock()
		stream = c.activeSOLStream
		c.unlock()
		return stream != nil && stream.breakCh != nil && stream.done != nil
	})
	return stream, inW, solErr
}

func waitBreakStream(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SOL stream: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SOL stream did not end")
	}
}

func TestSOLBreak(t *testing.T) {
	fake := newBreakConsole()
	c, _ := newSOLTestServerWithConsole(t, &mock.Console{Conn: fake})
	if err := c.SOLBreak(context.Background()); err == nil {
		t.Fatal("break without an active stream succeeded")
	}
	stream, inW, solErr := startBreakStream(t, c)
	if _, err := inW.Write([]byte("cmd\r")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fake.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("console input was not accepted")
	}
	if err := c.SOLBreak(context.Background()); err != nil {
		t.Fatalf("first SOLBreak: %v", err)
	}
	afterFirst := stream.localSequenceNumber
	if err := c.SOLBreak(context.Background()); err != nil {
		t.Fatalf("second SOLBreak: %v", err)
	}
	if stream.localSequenceNumber != afterFirst+1 {
		t.Errorf("second sequence = %d, want %d", stream.localSequenceNumber, afterFirst+1)
	}
	select {
	case <-fake.breakSeen:
	default:
		t.Fatal("BMC did not forward the break to the console")
	}
	if err := inW.Close(); err != nil {
		t.Fatal(err)
	}
	waitBreakStream(t, solErr)
	tx, breaks := fake.snapshot()
	if tx != "cmd\r" {
		t.Errorf("input %q", tx)
	}
	if breaks != 2 {
		t.Errorf("breaks = %d, want 2", breaks)
	}
	if err := c.SOLBreak(context.Background()); err == nil {
		t.Error("break after stream shutdown succeeded")
	}
}

func TestSOLBreakContextCanceled(t *testing.T) {
	fake := newBreakConsole()
	c, _ := newSOLTestServerWithConsole(t, &mock.Console{Conn: fake})
	_, inW, solErr := startBreakStream(t, c)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.SOLBreak(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("SOLBreak = %v", err)
	}
	_ = inW.Close()
	waitBreakStream(t, solErr)
	if _, breaks := fake.snapshot(); breaks != 0 {
		t.Errorf("breaks = %d, want 0", breaks)
	}
}

func TestSOLBreakPacketTimeout(t *testing.T) {
	var breakPackets atomic.Int32
	c, _, _ := newSOLTestRig(t, func(p []byte) bool {
		if len(p) < 16 || p[0] != types.RmcpVersion || p[4] != byte(types.AuthTypeRMCPPlus) {
			return false
		}
		_, _, payloadType, flags, payload, ok := protocol.ParseRMCPPlusHeader(p)
		if !ok || types.PayloadType(payloadType) != types.PayloadTypeSOL ||
			flags&types.PayloadFlagEncrypted != 0 || len(payload) < 4 {
			return false
		}
		if payload[3]&solControlGenerateBreak != 0 {
			breakPackets.Add(1)
			return true
		}
		return false
	}, func(c *Client) {
		c.session.v20.customSuiteIDs = []types.CipherSuiteID{types.CipherSuiteID2}
	}, bmc.WithCipherSuites([]types.CipherSuiteID{
		types.CipherSuiteID2, types.CipherSuiteID3, types.CipherSuiteID17,
	}))
	_, inW, solErr := startBreakStream(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := c.SOLBreak(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SOLBreak = %v", err)
	}
	_ = inW.Close()
	waitBreakStream(t, solErr)
	if n := breakPackets.Load(); n != 1 {
		t.Errorf("dropped break packets = %d, want 1", n)
	}
}
