package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kogonia/tlsherd/internal/agentcfg"
	"github.com/kogonia/tlsherd/internal/config"
)

func TestLocalConfigPushAppliedAndAckedInOneCycle(t *testing.T) {
	e := newEnv(t)
	e.seedKey()
	first, err := agentcfg.LocalFromService(agentcfg.ServiceNginx)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.stateDir, "agent.local.cfg")
	if err := os.MkdirAll(e.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := agentcfg.CanonicalLocalJSON(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pending, err := agentcfg.LocalFromService(agentcfg.ServiceHAProxy)
	if err != nil {
		t.Fatal(err)
	}
	base, err := agentcfg.HashLocal(first)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.mu.Lock()
	e.srv.localUpdate = &LocalConfigUpdate{Config: pending, BaseHash: base, Revision: 1}
	e.srv.mu.Unlock()

	if err := e.run(false); err != nil {
		t.Fatalf("run: %v", err)
	}
	got, err := agentcfg.ParseLocal(mustRead(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if got.Service != agentcfg.ServiceHAProxy {
		t.Fatalf("disk service = %q, want haproxy", got.Service)
	}
	wantHash, err := agentcfg.HashLocal(pending)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	if e.srv.polls != 2 {
		t.Fatalf("polls = %d, want 2 (apply then ack)", e.srv.polls)
	}
	if e.srv.localUpdate != nil {
		t.Fatal("pending update was not acked")
	}
	if len(e.srv.localHashes) != 2 || e.srv.localHashes[1] != wantHash {
		t.Fatalf("reported hashes = %v, want second %s", e.srv.localHashes, wantHash)
	}
}

func TestLocalConfigWriteKeepsPrev(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.local.cfg")
	a, err := New(Options{
		Bootstrap: config.AgentBootstrap{
			ServerURL: "https://example.test", CertRoot: dir, StateDir: dir, LocalConfigPath: path,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := agentcfg.LocalFromService(agentcfg.ServiceNginx)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeLocalConfig(first); err != nil {
		t.Fatal(err)
	}
	second, err := agentcfg.LocalFromService(agentcfg.ServiceHAProxy)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeLocalConfig(second); err != nil {
		t.Fatal(err)
	}
	prev, err := os.ReadFile(path + ".prev")
	if err != nil {
		t.Fatal(err)
	}
	gotPrev, err := agentcfg.ParseLocal(prev)
	if err != nil {
		t.Fatal(err)
	}
	if gotPrev.Service != agentcfg.ServiceNginx {
		t.Fatalf("prev service = %q", gotPrev.Service)
	}
	cur, err := agentcfg.ParseLocal(mustRead(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if cur.Service != agentcfg.ServiceHAProxy {
		t.Fatalf("cur service = %q", cur.Service)
	}
}

func TestLocalConfigUpdateConflict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.local.cfg")
	a, err := New(Options{
		Bootstrap: config.AgentBootstrap{
			ServerURL: "https://example.test", CertRoot: dir, StateDir: dir, LocalConfigPath: path,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	lc, _ := agentcfg.LocalFromService(agentcfg.ServiceNginx)
	if err := a.writeLocalConfig(lc); err != nil {
		t.Fatal(err)
	}
	other, _ := agentcfg.LocalFromService(agentcfg.ServiceHTTPD)
	applied, err := a.acceptLocalConfigUpdate(&LocalConfigUpdate{Config: other, BaseHash: "deadbeef"})
	if err != nil {
		t.Fatal(err)
	}
	if !applied || !a.localConfigConflict {
		t.Fatalf("applied=%v conflict=%v", applied, a.localConfigConflict)
	}
	if a.local.Service != agentcfg.ServiceHTTPD {
		t.Fatalf("service after server-wins apply = %q", a.local.Service)
	}
	got, err := agentcfg.ParseLocal(mustRead(t, path))
	if err != nil {
		t.Fatal(err)
	}
	if got.Service != agentcfg.ServiceHTTPD {
		t.Fatalf("disk service = %q", got.Service)
	}
}

func TestRuntimeCFGLocalWins(t *testing.T) {
	a := &Agent{cfg: agentcfg.Default(), local: agentcfg.DefaultLocal()}
	a.cfg.Verify.Command = []string{"server-side"}
	a.cfg.Restart.Name = "from-server"
	lc, _ := agentcfg.LocalFromService(agentcfg.ServiceNginx)
	a.local = lc
	rt := a.runtimeCFG()
	if rt.Verify.Command[0] != "nginx" || rt.Restart.Name != "nginx" {
		t.Fatalf("runtime = verify=%v restart=%#v", rt.Verify.Command, rt.Restart)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
