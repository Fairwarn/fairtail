package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type testServer struct {
	cfg     Config
	key     ed25519.PrivateKey
	hostKey ssh.PublicKey
	addr    string
}

func privateKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func identityFile(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(name, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

type handler func(ssh.Channel, string) uint32

// Each test gets a fresh host, serial connections and an isolated
// home directory. Failed handshakes are expected in the verification tests.
func startServer(t *testing.T, handle handler, extraHosts ...ssh.Signer) *testServer {
	t.Helper()
	return configuredServer(t, handle, nil, extraHosts...)
}

func configuredServer(t *testing.T, handle handler, configure func(*ssh.ServerConfig), extraHosts ...ssh.Signer) *testServer {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	host, err := ssh.NewSignerFromKey(privateKey(t))
	if err != nil {
		t.Fatal(err)
	}
	key := privateKey(t)
	user, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		MaxAuthTries: 3,
		PublicKeyCallback: func(meta ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != "ops" || !bytes.Equal(user.Marshal(), offered.Marshal()) {
				return nil, errors.New("unauthorized")
			}
			return nil, nil
		},
	}
	if configure != nil {
		configure(cfg)
	}
	cfg.AddHostKey(host)
	for _, signer := range extraHosts {
		cfg.AddHostKey(signer)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	name := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.Mkdir(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	line := knownhosts.Line([]string{addr}, host.PublicKey())
	if err := os.WriteFile(name, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			serveConnection(t, raw, cfg, handle)
		}
	}()
	return &testServer{
		cfg: Config{
			Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "ops",
			IdentityFile: identityFile(t, key), CommandTimeout: 5 * time.Second,
		},
		key: key, hostKey: host.PublicKey(), addr: addr,
	}
}

func serveConnection(t *testing.T, raw net.Conn, cfg *ssh.ServerConfig, handle handler) {
	defer raw.Close()
	stop := context.AfterFunc(t.Context(), func() { raw.Close() })
	defer stop()
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		if channel.ChannelType() != "session" || handle == nil {
			channel.Reject(ssh.UnknownChannelType, "unexpected channel")
			continue
		}
		serveSession(channel, handle)
	}
}

func serveSession(channel ssh.NewChannel, handle handler) {
	ch, requests, err := channel.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range requests {
		var msg struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &msg) != nil {
			req.Reply(false, nil)
			continue
		}
		req.Reply(true, nil)
		status := handle(ch, msg.Command)
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{status}))
		return
	}
}

func (s *testServer) dial(t *testing.T) *Client {
	t.Helper()
	c, err := Dial(t.Context(), s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
