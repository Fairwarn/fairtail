// Package sshclient runs commands and installs files on verified SSH hosts.
package sshclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Config struct {
	Host string
	Port int // Defaults to 22.
	User string

	IdentityFile    string              // Tried before SSH_AUTH_SOCK.
	KnownHostsFiles []string            // Defaults to ~/.ssh/known_hosts.
	HostKeyCallback ssh.HostKeyCallback // Overrides KnownHostsFiles.

	DialTimeout    time.Duration // Includes authentication. Defaults to 15s.
	CommandTimeout time.Duration // Defaults to the caller's context deadline.
}

// Client owns one connection. Cancellation during a command closes the
// connection, including any other sessions, so dial again after a timeout.
type Client struct {
	conn    *ssh.Client
	timeout time.Duration
}

func (c *Client) Close() error { return c.conn.Close() }

func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Host == "" || cfg.User == "" || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("SSH requires a host, user and port from 1 to 65535")
	}
	if cfg.DialTimeout < 0 || cfg.CommandTimeout < 0 {
		return nil, errors.New("SSH timeouts cannot be negative")
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	verify, err := cfg.verifier()
	if err != nil {
		return nil, err
	}
	auth, err := authentication(ctx, cfg.IdentityFile)
	if err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial SSH %s: %w", addr, err)
	}
	// DialContext only covers TCP. Interrupt a stalled SSH handshake as well.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	conn, channels, requests, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{
		User:            cfg.User,
		AuthCallback:    auth,
		HostKeyCallback: verify,
	})
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("connect SSH %s: %w", addr, err)
	}
	return &Client{conn: ssh.NewClient(conn, channels, requests), timeout: cfg.CommandTimeout}, nil
}

func (cfg Config) verifier() (ssh.HostKeyCallback, error) {
	if cfg.HostKeyCallback != nil {
		return cfg.HostKeyCallback, nil
	}
	files := cfg.KnownHostsFiles
	if len(files) == 0 {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		files = []string{filepath.Join(home, ".ssh", "known_hosts")}
	}
	check, err := knownhosts.New(files...)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts (add a verified host key before connecting): %w", err)
	}
	return func(addr string, remote net.Addr, key ssh.PublicKey) error {
		err := check(addr, remote, key)
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) {
			return err
		}
		fp := ssh.FingerprintSHA256(key)
		if len(mismatch.Want) == 0 {
			return fmt.Errorf("unknown host key for %s: verify %s independently before adding it to %s: %w", addr, fp, files[0], err)
		}
		old := mismatch.Want[0]
		return fmt.Errorf("host key changed for %s: verify %s independently before updating %s:%d: %w", addr, fp, old.Filename, old.Line, err)
	}, nil
}

// Offer each source once. Only open the socket if the identity was absent
// or rejected, and keep it open for signing until the handshake finishes.
func authentication(ctx context.Context, identity string) (ssh.ClientAuthCallback, error) {
	socket := os.Getenv("SSH_AUTH_SOCK")
	var key ssh.Signer
	if identity != "" {
		data, err := os.ReadFile(identity)
		if err != nil {
			return nil, fmt.Errorf("read SSH identity: %w", err)
		}
		key, err = ssh.ParsePrivateKey(data)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return nil, errors.New("encrypted SSH identity needs a passphrase: load it with ssh-add and omit --identity")
		}
		if err != nil {
			return nil, fmt.Errorf("parse SSH identity: %w", err)
		}
	} else if socket == "" {
		return nil, errors.New("provide --identity or set SSH_AUTH_SOCK")
	}

	return func(state *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
		if !slices.Contains(state.AllowedMethods, "publickey") {
			return nil, errors.New("server does not allow SSH public key authentication")
		}
		if key != nil {
			method := ssh.PublicKeys(key)
			key = nil
			return method, nil
		}
		if socket == "" {
			return nil, nil
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, fmt.Errorf("connect SSH_AUTH_SOCK: %w", err)
		}
		socket = ""
		// Dial cancels this context on return, even on success.
		context.AfterFunc(ctx, func() { conn.Close() })
		return ssh.PublicKeysCallback(agent.NewClient(conn).Signers), nil
	}, nil
}
