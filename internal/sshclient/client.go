// Package sshclient runs commands and installs files on verified SSH hosts.
package sshclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

type Config struct {
	Host string
	Port int // Defaults to 22.
	User string

	IdentityFile       string              // Tried before SSH_AUTH_SOCK.
	PreferredPublicKey ssh.PublicKey       // Tried first among keys from SSH_AUTH_SOCK.
	KnownHostsFiles    []string            // Defaults to ~/.ssh/known_hosts.
	HostKeyCallback    ssh.HostKeyCallback // Overrides KnownHostsFiles.
	HostKeyAlgorithms  []string            // Overrides automatic algorithm selection.

	TrustUnknownHost func(hostname string, remote net.Addr, key ssh.PublicKey) (bool, error)
	PromptPassword   func(prompt string) (string, error)

	DialTimeout    time.Duration // Includes authentication. Defaults to 15s.
	CommandTimeout time.Duration // Defaults to the caller's context deadline.
}

// Client owns one connection. Cancellation during a command closes the
// connection, including any other sessions, so dial again after a timeout.
type Client struct {
	conn    *ssh.Client
	hostKey ssh.PublicKey
	timeout time.Duration
}

func (c *Client) Close() error { return c.conn.Close() }

// HostKey returns the key verified during the initial handshake.
func (c *Client) HostKey() ssh.PublicKey { return c.hostKey }

// PinHostKey restricts both key verification and algorithm negotiation
// when reconnecting to the same host at a different address.
func (cfg *Config) PinHostKey(key ssh.PublicKey) {
	cfg.HostKeyCallback = ssh.FixedHostKey(key)
	cfg.HostKeyAlgorithms = keyAlgorithms(key)
}

func keyAlgorithms(key ssh.PublicKey) []string {
	switch key.Type() {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	case ssh.CertAlgoRSAv01:
		return []string{ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01}
	default:
		return []string{key.Type()}
	}
}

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

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	verify, algorithms, err := cfg.verifier(ctx, addr)
	if err != nil {
		return nil, err
	}
	auth, err := authentication(ctx, cfg)
	if err != nil {
		return nil, err
	}

	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial SSH %s: %w", addr, err)
	}
	// DialContext only covers TCP. Interrupt a stalled SSH handshake as well.
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	var hostKey ssh.PublicKey
	var initial sync.Once
	conn, channels, requests, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{
		User:         cfg.User,
		AuthCallback: auth,
		HostKeyCallback: func(addr string, remote net.Addr, key ssh.PublicKey) error {
			if err := verify(addr, remote, key); err != nil {
				return err
			}
			// Rekeys must still pass verification but cannot replace the pin.
			initial.Do(func() { hostKey = key })
			return nil
		},
		HostKeyAlgorithms: algorithms,
	})
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("connect SSH %s: %w", addr, err)
	}
	return &Client{conn: ssh.NewClient(conn, channels, requests), timeout: cfg.CommandTimeout, hostKey: hostKey}, nil
}

func (cfg Config) knownHosts(allowMissing bool) (ssh.HostKeyCallback, string, error) {
	files := cfg.KnownHostsFiles
	if len(files) == 0 {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", err
		}
		files = []string{filepath.Join(home, ".ssh", "known_hosts")}
	}
	check, err := loadKnownHosts(files)
	if allowMissing && errors.Is(err, os.ErrNotExist) {
		// Only the writable destination may be missing. Check all other files.
		if _, statErr := os.Stat(files[0]); errors.Is(statErr, os.ErrNotExist) {
			check, err = loadKnownHosts(files[1:])
		}
	}
	return check, files[0], err
}

func (cfg Config) verifier(ctx context.Context, addr string) (ssh.HostKeyCallback, []string, error) {
	if cfg.HostKeyCallback != nil {
		return cfg.HostKeyCallback, cfg.HostKeyAlgorithms, nil
	}
	check, path, err := cfg.knownHosts(cfg.TrustUnknownHost != nil)
	if err != nil {
		return nil, nil, fmt.Errorf("load known_hosts (add a verified host key before connecting): %w", err)
	}
	algorithms := cfg.HostKeyAlgorithms
	if len(algorithms) == 0 {
		algorithms, err = knownHostAlgorithms(strings.ToLower(addr), check)
		if err != nil {
			return nil, nil, fmt.Errorf("inspect known_hosts: %w", err)
		}
	}
	return func(addr string, remote net.Addr, key ssh.PublicKey) error {
		addr = strings.ToLower(addr)
		err := check(addr, remote, key)
		if _, cert := key.(*ssh.Certificate); cert {
			return err
		}
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) {
			return err
		}
		if len(mismatch.Want) == 0 {
			if cfg.TrustUnknownHost != nil {
				approve, err := cfg.TrustUnknownHost(addr, remote, key)
				if err != nil {
					return err
				}
				if !approve {
					return errors.New("host key declined")
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := saveHostKey(path, addr, key); err != nil {
					return fmt.Errorf("save known_hosts: %w", err)
				}
				// Never prompt again on a rekey.
				check = ssh.FixedHostKey(key)
				return nil
			}
			return fmt.Errorf("unknown host key for %s: verify %s independently before adding it to %s: %w", addr, ssh.FingerprintSHA256(key), path, err)
		}
		return hostKeyChanged(addr, key, mismatch)
	}, algorithms, nil
}

func hostKeyChanged(addr string, key ssh.PublicKey, mismatch *knownhosts.KeyError) error {
	old := mismatch.Want[0]
	return fmt.Errorf("host key changed for %s: verify %s independently before updating %s:%d: %w", addr, ssh.FingerprintSHA256(key), old.Filename, old.Line, mismatch)
}

// SaveVerifiedHostKey records an already verified key under a new address.
// Always consult known_hosts, even if the connection used a pinned key.
func (cfg Config) SaveVerifiedHostKey(host string, key ssh.PublicKey) error {
	check, path, err := cfg.knownHosts(true)
	if err != nil {
		return err
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
	err = check(addr, &net.TCPAddr{}, key)
	// Certificates must be trusted via their authority for this address.
	if _, cert := key.(*ssh.Certificate); cert {
		return err
	}
	var mismatch *knownhosts.KeyError
	if !errors.As(err, &mismatch) {
		return err
	}
	if len(mismatch.Want) != 0 {
		return hostKeyChanged(addr, key, mismatch)
	}
	return saveHostKey(path, addr, key)
}

func saveHostKey(path, addr string, key ssh.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, key) + "\n"
	if info.Size() > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
			return err
		}
		if last[0] != '\n' {
			line = "\n" + line
		}
	}
	_, err = f.WriteString(line)
	return err
}

// An empty encoding cannot match any real key. Asking knownhosts to check it
// yields the matching entries, including hashed names and wildcard patterns.
type keyProbe struct{}

func (keyProbe) Type() string    { return "" }
func (keyProbe) Marshal() []byte { return nil }
func (keyProbe) Verify([]byte, *ssh.Signature) error {
	return errors.New("host key probe cannot verify signatures")
}

func knownHostAlgorithms(addr string, check ssh.HostKeyCallback) ([]string, error) {
	err := check(addr, &net.TCPAddr{}, keyProbe{})
	var matches *knownhosts.KeyError
	if !errors.As(err, &matches) {
		return nil, err
	}
	// Match OpenSSH's raw key order for first contact. Matching CA entries
	// also appear in Want and need certificate negotiation below.
	if len(matches.Want) == 0 {
		return []string{
			ssh.KeyAlgoED25519,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
		}, nil
	}
	pinned := make(map[string]bool)
	var file string
	var authorities map[int]bool
	var hasCA bool
	for _, entry := range matches.Want {
		if file != entry.Filename {
			file = entry.Filename
			authorities, err = authorityLines(file)
			if err != nil {
				return nil, err
			}
		}
		if authorities[entry.Line] {
			// The authority can certify a host key of a different type.
			hasCA = true
		} else {
			for _, algo := range keyAlgorithms(entry.Key) {
				pinned[algo] = true
			}
		}
	}

	// Keep the remaining algorithms so a changed key reaches verification.
	var preferred, other []string
	for _, algo := range ssh.SupportedAlgorithms().HostKeys {
		if pinned[algo] || (hasCA && strings.Contains(algo, "-cert")) {
			preferred = append(preferred, algo)
		} else {
			other = append(other, algo)
		}
	}
	return append(preferred, other...), nil
}

// KnownKey identifies the file and line but omits the marker. Only use
// this second read for ordering. The original callback verifies the key.
func authorityLines(name string) (map[int]bool, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lines := make(map[int]bool)
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		if strings.HasPrefix(strings.TrimSpace(scanner.Text()), "@cert-authority") {
			lines[n] = true
		}
	}
	return lines, scanner.Err()
}

// Offer each source once. Only open the socket if the identity was absent
// or rejected, and keep it open for signing until the handshake finishes.
func authentication(ctx context.Context, cfg Config) (ssh.ClientAuthCallback, error) {
	identity, preferred, prompt := cfg.IdentityFile, cfg.PreferredPublicKey, cfg.PromptPassword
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
	} else if socket == "" && prompt == nil {
		return nil, errors.New("provide --identity or set SSH_AUTH_SOCK")
	}

	return func(state *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
		publicKey := slices.Contains(state.AllowedMethods, "publickey")
		if !publicKey && prompt == nil {
			return nil, errors.New("server does not allow SSH public key authentication")
		}
		if publicKey && key != nil {
			method := ssh.PublicKeys(key)
			key = nil
			return method, nil
		}
		var conn net.Conn
		if publicKey && socket != "" {
			var err error
			conn, err = (&net.Dialer{}).DialContext(ctx, "unix", socket)
			if err != nil && prompt == nil {
				return nil, fmt.Errorf("connect SSH_AUTH_SOCK: %w", err)
			}
		}
		if conn == nil {
			if prompt == nil {
				return nil, nil
			}
			ask := prompt
			prompt = nil // One attempt across both password mechanisms.
			if slices.Contains(state.AllowedMethods, "password") {
				return ssh.PasswordCallback(func() (string, error) { return ask("Password: ") }), nil
			}
			if slices.Contains(state.AllowedMethods, "keyboard-interactive") {
				return keyboardPassword(ask), nil
			}
			return nil, nil
		}
		socket = ""
		// Dial cancels this context on return, even on success.
		context.AfterFunc(ctx, func() { conn.Close() })
		return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			signers, err := agent.NewClient(conn).Signers()
			if err != nil || preferred == nil {
				return signers, err
			}
			want := preferred.Marshal()
			for i, signer := range signers {
				if bytes.Equal(signer.PublicKey().Marshal(), want) {
					copy(signers[1:], signers[:i])
					signers[0] = signer
					break
				}
			}
			return signers, nil
		}), nil
	}, nil
}

func keyboardPassword(ask func(string) (string, error)) ssh.AuthMethod {
	return ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
		if len(questions) == 0 {
			return []string{}, nil
		}
		if ask == nil || len(questions) != 1 || len(echo) != 1 || echo[0] || !strings.Contains(strings.ToLower(questions[0]), "password") {
			return nil, errors.New("unsupported SSH keyboard-interactive challenge")
		}
		password, err := ask("Password: ")
		ask = nil
		if err != nil {
			return nil, err
		}
		return []string{password}, nil
	})
}
