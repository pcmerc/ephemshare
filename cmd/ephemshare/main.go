// Command ephemshare is a one-time, end-to-end encrypted secret sharing
// server and command-line client.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/ephemshare/internal/auth"
	"github.com/pcmerc/ephemshare/internal/client"
	"github.com/pcmerc/ephemshare/internal/config"
	"github.com/pcmerc/ephemshare/internal/secure"
	"github.com/pcmerc/ephemshare/internal/server"
	"github.com/pcmerc/ephemshare/internal/store"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `ephemshare: one-time, end-to-end encrypted secret sharing

Server:
  ephemshare serve                         run the web server (configured by EPHEMSHARE_* variables)
  ephemshare user add [-admin] NAME        create an account and print its temporary password
  ephemshare user reset NAME               set a new temporary password and sign the user out
  ephemshare user disable|enable NAME      block or unblock an account
  ephemshare user list                     list accounts

Client (EPHEMSHARE_URL, EPHEMSHARE_TOKEN):
  ephemshare send [-ttl 24h] [-p] [FILE]   encrypt FILE (or stdin) and print a one-time link
  ephemshare get [-o FILE] LINK            fetch, decrypt and destroy a secret
  ephemshare receipt [-burn] RECEIPT_LINK  show the status of a sent secret, or burn it

  ephemshare healthcheck                   exit 0 if the local server is healthy (for containers)
  ephemshare version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "serve":
		err = serve(ctx)
	case "user":
		err = userCmd(ctx, args)
	case "send":
		err = sendCmd(ctx, args)
	case "get":
		err = getCmd(ctx, args)
	case "receipt":
		err = receiptCmd(ctx, args)
	case "healthcheck":
		err = healthcheck(ctx)
	case "version", "--version", "-v":
		fmt.Println("ephemshare", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ephemshare:", err)
		os.Exit(1)
	}
}

func newLogger(cfg *config.Config) *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func openStore(ctx context.Context, cfg *config.Config) (store.Store, error) {
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return store.Open(octx, cfg.DBDriver, cfg.DBDSN, cfg.ReceiptRetention)
}

func serve(ctx context.Context) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	log := newLogger(cfg)
	st, err := openStore(ctx, cfg)
	if err != nil {
		return fmt.Errorf("open %s database: %w", cfg.DBDriver, err)
	}
	defer st.Close()
	if cfg.DBDriver == "memory" {
		log.Warn("using the in-memory store: secrets and accounts are lost on restart")
	}
	if !cfg.CookieSecure {
		log.Warn("EPHEMSHARE_INSECURE_COOKIES is set: only use this for local development over plain HTTP")
	}
	srv, err := server.New(cfg, st, log)
	if err != nil {
		return err
	}
	pw, err := srv.Bootstrap(ctx, cfg.BootstrapAdmin)
	if err != nil {
		return fmt.Errorf("bootstrap admin: %w", err)
	}
	if pw != "" {
		// Printed once, outside structured logs; the password must be
		// changed at first sign-in.
		fmt.Fprintf(os.Stderr, "\n  Created administrator %q with temporary password: %s\n  You must change it when you first sign in.\n\n", cfg.BootstrapAdmin, pw)
	}
	go srv.Purge(ctx)
	return srv.ListenAndServe(ctx)
}

func userCmd(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: ephemshare user add|reset|disable|enable|list ...")
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	if cfg.DBDriver == "memory" {
		return errors.New("the memory store is private to the server process: use EPHEMSHARE_BOOTSTRAP_ADMIN and the web UI")
	}
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	admin := fs.Bool("admin", false, "create an administrator")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if sub == "list" {
		users, err := st.ListUsers(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "USERNAME\tROLE\tSTATUS\tCREATED")
		for _, u := range users {
			status := "active"
			if u.Disabled {
				status = "disabled"
			} else if u.MustChangePassword {
				status = "password change pending"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Username, u.Role, status, u.CreatedAt.Format(time.RFC3339))
		}
		return tw.Flush()
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: ephemshare user %s NAME", sub)
	}
	name := strings.ToLower(fs.Arg(0))

	switch sub {
	case "add":
		pw := auth.RandomPassword()
		hash, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		role := store.RoleUser
		if *admin {
			role = store.RoleAdmin
		}
		u := &store.User{ID: secure.ID(), Username: name, PasswordHash: hash, Role: role, MustChangePassword: true, CreatedAt: time.Now().UTC()}
		if err := validUsername(name); err != nil {
			return err
		}
		if err := st.CreateUser(ctx, u); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return fmt.Errorf("user %q already exists", name)
			}
			return err
		}
		fmt.Printf("Created %s %q. Temporary password (change at first sign-in):\n%s\n", role, name, pw)
		return nil
	case "reset", "disable", "enable":
		u, err := st.UserByName(ctx, name)
		if err != nil {
			return fmt.Errorf("user %q: %w", name, err)
		}
		var pw string
		switch sub {
		case "reset":
			pw = auth.RandomPassword()
			if u.PasswordHash, err = auth.HashPassword(pw); err != nil {
				return err
			}
			u.MustChangePassword = true
		case "disable":
			u.Disabled = true
		case "enable":
			u.Disabled = false
		}
		if err := st.UpdateUser(ctx, u); err != nil {
			return err
		}
		if sub != "enable" {
			if err := st.DeleteUserSessions(ctx, u.ID); err != nil {
				return err
			}
		}
		if pw != "" {
			fmt.Printf("New temporary password for %q (change at first sign-in):\n%s\n", name, pw)
		} else {
			fmt.Printf("User %q %sd.\n", name, sub)
		}
		return nil
	default:
		return fmt.Errorf("unknown user command %q", sub)
	}
}

func validUsername(name string) error {
	if len(name) < 2 || len(name) > 63 {
		return errors.New("usernames are 2-63 characters")
	}
	for i, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (i > 0 && (r == '.' || r == '_' || r == '-'))
		if !ok {
			return errors.New("usernames use lower-case letters, digits, dot, dash or underscore, and start with a letter or digit")
		}
	}
	return nil
}

func newClient(insecureHTTP bool) *client.Client {
	return &client.Client{
		Base:      os.Getenv("EPHEMSHARE_URL"),
		Token:     os.Getenv("EPHEMSHARE_TOKEN"),
		AllowHTTP: insecureHTTP,
	}
}

// readPassphrase prompts on the terminal without echo, or reads the first
// line of a file. Passphrases are never accepted as command-line arguments
// because those are visible to other local users.
func readPassphrase(file, prompt string, confirm bool) (string, error) {
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return "", err
		}
		defer f.Close()
		line, err := bufio.NewReader(io.LimitReader(f, 1024)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("no terminal for the passphrase prompt; use -passphrase-file")
	}
	defer tty.Close()
	read := func(p string) (string, error) {
		fmt.Fprint(tty, p)
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		return string(b), err
	}
	p, err := read(prompt)
	if err != nil {
		return "", err
	}
	if confirm {
		again, err := read("Repeat passphrase: ")
		if err != nil {
			return "", err
		}
		if again != p {
			return "", errors.New("passphrases do not match")
		}
	}
	return p, nil
}

func sendCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	ttlFlag := fs.String("ttl", "", "lifetime, e.g. 1h or 7d (default: the server's default)")
	ask := fs.Bool("p", false, "protect the secret with a passphrase (prompted)")
	passFile := fs.String("passphrase-file", "", "read the passphrase from the first line of this file")
	insecure := fs.Bool("insecure-http", false, "allow plain HTTP to a non-localhost server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := newClient(*insecure)
	if c.Base == "" {
		return errors.New("set EPHEMSHARE_URL to your server, e.g. https://secrets.example.com")
	}
	var ttl time.Duration
	if *ttlFlag != "" {
		d, err := config.ParseDuration(*ttlFlag)
		if err != nil {
			return err
		}
		ttl = d
	}
	var in io.Reader = os.Stdin
	if fs.NArg() > 1 {
		return errors.New("usage: ephemshare send [flags] [FILE]")
	}
	if fs.NArg() == 1 && fs.Arg(0) != "-" {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	} else if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "Type the secret, then press Ctrl-D:")
	}
	data, err := io.ReadAll(io.LimitReader(in, 1<<20+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return errors.New("secret is larger than 1 MiB")
	}
	if len(data) == 0 {
		return errors.New("nothing to send")
	}
	var pass string
	if *ask || *passFile != "" {
		if pass, err = readPassphrase(*passFile, "Passphrase: ", true); err != nil {
			return err
		}
		if pass == "" {
			return errors.New("empty passphrase")
		}
	}
	sent, err := c.Send(ctx, data, pass, ttl)
	if err != nil {
		return err
	}
	fmt.Println(sent.Link)
	fmt.Fprintf(os.Stderr, "Expires: %s\nReceipt (keep private): %s\n", sent.ExpiresAt.Local().Format(time.RFC1123), sent.Receipt)
	return nil
}

func getCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	out := fs.String("o", "", "write the secret to this file (mode 0600) instead of stdout")
	passFile := fs.String("passphrase-file", "", "read the passphrase from the first line of this file")
	insecure := fs.Bool("insecure-http", false, "allow plain HTTP to a non-localhost server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: ephemshare get [flags] LINK")
	}
	link := fs.Arg(0)
	need, err := client.NeedsPassphrase(link)
	if err != nil {
		return err
	}
	var pass string
	if need {
		if pass, err = readPassphrase(*passFile, "Passphrase: ", false); err != nil {
			return err
		}
	}
	data, err := newClient(*insecure).Get(ctx, link, pass)
	var apiErr *client.APIError
	if errors.As(err, &apiErr) && apiErr.Remaining != nil {
		return fmt.Errorf("%s (%d attempts left)", apiErr.Message, *apiErr.Remaining)
	}
	if err != nil {
		return err
	}
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return err
		}
		return f.Close()
	}
	_, err = os.Stdout.Write(data)
	return err
}

func receiptCmd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("receipt", flag.ContinueOnError)
	burn := fs.Bool("burn", false, "destroy the secret if it has not been viewed")
	insecure := fs.Bool("insecure-http", false, "allow plain HTTP to a non-localhost server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: ephemshare receipt [-burn] RECEIPT_LINK")
	}
	c := newClient(*insecure)
	if *burn {
		if err := c.Burn(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Println("Burned.")
		return nil
	}
	r, err := c.ReceiptStatus(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	t := func(p *time.Time) string {
		if p == nil {
			return "-"
		}
		return p.Local().Format(time.RFC1123)
	}
	fmt.Printf("Status:   %s\nCreated:  %s\nExpires:  %s\nViewed:   %s\nBurned:   %s\nPassphrase: %v (failed attempts: %d)\n",
		r.Status, r.CreatedAt.Local().Format(time.RFC1123), r.ExpiresAt.Local().Format(time.RFC1123),
		t(r.ViewedAt), t(r.BurnedAt), r.Passphrase, r.FailedAttempts)
	return nil
}

// healthcheck probes the local server's /healthz endpoint. It is meant for
// container health checks, where no curl is available.
func healthcheck(ctx context.Context) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return err
	}
	scheme := "http"
	if cfg.TLSCert != "" {
		scheme = "https"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://127.0.0.1:"+port+"/healthz", nil)
	if err != nil {
		return err
	}
	c := &http.Client{}
	if scheme == "https" {
		// The certificate is for the public name, not 127.0.0.1; this only
		// checks liveness and sends nothing sensitive.
		c.Transport = &http.Transport{TLSClientConfig: insecureLocalTLS()}
	}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: HTTP %d", res.StatusCode)
	}
	return nil
}

func insecureLocalTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // loopback liveness probe only
}
