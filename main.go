// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/terminal"
	"golang.org/x/term"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of yubikey-agent:\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tGenerate a new SSH key on the attached YubiKey.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tOptions: -algorithm, -pin-policy, -touch-policy, -slot, -name, -force.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -list\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tPrint the SSH public keys stored on the attached YubiKey.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -l PATH\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\tRun the agent, listening on the UNIX socket at PATH.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "All flags:\n")
		flag.PrintDefaults()
	}

	socketPath := flag.String("l", "", "agent: path of the UNIX socket to listen on")
	resetFlag := flag.Bool("really-delete-all-piv-keys", false, "setup: reset the PIV applet")
	setupFlag := flag.Bool("setup", false, "setup: configure a new YubiKey")
	releaseAfter := flag.Duration("release-after", 5*time.Second, "agent: release the YubiKey after it has been idle this long, so other applications can use it (0 holds it until SIGHUP)")
	pinCacheTTL := flag.Duration("pin-cache", 0, "agent: forget the cached PIN after this long (0 keeps it until ssh-add -D)")
	listFlag := flag.Bool("list", false, "print the SSH public keys stored on the YubiKey")
	serialFlag := flag.Uint("serial", 0, "use the YubiKey with this serial number (default: the first one found)")
	algFlag := flag.String("algorithm", "ecdsa-p256", "setup: key algorithm: ed25519 (firmware 5.7+), ecdsa-p256, ecdsa-p384, rsa2048, rsa3072, rsa4096")
	pinPolicyFlag := flag.String("pin-policy", "once", "setup: when the PIN is required: never, once (per session), always (every signature)")
	touchPolicyFlag := flag.String("touch-policy", "always", "setup: when a touch is required: never, always, cached (valid for 15 seconds)")
	slotFlag := flag.String("slot", "", "setup: PIV slot to generate the key in: 9a, 9c, 9d, 9e, or retired slots 82-95 (default: 9a if free, else the first free retired slot)")
	nameFlag := flag.String("name", "", "setup: a name for the key, shown as the SSH key comment")
	forceFlag := flag.Bool("force", false, "setup: overwrite an existing key in the slot")
	flag.Parse()

	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(1)
	}
	selectedSerial = uint32(*serialFlag)

	switch {
	case *setupFlag:
		log.SetFlags(0)
		opts, err := parseSetupOptions(*algFlag, *pinPolicyFlag, *touchPolicyFlag, *slotFlag, *nameFlag, *forceFlag)
		if err != nil {
			log.Fatalln(err)
		}
		// Run interactively when no key options were given on the command
		// line.
		interactive := term.IsTerminal(int(os.Stdin.Fd()))
		flag.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "algorithm", "pin-policy", "touch-policy", "slot", "name", "force":
				interactive = false
			}
		})
		yk := connectForSetup(interactive)
		if *resetFlag {
			runReset(yk)
		}
		if interactive {
			askSetupOptions(yk, opts)
		}
		runSetup(yk, opts)
		yk.Close()
	case *listFlag:
		log.SetFlags(0)
		runList()
	default:
		if *socketPath == "" {
			flag.Usage()
			os.Exit(1)
		}
		runAgent(*socketPath, *releaseAfter, *pinCacheTTL)
	}
}

// selectedSerial, if non-zero, restricts the agent to the YubiKey with that
// serial number.
var selectedSerial uint32

func runList() {
	found := false
	refs := waitForYubiKeys()
	for _, r := range refs {
		keys, err := listSlotKeys(r.yk, r.serial)
		r.yk.Close()
		if err != nil {
			log.Printf("Failed to list keys on YubiKey #%d: %v", r.serial, err)
			continue
		}
		for _, k := range keys {
			found = true
			// Details go in comment lines so the output still works as an
			// authorized_keys file.
			fmt.Printf("# %s\n", k.describe())
			fmt.Printf("%s %s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.pub))), k.comment)
		}
	}
	if !found {
		log.Fatalln("No SSH keys found. Run yubikey-agent -setup.")
	}
}
func runAgent(socketPath string, releaseAfter, pinCacheTTL time.Duration) {
	if terminal.IsTerminal(int(os.Stdin.Fd())) {
		log.Println("Warning: yubikey-agent is meant to run as a background daemon.")
		log.Println("Running multiple instances is likely to lead to conflicts.")
		log.Println("Consider using the launchd or systemd services.")
	}

	a := &Agent{releaseAfter: releaseAfter, pinCacheTTL: pinCacheTTL}

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	go func() {
		for range c {
			a.Release()
		}
	}()

	os.Remove(socketPath)
	if err := os.MkdirAll(filepath.Dir(socketPath), 0777); err != nil {
		log.Fatalln("Failed to create UNIX socket folder:", err)
	}
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatalln("Failed to listen on UNIX socket:", err)
	}

	for {
		c, err := l.Accept()
		if err != nil {
			type temporary interface {
				Temporary() bool
			}
			if err, ok := err.(temporary); ok && err.Temporary() {
				log.Println("Temporary Accept error, sleeping 1s:", err)
				time.Sleep(1 * time.Second)
				continue
			}
			log.Fatalln("Failed to accept connections:", err)
		}
		go a.serveConn(c)
	}
}

type Agent struct {
	mu     sync.Mutex
	yk     *piv.YubiKey
	serial uint32

	// releaseAfter is how long the YubiKey may sit idle before the agent drops
	// its transaction, letting gpg-agent, ykman and others use the key.
	releaseAfter time.Duration
	releaseTimer *time.Timer

	// The PIN is cached in memory so that reconnecting after a release does
	// not prompt the user again. It is cleared on ssh-add -D, a
	// failed operation, or after pinCacheTTL (if non-zero).
	pin         string
	pinCachedAt time.Time
	pinCacheTTL time.Duration

	// keys is the list of keys on the connected YubiKey, cached until the
	// connection is closed.
	keys []slotKey

	// pinRejected records that the last PIN was rejected, so the next
	// prompt says so. That also stops pinentry from answering from its
	// external cache, which may hold the same wrong PIN.
	pinRejected bool

	// touchNotification is armed by Sign to show a notification if waiting for
	// more than a few seconds for the touch operation. It is paused and reset
	// by getPIN so it won't fire while waiting for the PIN.
	touchNotification *time.Timer
}

var _ agent.ExtendedAgent = &Agent{}

func (a *Agent) serveConn(c net.Conn) {
	defer c.Close()
	if err := agent.ServeAgent(a, c); err != io.EOF {
		log.Println("Agent client connection ended with error:", err)
	}
}

func healthy(yk *piv.YubiKey) bool {
	// We can't use Serial because it locks the session on older firmwares, and
	// can't use Retries because it fails when the session is unlocked.
	_, err := yk.AttestationCertificate()
	return err == nil
}

func (a *Agent) ensureYK() error {
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	if a.yk == nil || !healthy(a.yk) {
		if a.yk != nil {
			log.Println("Reconnecting to the YubiKey...")
			a.yk.Close()
		} else {
			log.Println("Connecting to the YubiKey...")
		}
		yk, err := a.connectToYK()
		if err != nil {
			return err
		}
		a.yk = yk
		a.keys = nil
	}
	return nil
}

// scheduleRelease arranges for the YubiKey transaction to be dropped once the
// key has been idle for releaseAfter. Must be called with a.mu held.
func (a *Agent) scheduleRelease() {
	if a.yk == nil || a.releaseAfter <= 0 {
		return
	}
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	a.releaseTimer = time.AfterFunc(a.releaseAfter, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.releaseYK()
	})
}

// releaseYK closes the YubiKey handle, keeping the cached PIN. Must be called
// with a.mu held.
func (a *Agent) releaseYK() {
	if a.yk == nil {
		return
	}
	if err := a.yk.Close(); err != nil {
		log.Println("Failed to release YubiKey:", err)
	}
	a.yk = nil
	a.keys = nil
}

func (a *Agent) forgetPIN() {
	a.pin = ""
	a.pinCachedAt = time.Time{}
}

func (a *Agent) connectToYK() (*piv.YubiKey, error) {
	yk, err := openYK()
	if err != nil {
		return nil, err
	}
	// Cache the serial number locally because requesting it on older firmwares
	// requires switching application, which drops the PIN cache.
	a.serial, _ = yk.Serial()
	return yk, nil
}

func openYK() (yk *piv.YubiKey, err error) {
	cards, err := piv.Cards()
	if err != nil {
		return nil, err
	}
	if len(cards) == 0 {
		return nil, errors.New("no YubiKey detected")
	}
	// TODO: support multiple YubiKeys at once. For now, select the first one
	// that opens successfully (and matches -serial, if set), to skip any
	// internal unused smart card readers.
	for _, card := range cards {
		yk, err = piv.Open(card)
		if err != nil {
			continue
		}
		if selectedSerial == 0 {
			return yk, nil
		}
		if s, serr := yk.Serial(); serr == nil && s == selectedSerial {
			return yk, nil
		}
		yk.Close()
		yk, err = nil, fmt.Errorf("no YubiKey with serial %d detected", selectedSerial)
	}
	return
}

// Release closes the YubiKey right away but, unlike Close, keeps the cached
// PIN, so other applications can use the YubiKey without the next signature
// asking for the PIN again. It is triggered by SIGHUP.
func (a *Agent) Release() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	a.releaseYK()
	return nil
}

func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	log.Println("Dropping YubiKey transaction and cached PIN...")
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	a.forgetPIN()
	if a.yk != nil {
		err := a.yk.Close()
		a.yk = nil
		a.keys = nil
		return err
	}
	return nil
}

func (a *Agent) getPIN() (string, error) {
	if a.pin != "" {
		if a.pinCacheTTL <= 0 || time.Since(a.pinCachedAt) < a.pinCacheTTL {
			return a.pin, nil
		}
		a.forgetPIN()
	}
	pin, err := a.promptPIN()
	if err != nil {
		return "", err
	}
	a.pin, a.pinCachedAt = pin, time.Now()
	return pin, nil
}

// promptPIN asks the user for the PIN without consulting or filling the cache.
func (a *Agent) promptPIN() (string, error) {
	if a.touchNotification != nil && a.touchNotification.Stop() {
		defer a.touchNotification.Reset(5 * time.Second)
	}
	r, _ := a.yk.Retries()
	problem := ""
	if a.pinRejected {
		problem = "The YubiKey rejected the PIN. Enter the current PIN."
		a.pinRejected = false
	}
	// A cap guards against a prompt that keeps returning the same bad
	// answer without asking (e.g. a cached one).
	for attempt := 0; ; attempt++ {
		if attempt == 5 {
			return "", fmt.Errorf("no valid PIN entered: %s", problem)
		}
		pin, err := getPIN(a.serial, r, problem)
		if err != nil {
			return "", err
		}
		// Check the PIN before sending it, so a typo doesn't cost one of the
		// few retries.
		if problem = checkPIN(pin, a.serial); problem == "" {
			return pin, nil
		}
	}
}

// checkPIN returns why pin can't be a valid PIN, or "" if it may be.
func checkPIN(pin string, serial uint32) string {
	switch {
	case len(pin) >= 6 && len(pin) <= 8:
		return ""
	case len(pin) == 44 && strings.HasPrefix(pin, otpSerialPrefix(serial)):
		// The user touched the YubiKey too early, and it typed an OTP.
		return "That looks like a YubiKey OTP: the YubiKey was touched while entering the PIN. Enter the PIN, then touch the YubiKey when it blinks."
	case len(pin) < 6:
		return "The PIN is too short: it must be 6 to 8 bytes (letters other than A-Z count as several)."
	default:
		return "The PIN is too long: it must be 6 to 8 bytes (letters other than A-Z count as several)."
	}
}

// otpSerialPrefix returns how a Yubico OTP from the YubiKey with this serial
// starts: its public ID, which is the serial number in modhex padded to 12
// characters.
func otpSerialPrefix(serial uint32) string {
	const modhex = "cbdefghijklnrtuv"
	b := []byte("cccc")
	for i := 7; i >= 0; i-- {
		b = append(b, modhex[(serial>>(4*i))&0xf])
	}
	return string(b)
}

func (a *Agent) List() ([]*agent.Key, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	defer a.scheduleRelease()

	keys, err := a.slotKeys()
	if err != nil {
		return nil, err
	}
	var out []*agent.Key
	for _, k := range keys {
		out = append(out, &agent.Key{
			Format:  k.pub.Type(),
			Blob:    k.pub.Marshal(),
			Comment: k.comment,
		})
	}
	return out, nil
}

// slotKeys returns the keys on the YubiKey. Must be called with a.mu held
// and the YubiKey connected.
func (a *Agent) slotKeys() ([]slotKey, error) {
	if a.keys == nil {
		keys, err := listSlotKeys(a.yk, a.serial)
		if err != nil {
			return nil, err
		}
		a.keys = keys
	}
	return a.keys, nil
}

func (a *Agent) Signers() ([]ssh.Signer, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	defer a.scheduleRelease()

	keys, err := a.slotKeys()
	if err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, k := range keys {
		s, err := a.signer(k)
		if err != nil {
			return nil, err
		}
		signers = append(signers, s)
	}
	return signers, nil
}

func (a *Agent) signer(k slotKey) (ssh.Signer, error) {
	// With PIN policy "always" the user asked to type the PIN for every
	// signature, so don't serve it from the cache, nor when the policy is
	// unknown, as it may be "always". A known policy is also passed on so
	// piv-go doesn't need to look it up again.
	auth := piv.KeyAuth{PINPrompt: a.getPIN, PINPolicy: k.pinPolicy}
	if k.pinPolicy == piv.PINPolicyAlways || k.pinPolicy == 0 {
		auth.PINPrompt = a.promptPIN
	}
	priv, err := a.yk.PrivateKey(
		k.slot,
		k.pub.(ssh.CryptoPublicKey).CryptoPublicKey(),
		auth,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare private key: %w", err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare signer: %w", err)
	}
	return s, nil
}

func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	defer a.scheduleRelease()

	keys, err := a.slotKeys()
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if !bytes.Equal(k.pub.Marshal(), key.Marshal()) {
			continue
		}
		s, err := a.signer(k)
		if err != nil {
			return nil, err
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// The goroutine uses its own copy: the field may be replaced by the
		// next Sign before the goroutine reads it.
		t := time.NewTimer(5 * time.Second)
		a.touchNotification = t
		go func() {
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return
			}
			showNotification("Waiting for YubiKey touch...")
		}()

		alg := key.Type()
		switch {
		case alg == ssh.KeyAlgoRSA && flags&agent.SignatureFlagRsaSha256 != 0:
			alg = ssh.SigAlgoRSASHA2256
		case alg == ssh.KeyAlgoRSA && flags&agent.SignatureFlagRsaSha512 != 0:
			alg = ssh.SigAlgoRSASHA2512
		}
		sig, err := s.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, alg)
		if err != nil {
			// Reset the connection, so the next attempt starts clean. Only
			// forget the cached PIN if the YubiKey rejected it (e.g. it was
			// changed with ykman), so the next attempt prompts instead of
			// burning retries: a cancelled dialog or a timeout say nothing
			// about the PIN.
			var authErr piv.AuthErr
			if errors.As(err, &authErr) {
				log.Printf("YubiKey rejected the PIN (%d tries remaining), forgetting it", authErr.Retries)
				a.forgetPIN()
				a.pinRejected = true
			}
			a.releaseYK()
		}
		return sig, err
	}
	return nil, fmt.Errorf("no private keys match the requested public key")
}

func showNotification(message string) {
	switch runtime.GOOS {
	case "darwin":
		message = strings.ReplaceAll(message, `\`, `\\`)
		message = strings.ReplaceAll(message, `"`, `\"`)
		appleScript := `display notification "%s" with title "yubikey-agent"`
		exec.Command("osascript", "-e", fmt.Sprintf(appleScript, message)).Run()
	case "linux":
		exec.Command("notify-send", "-i", "dialog-password", "yubikey-agent", message).Run()
	}
}

func (a *Agent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

var ErrOperationUnsupported = errors.New("operation unsupported")

func (a *Agent) Add(key agent.AddedKey) error {
	return ErrOperationUnsupported
}
func (a *Agent) Remove(key ssh.PublicKey) error {
	return ErrOperationUnsupported
}
func (a *Agent) RemoveAll() error {
	return a.Close()
}
func (a *Agent) Lock(passphrase []byte) error {
	return ErrOperationUnsupported
}
func (a *Agent) Unlock(passphrase []byte) error {
	return ErrOperationUnsupported
}
