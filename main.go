// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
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
	"sort"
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
	serialFlag := flag.Uint("serial", 0, "only use the YubiKey with this serial number (default: the agent uses all connected YubiKeys, -setup and -list the first one)")
	algFlag := flag.String("algorithm", "ecdsa-p256", "setup: key algorithm: ed25519 (firmware 5.7+), ecdsa-p256, ecdsa-p384, rsa2048, rsa3072, rsa4096, mldsa44-ed25519 (hybrid post-quantum, firmware 5.7+), mldsa87-p384 (hybrid post-quantum)")
	pinPolicyFlag := flag.String("pin-policy", "once", "setup: when the PIN is required: never, once (per session), always (every signature)")
	touchPolicyFlag := flag.String("touch-policy", "always", "setup: when a touch is required: never, always, cached (valid for 15 seconds)")
	slotFlag := flag.String("slot", "", "setup: PIV slot to generate the key in: 9a, 9c, 9d, 9e, or retired slots 82-95 (default: 9a if free, else the first free retired slot; hybrid keys always default to the first free retired slot)")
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
			if k.seedErr != nil {
				// The key can't sign, so it mustn't be put in
				// authorized_keys files.
				fmt.Printf("# WARNING: unusable, the agent won't offer it: %v\n", k.seedErr)
				continue
			}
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
	mu sync.Mutex

	// devices holds the open YubiKeys, keyed by smart card reader name.
	devices map[string]*device
	// unused holds the readers whose YubiKey has no keys to offer. They are
	// not kept open, so other applications can use them, and not probed
	// again until they are unplugged, or until SIGHUP or ssh-add -D.
	unused map[string]bool
	// keyCache holds each YubiKey's keys, by device ID, across releases.
	// Listing them in full takes several commands per slot (more on old
	// firmware), and it would otherwise happen on every reconnection.
	keyCache map[string]cachedKeys
	// unusableLogged records the unusable keys, by device ID and slot,
	// already reported, as clients call List on every connection.
	unusableLogged map[string]bool

	// releaseAfter is how long the YubiKeys may sit idle before the agent
	// drops its transactions, letting gpg-agent, ykman and others use them.
	releaseAfter time.Duration
	releaseTimer *time.Timer

	// PINs are cached in memory, by device ID, so that reconnecting after
	// a release does not prompt the user again. They are cleared on
	// ssh-add -D, a failed operation, or after pinCacheTTL (if non-zero).
	pins        map[string]cachedPIN
	pinCacheTTL time.Duration

	// pinRejected records YubiKeys whose last PIN was rejected, so the next
	// prompt says so. That also stops pinentry from answering from its
	// external cache, which may hold the same wrong PIN.
	pinRejected map[string]bool

	// touchNotification is armed by Sign to show a notification if waiting for
	// more than a few seconds for the touch operation. It is paused and reset
	// by promptPIN so it won't fire while waiting for the PIN.
	touchNotification *time.Timer
}

type cachedKeys struct {
	// objects are the slot objects the keys were listed from.
	objects [][]byte
	keys    []slotKey
}

type cachedPIN struct {
	pin      string
	cachedAt time.Time
}

// device is an open YubiKey.
type device struct {
	yk *piv.YubiKey
	// serial is cached because requesting it on older firmwares requires
	// switching application, which drops the PIN cache.
	serial uint32
	// id identifies the YubiKey for the key cache: its serial or, if that
	// can't be read, its reader name.
	id string
	// noPINCache is set when the serial can't be read. The reader name
	// doesn't identify the YubiKey: another one plugged into the same port
	// would be sent this one's PIN.
	noPINCache bool
	// keys is cached until the device is closed.
	keys []slotKey
}

// deviceKey is a key together with the YubiKey holding it.
type deviceKey struct {
	dev *device
	slotKey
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

// ensureYKs connects to every attached YubiKey (or only the one matching
// -serial), dropping any that went away. Must be called with a.mu held.
func (a *Agent) ensureYKs() (err error) {
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	// Callers only schedule the release on success. On failure, YubiKeys
	// still open from earlier must not be held forever.
	defer func() {
		if err != nil {
			a.scheduleRelease()
		}
	}()
	if a.devices == nil {
		a.devices = make(map[string]*device)
	}
	for card, d := range a.devices {
		if !healthy(d.yk) {
			log.Printf("Lost YubiKey #%d, will reconnect...", d.serial)
			d.yk.Close()
			delete(a.devices, card)
		}
	}
	cards, err := piv.Cards()
	if err != nil {
		return err
	}
	present := make(map[string]bool)
	for _, card := range cards {
		present[card] = true
	}
	for card := range a.unused {
		if !present[card] {
			delete(a.unused, card)
		}
	}
	for _, card := range cards {
		if _, ok := a.devices[card]; ok || a.unused[card] {
			continue
		}
		// Readers that aren't YubiKeys (e.g. internal smart card readers)
		// fail to open and are skipped.
		yk, err := piv.Open(card)
		if isSharingViolation(err) {
			log.Printf("%s is in use by another application, skipping it", card)
			continue
		} else if err != nil {
			continue
		}
		serial, serr := yk.Serial()
		if selectedSerial != 0 && serial != selectedSerial {
			yk.Close()
			continue
		}
		d := &device{yk: yk, serial: serial, id: fmt.Sprintf("#%d", serial)}
		if serr != nil {
			d.id = card
			d.noPINCache = true
		}
		keys, err := a.listKeys(d)
		if err == nil && len(keys) == 0 {
			// Holding it would only lock out other applications.
			log.Printf("YubiKey #%d has no SSH keys, not using it", serial)
			yk.Close()
			if a.unused == nil {
				a.unused = make(map[string]bool)
			}
			a.unused[card] = true
			continue
		} else if err == nil {
			d.keys = keys
		}
		log.Printf("Connected to YubiKey #%d", serial)
		a.devices[card] = d
	}
	if len(a.devices) == 0 && len(a.unused) == 0 {
		if selectedSerial != 0 {
			return fmt.Errorf("no YubiKey with serial %d detected", selectedSerial)
		}
		return errors.New("no YubiKey detected")
	}
	return nil
}

// scheduleRelease arranges for the YubiKey transactions to be dropped once
// they have been idle for releaseAfter. Must be called with a.mu held.
func (a *Agent) scheduleRelease() {
	if len(a.devices) == 0 || a.releaseAfter <= 0 {
		return
	}
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	a.releaseTimer = time.AfterFunc(a.releaseAfter, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.releaseAll()
	})
}

// release closes one YubiKey, keeping its cached PIN. Must be called with
// a.mu held.
func (a *Agent) release(d *device) error {
	for card, dd := range a.devices {
		if dd == d {
			delete(a.devices, card)
		}
	}
	return d.yk.Close()
}

// releaseAll closes every YubiKey, keeping the cached PINs. Must be called
// with a.mu held.
func (a *Agent) releaseAll() error {
	var firstErr error
	for _, d := range a.devices {
		if err := a.release(d); err != nil {
			log.Printf("Failed to release YubiKey #%d: %v", d.serial, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// Release closes every YubiKey right away and forgets the key lists, so
// that unused readers are probed again, but unlike Close keeps the cached
// PINs, so other applications can use the YubiKeys without the next
// signature asking for the PIN again. It is triggered by SIGHUP.
func (a *Agent) Release() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	a.unused = nil
	a.keyCache = nil
	return a.releaseAll()
}

func (a *Agent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	log.Println("Dropping YubiKey transactions and cached PINs...")
	if a.releaseTimer != nil {
		a.releaseTimer.Stop()
	}
	a.pins = nil
	a.unused = nil
	a.keyCache = nil
	a.unusableLogged = nil
	return a.releaseAll()
}

// getPIN returns the cached PIN for d, prompting if there is none.
func (a *Agent) getPIN(d *device) (string, error) {
	if d.noPINCache {
		return a.promptPIN(d)
	}
	if c, ok := a.pins[d.id]; ok {
		if a.pinCacheTTL <= 0 || time.Since(c.cachedAt) < a.pinCacheTTL {
			return c.pin, nil
		}
		delete(a.pins, d.id)
	}
	pin, err := a.promptPIN(d)
	if err != nil {
		return "", err
	}
	if a.pins == nil {
		a.pins = make(map[string]cachedPIN)
	}
	a.pins[d.id] = cachedPIN{pin, time.Now()}
	return pin, nil
}

// promptPIN asks the user for d's PIN without consulting or filling the cache.
func (a *Agent) promptPIN(d *device) (string, error) {
	if a.touchNotification != nil && a.touchNotification.Stop() {
		defer a.touchNotification.Reset(5 * time.Second)
	}
	r, _ := d.yk.Retries()
	problem := ""
	if a.pinRejected[d.id] {
		problem = "The YubiKey rejected the PIN. Enter the current PIN."
		delete(a.pinRejected, d.id)
	}
	// A cap guards against a prompt that keeps returning the same bad
	// answer without asking (e.g. a cached one).
	for attempt := 0; ; attempt++ {
		if attempt == 5 {
			return "", fmt.Errorf("no valid PIN entered: %s", problem)
		}
		pin, err := getPIN(d.serial, r, problem)
		if err != nil {
			return "", err
		}
		// Check the PIN before sending it, so a typo doesn't cost one of the
		// few retries.
		if problem = checkPIN(pin, d.serial); problem == "" {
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
	if err := a.ensureYKs(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	defer a.scheduleRelease()

	var out []*agent.Key
	for _, k := range a.allKeys() {
		if k.seedErr != nil {
			if id := k.dev.id + "/" + k.slot.String(); !a.unusableLogged[id] {
				log.Printf("Not offering the hybrid key in slot %s of YubiKey #%d: %v", k.slot, k.dev.serial, k.seedErr)
				if a.unusableLogged == nil {
					a.unusableLogged = make(map[string]bool)
				}
				a.unusableLogged[id] = true
			}
			continue
		}
		out = append(out, &agent.Key{
			Format:  k.pub.Type(),
			Blob:    k.pub.Marshal(),
			Comment: k.comment,
		})
	}
	return out, nil
}

// listKeys lists d's keys, reusing the cached list if the slots hold the
// same objects and keys as when it was made. Checking that is one command
// per slot, plus two per occupied slot. Must be called with a.mu held.
func (a *Agent) listKeys(d *device) ([]slotKey, error) {
	objects, oerr := readSlotObjects(d.yk)
	if c, ok := a.keyCache[d.id]; ok && oerr == nil && equalObjects(c.objects, objects) {
		return c.keys, nil
	}
	keys, err := listSlotKeys(d.yk, d.serial)
	if err != nil {
		return nil, err
	}
	if oerr == nil {
		if a.keyCache == nil {
			a.keyCache = make(map[string]cachedKeys)
		}
		a.keyCache[d.id] = cachedKeys{objects, keys}
	}
	return keys, nil
}

// readSlotObjects returns what listSlotKeys depends on: every slot's
// certificate object and, for the occupied ones, the piv-data object and
// the public key the YubiKey reports (firmware 5.3+). The key catches a key
// regenerated without changing its certificate, which listSlotKeys would
// refuse to offer.
func readSlotObjects(yk *piv.YubiKey) ([][]byte, error) {
	read := func(id uint32) ([]byte, error) {
		b, err := yk.ReadObject(id)
		if errors.Is(err, piv.ErrNotFound) {
			return nil, nil
		}
		return b, err
	}
	var objects [][]byte
	for _, slot := range allSlots {
		cert, err := read(slot.Object)
		if err != nil {
			return nil, err
		}
		objects = append(objects, cert)
		if cert == nil {
			continue
		}
		data, err := read(slotDataObject(slot))
		if err != nil {
			return nil, err
		}
		var pub []byte
		if ki, err := yk.KeyInfo(slot); err == nil && ki.PublicKey != nil {
			pub, _ = x509.MarshalPKIXPublicKey(ki.PublicKey)
		}
		objects = append(objects, data, pub)
	}
	return objects, nil
}

func equalObjects(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// allKeys returns the keys on every connected YubiKey, ordered by serial.
// A YubiKey that fails to list is logged and skipped. Must be called with
// a.mu held.
func (a *Agent) allKeys() []deviceKey {
	devs := make([]*device, 0, len(a.devices))
	for _, d := range a.devices {
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].serial < devs[j].serial })
	var out []deviceKey
	for _, d := range devs {
		if d.keys == nil {
			keys, err := a.listKeys(d)
			if err != nil {
				log.Printf("Failed to list keys on YubiKey #%d: %v", d.serial, err)
				continue
			}
			d.keys = keys
		}
		for _, k := range d.keys {
			out = append(out, deviceKey{d, k})
		}
	}
	return out
}

func (a *Agent) Signers() ([]ssh.Signer, error) {
	keys, err := a.List()
	if err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, k := range keys {
		signers = append(signers, &agentSigner{a, k})
	}
	return signers, nil
}

// agentSigner signs through the Agent, so each signature takes the lock and
// finds the key on the YubiKeys as connected at that time, rather than
// using a connection that may since have been released.
type agentSigner struct {
	a   *Agent
	pub ssh.PublicKey
}

func (s *agentSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *agentSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.a.SignWithFlags(s.pub, data, 0)
}

func (s *agentSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	var flags agent.SignatureFlags
	switch algorithm {
	case ssh.KeyAlgoRSASHA256:
		flags = agent.SignatureFlagRsaSha256
	case ssh.KeyAlgoRSASHA512:
		flags = agent.SignatureFlagRsaSha512
	case "", s.pub.Type():
	default:
		return nil, fmt.Errorf("unsupported signature algorithm %q for %s", algorithm, s.pub.Type())
	}
	return s.a.SignWithFlags(s.pub, data, flags)
}

// keyAuth returns how to provide the PIN for k. With PIN policy "always" the
// user asked to type the PIN for every signature, so it's not served from
// the cache, and neither is it when the policy is unknown. A known policy
// is also passed on so piv-go doesn't need to look it up again.
func (a *Agent) keyAuth(k deviceKey) piv.KeyAuth {
	d := k.dev
	auth := piv.KeyAuth{
		PINPrompt: func() (string, error) { return a.getPIN(d) },
		PINPolicy: k.pinPolicy,
	}
	if k.pinPolicy == piv.PINPolicyAlways || k.pinPolicy == 0 {
		auth.PINPrompt = func() (string, error) { return a.promptPIN(d) }
	}
	return auth
}

func (a *Agent) signer(k deviceKey) (ssh.Signer, error) {
	d := k.dev
	auth := a.keyAuth(k)
	priv, err := d.yk.PrivateKey(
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
	if err := a.ensureYKs(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	defer a.scheduleRelease()

	for _, k := range a.allKeys() {
		if !bytes.Equal(k.pub.Marshal(), key.Marshal()) {
			continue
		}
		if k.seedErr != nil {
			return nil, fmt.Errorf("hybrid key unusable: %w", k.seedErr)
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
			// A slow operation on a key that never needs a touch isn't
			// waiting for one.
			if k.touchPolicy != piv.TouchPolicyNever {
				dismiss := showNotification(fmt.Sprintf("Waiting for YubiKey #%d touch...", k.dev.serial))
				<-ctx.Done()
				dismiss()
			}
		}()

		var sig *ssh.Signature
		var err error
		if k.hybrid != nil {
			sig, err = a.signHybridKey(k, data)
		} else {
			sig, err = a.signClassic(k, key, data, flags)
		}
		if err != nil {
			// Reset the connection, so the next attempt starts clean. Only
			// forget the cached PIN if the YubiKey rejected it (e.g. it was
			// changed with ykman), so the next attempt prompts instead of
			// burning retries: a cancelled dialog, a missing post-quantum
			// seed or a timeout say nothing about the PIN.
			var authErr piv.AuthErr
			if errors.As(err, &authErr) {
				log.Printf("YubiKey #%d rejected the PIN (%d tries remaining), forgetting it", k.dev.serial, authErr.Retries)
				delete(a.pins, k.dev.id)
				if a.pinRejected == nil {
					a.pinRejected = make(map[string]bool)
				}
				a.pinRejected[k.dev.id] = true
			}
			a.release(k.dev)
		}
		return sig, err
	}
	return nil, fmt.Errorf("no private keys match the requested public key")
}

func (a *Agent) signClassic(k deviceKey, key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	s, err := a.signer(k)
	if err != nil {
		return nil, err
	}
	alg := key.Type()
	switch {
	case alg == ssh.KeyAlgoRSA && flags&agent.SignatureFlagRsaSha256 != 0:
		alg = ssh.SigAlgoRSASHA2256
	case alg == ssh.KeyAlgoRSA && flags&agent.SignatureFlagRsaSha512 != 0:
		alg = ssh.SigAlgoRSASHA2512
	}
	return s.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, alg)
}

// signHybridKey produces a composite post-quantum signature: the traditional
// half on the YubiKey (with the usual PIN and touch), then the ML-DSA half
// with the seed read from the slot's piv-data object.
func (a *Agent) signHybridKey(k deviceKey, data []byte) (*ssh.Signature, error) {
	d := k.dev
	auth := a.keyAuth(k)
	priv, err := d.yk.PrivateKey(k.slot, k.hybrid.trad, auth)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare private key: %w", err)
	}
	trad, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unexpected private key type %T", priv)
	}
	loadSeed := func() (*mldsa.PrivateKey, error) {
		// Unsealing reads the PIN-protected Iris object, so it comes after
		// the traditional signature, which verified the PIN if needed.
		sk, err := loadHybridKey(d.yk, k.slot, k.hybrid, k.pinPolicy)
		if errors.Is(err, piv.ErrSecurityStatus) {
			// The PIN wasn't verified on this connection (e.g. the PIN
			// policy is unknown).
			pin, perr := auth.PINPrompt()
			if perr != nil {
				return nil, perr
			}
			if verr := d.yk.VerifyPIN(pin); verr != nil {
				return nil, verr
			}
			sk, err = loadHybridKey(d.yk, k.slot, k.hybrid, k.pinPolicy)
		}
		if err != nil {
			return nil, fmt.Errorf("loading the post-quantum private key: %w", err)
		}
		return sk, nil
	}
	return signHybrid(k.hybrid, trad, loadSeed, data)
}

// terminalNotifier returns the path of terminal-notifier, if installed.
// Unlike osascript, it can remove the notifications it shows. launchd
// agents get a minimal PATH, so Homebrew's prefixes are also tried.
func terminalNotifier() string {
	if p, err := exec.LookPath("terminal-notifier"); err == nil {
		return p
	}
	for _, p := range []string{"/opt/homebrew/bin/terminal-notifier", "/usr/local/bin/terminal-notifier"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// notificationExpiry bounds how long a notification stays up where it can't
// be removed, so desktops that keep them (like GNOME) don't pile them up.
const notificationExpiry = 15 * time.Second

// showNotification shows message and returns a function that removes it,
// where possible, once it's no longer relevant.
func showNotification(message string) (dismiss func()) {
	switch runtime.GOOS {
	case "darwin":
		if tn := terminalNotifier(); tn != "" {
			const group = "yubikey-agent-touch"
			if exec.Command(tn, "-title", "yubikey-agent", "-message", message, "-group", group).Run() == nil {
				return func() { exec.Command(tn, "-remove", group).Run() }
			}
		}
		message = strings.ReplaceAll(message, `\`, `\\`)
		message = strings.ReplaceAll(message, `"`, `\"`)
		appleScript := `display notification "%s" with title "yubikey-agent"`
		exec.Command("osascript", "-e", fmt.Sprintf(appleScript, message)).Run()
	case "linux":
		expire := fmt.Sprintf("--expire-time=%d", notificationExpiry.Milliseconds())
		// With --wait, notify-send stays running while the notification is
		// up, and closes it when interrupted.
		cmd := exec.Command("notify-send", "-i", "dialog-password", expire, "--wait", "yubikey-agent", message)
		if cmd.Start() != nil {
			return func() {}
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				// Likely a libnotify too old for --wait: show it plainly.
				exec.Command("notify-send", "-i", "dialog-password", expire, "yubikey-agent", message).Run()
			}
			return func() {}
		case <-time.After(500 * time.Millisecond):
		}
		return func() {
			cmd.Process.Signal(os.Interrupt)
			select {
			case <-done:
			case <-time.After(time.Second):
				cmd.Process.Kill()
				<-done
			}
		}
	}
	return func() {}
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
