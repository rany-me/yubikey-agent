// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// Version can be set at link time to override debug.BuildInfo.Main.Version,
// which is "(devel)" when building from within the module. See
// golang.org/issue/29814 and golang.org/issue/29228.
var Version string

func init() {
	if Version != "" {
		return
	}
	if buildInfo, ok := debug.ReadBuildInfo(); ok {
		Version = buildInfo.Main.Version
		return
	}
	Version = "(unknown version)"
}

func runReset(yk *piv.YubiKey) {
	fmt.Print(`Do you want to reset the PIV applet? This will delete all PIV keys. Type "delete": `)
	var res string
	if _, err := fmt.Scanln(&res); err != nil {
		log.Fatalln("Failed to read response:", err)
	}
	if res != "delete" {
		log.Fatalln("Aborting...")
	}

	fmt.Println("Resetting YubiKey PIV applet...")
	if err := yk.Reset(); err != nil {
		log.Fatalln("Failed to reset YubiKey:", err)
	}
}

type setupOptions struct {
	alg         algorithmInfo
	algName     string
	pinPolicy   piv.PINPolicy
	touchPolicy piv.TouchPolicy
	slot        piv.Slot
	name        string
	force       bool
}

func parseSetupOptions(alg, pinPolicy, touchPolicy, slot, name string, force bool) (*setupOptions, error) {
	o := &setupOptions{algName: alg, name: name, force: force}
	var err error
	if o.alg, err = parseAlgorithm(alg); err != nil {
		return nil, err
	}
	if o.pinPolicy, err = parsePINPolicy(pinPolicy); err != nil {
		return nil, err
	}
	if o.touchPolicy, err = parseTouchPolicy(touchPolicy); err != nil {
		return nil, err
	}
	if slot == "" {
		if force {
			return nil, errors.New("-force requires an explicit -slot")
		}
	} else if o.slot, err = parseSlot(slot); err != nil {
		return nil, err
	}
	return o, nil
}

func runSetup(yk *piv.YubiKey, opts *setupOptions) {
	if v := yk.Version(); !versionAtLeast(v, opts.alg.minVersion) {
		log.Fatalf("Algorithm %s requires YubiKey firmware %d.%d or later, this one has %d.%d.%d.",
			opts.algName, opts.alg.minVersion.Major, opts.alg.minVersion.Minor, v.Major, v.Minor, v.Patch)
	}

	// A slot picked automatically was just found free; an explicit one is
	// checked here. Either way it's checked again after authenticating.
	if opts.slot == (piv.Slot{}) {
		opts.slot = firstFreeSlot(yk)
	} else if slotOccupied(yk, opts.slot) {
		if !opts.force {
			log.Printf("‼️  This YubiKey already has a key in slot %s", opts.slot)
			log.Println("")
			log.Println("Use -slot to pick another slot, or -force to overwrite it.")
			log.Println("If you want to wipe all PIV keys and start fresh,")
			log.Fatalln("use --really-delete-all-piv-keys ⚠️")
		}
	}

	key := manage(yk)
	// Check the slot again now that we're authenticated, in case something
	// else wrote to it meanwhile.
	if !opts.force && slotOccupied(yk, opts.slot) {
		log.Fatalf("‼️  Slot %s was filled while setting up. Aborting.", opts.slot)
	}

	fmt.Println("")
	fmt.Println("🧪 Reticulating splines...")
	if opts.alg.alg == piv.AlgorithmRSA3072 || opts.alg.alg == piv.AlgorithmRSA4096 {
		fmt.Println("⏳ Generating large RSA keys can take a minute.")
	}

	pub, err := yk.GenerateKey(key, opts.slot, piv.Key{
		Algorithm:   opts.alg.alg,
		PINPolicy:   opts.pinPolicy,
		TouchPolicy: opts.touchPolicy,
	})
	if err != nil {
		log.Fatalln("Failed to generate key:", err)
	}

	sshKey, err := ssh.NewPublicKey(pub)
	if err != nil {
		log.Fatalln("Failed to generate public key:", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalln("Failed to generate parent key:", err)
	}
	parent := &x509.Certificate{
		Subject: pkix.Name{
			Organization:       []string{"yubikey-agent"},
			OrganizationalUnit: []string{Version},
		},
		PublicKey: priv.Public(),
	}
	template := &x509.Certificate{
		Subject: pkix.Name{
			CommonName: commonName(opts.name, sshKey),
		},
		NotAfter:     time.Now().AddDate(42, 0, 0),
		NotBefore:    time.Now(),
		SerialNumber: randomSerialNumber(),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{
			policyExtension(opts.pinPolicy, opts.touchPolicy),
		},
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
	if err != nil {
		log.Fatalln("Failed to generate certificate:", err)
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		log.Fatalln("Failed to parse certificate:", err)
	}
	if err := yk.SetCertificate(key, opts.slot, cert); err != nil {
		log.Fatalln("Failed to store certificate:", err)
	}

	fmt.Println("")
	fmt.Println("✅ Done! This YubiKey is secured and ready to go.")
	switch opts.touchPolicy {
	case piv.TouchPolicyAlways:
		fmt.Println("🤏 When the YubiKey blinks, touch it to authorize the login.")
	case piv.TouchPolicyCached:
		fmt.Println("🤏 When the YubiKey blinks, touch it. The touch is remembered for 15 seconds.")
	}
	fmt.Println("")
	fmt.Println("🔑 Here's your new shiny SSH public key:")
	fmt.Printf("%s YubiKey #%d PIV Slot %s\n", bytes.TrimSpace(ssh.MarshalAuthorizedKey(sshKey)), serialOf(yk), opts.slot)
	fmt.Println("")
	fmt.Println("Next steps: ensure yubikey-agent is running via launchd/systemd/...,")
	fmt.Println(`set the SSH_AUTH_SOCK environment variable, and test with "ssh-add -L"`)
	fmt.Println("")
	fmt.Println("💭 Remember: everything breaks, have a backup plan for when this YubiKey does.")
}

func randomSerialNumber() *big.Int {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalln("Failed to generate serial number:", err)
	}
	return serialNumber
}

// commonName returns the certificate name for a key. The default is
// "SSH key TAG", where TAG is the hex of the first four bytes of SHA-256
// over the public key, so keys can be told apart.
func commonName(name string, pub ssh.PublicKey) string {
	if name != "" {
		return name
	}
	h := sha256.Sum256(pub.Marshal())
	return "SSH key " + hex.EncodeToString(h[:4])
}

func serialOf(yk *piv.YubiKey) uint32 {
	s, _ := yk.Serial()
	return s
}

// isFactoryDefault reports whether the YubiKey still uses the default
// management key, meaning it has not been set up yet.
func isFactoryDefault(yk *piv.YubiKey) bool {
	// Only authenticate: rotating the key to itself would turn a default
	// TDES key into AES-192 on firmware 5.4-5.6.
	return yk.AuthenticateManagementKey(piv.DefaultManagementKey) == nil
}

// manage unlocks the YubiKey for key generation and returns its management
// key:
//
//   - verify the current PIN, and replace it (and the PUK) if it's the default;
//   - use the management key stored in PIN-protected metadata if there is one;
//   - otherwise, if the management key is the default, replace it with a
//     random one and store that in PIN-protected metadata.
//
// This handles fresh YubiKeys, ones set up by yubikey-agent, age-plugin-yubikey
// or "ykman piv access change-management-key --protect", and ones where only
// the PIN was changed.
func manage(yk *piv.YubiKey) []byte {
	defaultMgmt := isFactoryDefault(yk)
	var pin string
	if defaultMgmt {
		pin = readPassword(fmt.Sprintf("Current PIN (press Enter if it is the default %s): ", piv.DefaultPIN))
		if pin == "" {
			pin = piv.DefaultPIN
		}
	} else {
		fmt.Println("🔓 This YubiKey is already set up. Enter its PIN to add a key.")
		pin = readPassword("PIN: ")
	}
	if err := yk.VerifyPIN(pin); err != nil {
		var authErr piv.AuthErr
		if errors.As(err, &authErr) {
			log.Fatalf("‼️  Wrong PIN (%d tries remaining).", authErr.Retries)
		}
		log.Fatalln("Failed to verify the PIN:", err)
	}

	if pin == piv.DefaultPIN {
		fmt.Println("")
		fmt.Println("⚠️  This YubiKey still uses the default PIN. Choose a new PIN, which is also used as the PUK.")
		puk := readPassword(fmt.Sprintf("Current PUK (press Enter if it is the default %s): ", piv.DefaultPUK))
		if puk == "" {
			puk = piv.DefaultPUK
		}
		newPIN := readNewPIN()
		// PUK first: if it's wrong, nothing has changed yet.
		if err := yk.SetPUK(puk, newPIN); err != nil {
			var authErr piv.AuthErr
			if errors.As(err, &authErr) {
				log.Fatalf("‼️  Wrong PUK (%d tries remaining).", authErr.Retries)
			}
			log.Fatalln("Failed to change the PUK:", err)
		}
		if err := yk.SetPIN(pin, newPIN); err != nil {
			log.Println("Failed to change the PIN:", err)
			// Otherwise the next run would suggest the default PUK, and a
			// wrong guess costs one of its tries.
			log.Fatalln("‼️  The PUK was already changed to the new PIN, but the PIN is still the default. When asked for the current PUK next time, enter the new PIN.")
		}
		pin = newPIN
	}

	if !defaultMgmt {
		m, err := yk.Metadata(pin)
		if err != nil {
			log.Fatalln("Failed to read the protected metadata:", err)
		}
		if m.ManagementKey == nil {
			log.Println("‼️  This YubiKey uses a custom Management Key that is not")
			log.Println("stored on the device, which yubikey-agent can't use.")
			log.Println("")
			log.Println("Store it with \"ykman piv access change-management-key --protect\",")
			log.Println("or, to wipe all PIV keys and start fresh,")
			log.Fatalln("use --really-delete-all-piv-keys ⚠️")
		}
		return *m.ManagementKey
	}

	fmt.Println("🔑 Replacing the default Management Key with a random one, stored on the YubiKey behind the PIN...")
	// 24 bytes is TDES on old firmware and AES-192 from 5.4 on.
	key := make([]byte, 24)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		log.Fatalln("Failed to change the Management Key:", err)
	}
	if err := yk.SetMetadata(key, &piv.Metadata{ManagementKey: &key}); err != nil {
		log.Println("‼️  Failed to store the Management Key on the device:", err)
		log.Fatalf("Write it down to recover: %x", key)
	}
	return key
}

func readPassword(prompt string) string {
	fmt.Print(prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read input:", err)
	}
	return string(b)
}

// readNewPIN asks for a new PIN/PUK twice, asking again until it is valid.
func readNewPIN() string {
	fmt.Println("🔐 The PIN is up to 8 numbers, letters, or symbols. Not just numbers!")
	fmt.Println("❌ The key will be lost if the PIN and PUK are locked after 3 incorrect tries.")
	fmt.Println("")
	for {
		pin := readPassword("Choose a new PIN/PUK: ")
		switch {
		case len(pin) < 6 || len(pin) > 8:
			fmt.Println("The PIN needs to be 6-8 bytes (letters other than A-Z count as several).")
		case pin == piv.DefaultPIN || pin == piv.DefaultPUK:
			fmt.Println("The PIN can't be the factory default.")
		case readPassword("Repeat PIN/PUK: ") != pin:
			fmt.Println("PINs don't match!")
		default:
			return pin
		}
	}
}

// firstFreeSlot returns 9a if it is empty, otherwise the first empty retired
// slot. 9c, 9d and 9e are left
// alone as they have specific meanings for other PIV applications.
func firstFreeSlot(yk *piv.YubiKey) piv.Slot {
	s, ok := freeSlot(yk)
	if !ok {
		log.Fatalln("‼️  All slots are in use. Use -slot and -force to overwrite one.")
	}
	return s
}

// freeSlot is like firstFreeSlot, but reports whether a slot is free instead
// of exiting.
func freeSlot(yk *piv.YubiKey) (piv.Slot, bool) {
	candidates := []piv.Slot{piv.SlotAuthentication}
	for _, s := range allSlots {
		if s.Key >= 0x82 && s.Key <= 0x95 {
			candidates = append(candidates, s)
		}
	}
	for _, s := range candidates {
		if !slotOccupied(yk, s) {
			return s, true
		}
	}
	return piv.Slot{}, false
}

// slotOccupied reports whether the slot holds a certificate or, on firmware
// 5.3+, a key without one (e.g. from an interrupted setup). It
// probes the raw certificate object, so a certificate
// that doesn't parse still counts, and only a definite "not found" counts as
// empty: any other error aborts rather than risk overwriting a key.
func slotOccupied(yk *piv.YubiKey, slot piv.Slot) bool {
	_, err := yk.ReadObject(slot.Object)
	if err == nil {
		return true
	} else if !errors.Is(err, piv.ErrNotFound) {
		log.Fatalf("Failed to access slot %s: %v", slot, err)
	}
	_, err = yk.KeyInfo(slot)
	return err == nil
}

// isSharingViolation reports whether err is SCARD_E_SHARING_VIOLATION, which
// means another process (scdaemon, another yubikey-agent, ...) holds the
// YubiKey exclusively.
func isSharingViolation(err error) bool {
	return piv.IsSharingViolation(err)
}

// releaseWait is how long openCard waits for a busy YubiKey to be released
// on its own: a bit more than the agent's default -release-after.
const releaseWait = 6 * time.Second

// openCard opens a reader. If another process holds the YubiKey, it waits
// for the YubiKey to be released (yubikey-agent does so after a few idle
// seconds).
//
// Only readers named like YubiKeys get this treatment: another busy smart
// card is not a reason to wait.
func openCard(card string) (*piv.YubiKey, error) {
	yk, err := piv.Open(card)
	if !looksLikeYubiKey(card) {
		return yk, err
	}
	if isSharingViolation(err) {
		fmt.Fprintln(os.Stderr, "⏳ The YubiKey is in use, waiting for it to be released...")
		for deadline := time.Now().Add(releaseWait); isSharingViolation(err) && time.Now().Before(deadline); {
			time.Sleep(250 * time.Millisecond)
			yk, err = piv.Open(card)
		}
	}
	return yk, err
}

// looksLikeYubiKey reports whether a reader name is a YubiKey's, such as
// "Yubico YubiKey OTP+FIDO+CCID 00 00".
func looksLikeYubiKey(card string) bool {
	card = strings.ToLower(card)
	return strings.Contains(card, "yubikey") || strings.Contains(card, "yubico")
}

// ykRef is a YubiKey opened by -setup or -list. Keeping it open avoids
// opening the reader again, which could mean waiting for the agent a second
// time.
type ykRef struct {
	card   string
	serial uint32
	yk     *piv.YubiKey
}

// listYubiKeys opens the connected YubiKeys, skipping readers that aren't
// YubiKeys. A YubiKey that can't be opened is reported but skipped. The
// caller must close them.
func listYubiKeys() []ykRef {
	cards, err := piv.Cards()
	if err != nil {
		log.Fatalln("Failed to list smart cards:", err)
	}
	var refs []ykRef
	for _, card := range cards {
		yk, err := openCard(card)
		if isSharingViolation(err) {
			log.Printf("⚠️  %s is in use by another application.", card)
			continue
		} else if err != nil {
			continue
		}
		s, _ := yk.Serial()
		refs = append(refs, ykRef{card, s, yk})
	}
	return refs
}

// waitForYubiKeys opens the connected YubiKeys (only the one matching
// -serial, if set), waiting up to 15 seconds for one to be plugged in. The
// caller must close them.
func waitForYubiKeys() []ykRef {
	deadline := time.Now().Add(15 * time.Second)
	asked := false
	for {
		var refs []ykRef
		for _, r := range listYubiKeys() {
			if selectedSerial == 0 || r.serial == selectedSerial {
				refs = append(refs, r)
			} else {
				r.yk.Close()
			}
		}
		if len(refs) > 0 {
			return refs
		}
		if time.Now().After(deadline) {
			log.Fatalln("‼️  Timed out waiting for a YubiKey.")
		}
		if !asked {
			if selectedSerial != 0 {
				fmt.Fprintf(os.Stderr, "🔌 Insert YubiKey #%d...\n", selectedSerial)
			} else {
				fmt.Fprintln(os.Stderr, "🔌 Insert a YubiKey...")
			}
			asked = true
		}
		time.Sleep(time.Second)
	}
}

// connectForSetup opens the YubiKey for -setup. If several are connected,
// -serial must say which one, or, if interactive, the user is asked.
func connectForSetup(interactive bool) *piv.YubiKey {
	refs := waitForYubiKeys()
	chosen := 0
	if len(refs) > 1 {
		if !interactive {
			var serials []string
			for _, r := range refs {
				serials = append(serials, fmt.Sprintf("#%d", r.serial))
				r.yk.Close()
			}
			log.Fatalf("‼️  Several YubiKeys are connected (%s). Pick one with -serial.", strings.Join(serials, ", "))
		}
		chosen = chooseYubiKey(refs)
	}
	for i, r := range refs {
		if i != chosen {
			r.yk.Close()
		}
	}
	return refs[chosen].yk
}

// readLine reads a line from standard input one byte at a time. A buffered
// reader could hold on to input meant for a later term.ReadPassword, which
// reads the terminal directly, such as several pasted lines.
func readLine() (string, error) {
	var line []byte
	b := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return string(line), nil
			}
			line = append(line, b[0])
		}
		if err != nil {
			return string(line), err
		}
	}
}

// ask prints question with the default in brackets and returns the answer,
// or def if the user just presses Enter.
func ask(question, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", question, def)
	} else {
		fmt.Printf("%s: ", question)
	}
	line, err := readLine()
	if err != nil {
		log.Fatalln("Failed to read answer:", err)
	}
	if line = strings.TrimSpace(line); line == "" {
		return def
	}
	return line
}

// askValid repeats ask until parse accepts the answer.
func askValid(question, def string, parse func(string) error) string {
	for {
		a := ask(question, def)
		if err := parse(a); err != nil {
			fmt.Println("  ", err)
			continue
		}
		return a
	}
}

// chooseYubiKey asks which of several connected YubiKeys to use and returns
// its index.
func chooseYubiKey(refs []ykRef) int {
	fmt.Println("🔌 Several YubiKeys are connected:")
	for i, r := range refs {
		fmt.Printf("  %d) YubiKey #%d\n", i+1, r.serial)
	}
	var idx int
	askValid("Which one", "1", func(a string) error {
		if _, err := fmt.Sscan(a, &idx); err != nil || idx < 1 || idx > len(refs) {
			return fmt.Errorf("enter a number between 1 and %d", len(refs))
		}
		return nil
	})
	return idx - 1
}

// askSetupOptions fills in opts interactively, using the current values as
// defaults.
func askSetupOptions(yk *piv.YubiKey, opts *setupOptions) {
	v := yk.Version()
	fmt.Printf("🔧 Setting up YubiKey #%d (firmware %d.%d.%d). Press Enter to accept the defaults.\n",
		serialOf(yk), v.Major, v.Minor, v.Patch)
	fmt.Println("")

	defAlg := opts.algName
	if versionAtLeast(v, algorithms["ed25519"].minVersion) && defAlg == "ecdsa-p256" {
		fmt.Println("💡 This YubiKey supports ed25519, but some older servers only accept ecdsa-p256.")
	}
	opts.algName = askValid("Algorithm (ed25519, ecdsa-p256, ecdsa-p384, rsa2048, rsa3072, rsa4096)", defAlg, func(a string) error {
		alg, err := parseAlgorithm(a)
		if err != nil {
			return err
		}
		if !versionAtLeast(v, alg.minVersion) {
			return fmt.Errorf("%s needs firmware %d.%d or later", a, alg.minVersion.Major, alg.minVersion.Minor)
		}
		opts.alg = alg
		return nil
	})

	opts.pinPolicy, _ = parsePINPolicy(askValid("PIN policy (never, once, always)", pinPolicyName(opts.pinPolicy), func(a string) error {
		_, err := parsePINPolicy(a)
		return err
	}))
	opts.touchPolicy, _ = parseTouchPolicy(askValid("Touch policy (never, always, cached)", touchPolicyName(opts.touchPolicy), func(a string) error {
		_, err := parseTouchPolicy(a)
		return err
	}))

	// With every slot in use there's no default: the user picks one to
	// overwrite, and confirms below.
	defSlot := ""
	if s, ok := freeSlot(yk); ok {
		defSlot = s.String()
	} else {
		fmt.Println("⚠️  All slots are in use.")
	}
	slot := askValid("Slot (9a, 9c, 9d, 9e, 82-95)", defSlot, func(a string) error {
		s, err := parseSlot(a)
		if err != nil {
			return err
		}
		opts.slot = s
		return nil
	})
	if slotOccupied(yk, opts.slot) {
		if strings.ToLower(ask(fmt.Sprintf("⚠️  Slot %s already has a key. Overwrite it? Type \"yes\"", slot), "")) != "yes" {
			log.Fatalln("Aborting...")
		}
		opts.force = true
	}

	opts.name = ask("Name (leave empty for \"SSH key <tag>\")", opts.name)
	fmt.Println("")
}
