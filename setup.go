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

func connectForSetup() *piv.YubiKey {
	yk, err := openYK()
	if err != nil {
		log.Fatalln("Failed to connect to the YubiKey:", err)
	}
	return yk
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
	// checked here.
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

	var key []byte
	if isFactoryDefault(yk) {
		key = provision(yk)
	} else {
		key = unlockProvisioned(yk)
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

// unlockProvisioned retrieves the management key that a previous setup stored
// in PIN-protected metadata, so additional keys can be generated without a
// reset.
func unlockProvisioned(yk *piv.YubiKey) []byte {
	fmt.Println("🔓 This YubiKey is already set up. Enter its PIN to add a key.")
	fmt.Print("PIN: ")
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	}
	m, err := yk.Metadata(string(pin))
	if err != nil {
		log.Fatalln("Failed to unlock the YubiKey:", err)
	}
	if m.ManagementKey == nil {
		log.Println("‼️  The Management Key is not stored on the device")
		log.Println("")
		log.Println("This YubiKey was not set up by yubikey-agent (or ykman's")
		log.Println("--protect option). If you want to wipe all PIV keys and")
		log.Fatalln("start fresh, use --really-delete-all-piv-keys ⚠️")
	}
	return *m.ManagementKey
}

// provision sets a random management key (stored in PIN-protected metadata)
// and a new PIN/PUK on a factory-default YubiKey, returning the management key.
func provision(yk *piv.YubiKey) []byte {
	fmt.Println("🔐 The PIN is up to 8 numbers, letters, or symbols. Not just numbers!")
	fmt.Println("❌ The key will be lost if the PIN and PUK are locked after 3 incorrect tries.")
	fmt.Println("")
	fmt.Print("Choose a new PIN/PUK: ")
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	}
	if len(pin) < 6 || len(pin) > 8 {
		log.Fatalln("The PIN needs to be 6-8 characters.")
	}
	fmt.Print("Repeat PIN/PUK: ")
	repeat, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	} else if !bytes.Equal(repeat, pin) {
		log.Fatalln("PINs don't match!")
	}

	key := make([]byte, 24)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		log.Println("‼️  The default Management Key did not work")
		log.Println("")
		log.Println("If you know what you're doing, reset PIN, PUK, and")
		log.Println("Management Key to the defaults before retrying.")
		log.Println("")
		log.Println("If you want to wipe all PIV keys and start fresh,")
		log.Fatalln("use --really-delete-all-piv-keys ⚠️")
	}
	if err := yk.SetMetadata(key, &piv.Metadata{
		ManagementKey: &key,
	}); err != nil {
		log.Fatalln("Failed to store the Management Key on the device:", err)
	}
	if err := yk.SetPIN(piv.DefaultPIN, string(pin)); err != nil {
		log.Println("‼️  The default PIN did not work")
		log.Println("")
		log.Println("If you know what you're doing, reset PIN, PUK, and")
		log.Println("Management Key to the defaults before retrying.")
		log.Println("")
		log.Println("If you want to wipe all PIV keys and start fresh,")
		log.Fatalln("use --really-delete-all-piv-keys ⚠️")
	}
	if err := yk.SetPUK(piv.DefaultPUK, string(pin)); err != nil {
		log.Println("‼️  The default PUK did not work")
		log.Println("")
		log.Println("If you know what you're doing, reset PIN, PUK, and")
		log.Println("Management Key to the defaults before retrying.")
		log.Println("")
		log.Println("If you want to wipe all PIV keys and start fresh,")
		log.Fatalln("use --really-delete-all-piv-keys ⚠️")
	}
	return key
}

// firstFreeSlot returns 9a if it is empty, otherwise the first empty retired
// slot. 9c, 9d and 9e are left
// alone as they have specific meanings for other PIV applications.
func firstFreeSlot(yk *piv.YubiKey) piv.Slot {
	candidates := []piv.Slot{piv.SlotAuthentication}
	for _, s := range allSlots {
		if s.Key >= 0x82 && s.Key <= 0x95 {
			candidates = append(candidates, s)
		}
	}
	for _, s := range candidates {
		if !slotOccupied(yk, s) {
			return s
		}
	}
	log.Fatalln("‼️  All slots are in use. Use -slot and -force to overwrite one.")
	return piv.Slot{}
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
