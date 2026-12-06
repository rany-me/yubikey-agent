// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

// allSlots lists every PIV slot that can hold an SSH key, in the order they
// are offered to clients: the four standard slots, then the twenty retired
// key management slots (82-95).
var allSlots = func() []piv.Slot {
	slots := []piv.Slot{
		piv.SlotAuthentication,
		piv.SlotSignature,
		piv.SlotKeyManagement,
		piv.SlotCardAuthentication,
	}
	for k := uint32(0x82); k <= 0x95; k++ {
		s, _ := piv.RetiredKeyManagementSlot(k)
		slots = append(slots, s)
	}
	return slots
}()

func parseSlot(s string) (piv.Slot, error) {
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	k, err := strconv.ParseUint(s, 16, 8)
	if err == nil {
		for _, slot := range allSlots {
			if uint64(slot.Key) == k {
				return slot, nil
			}
		}
	}
	return piv.Slot{}, fmt.Errorf("invalid slot %q: must be one of 9a, 9c, 9d, 9e, or 82-95", s)
}

type algorithmInfo struct {
	alg        piv.Algorithm
	minVersion piv.Version
	// hybrid is set for post-quantum hybrid algorithms, where alg is the
	// traditional half generated on the YubiKey.
	hybrid *hybridAlgorithm
}

var algorithms = map[string]algorithmInfo{
	"ed25519":    {piv.AlgorithmEd25519, piv.Version{Major: 5, Minor: 7}, nil},
	"ecdsa-p256": {piv.AlgorithmEC256, piv.Version{}, nil},
	"ecdsa-p384": {piv.AlgorithmEC384, piv.Version{Major: 4}, nil},
	"rsa2048":    {piv.AlgorithmRSA2048, piv.Version{}, nil},
	"rsa3072":    {piv.AlgorithmRSA3072, piv.Version{Major: 5, Minor: 7}, nil},
	"rsa4096":    {piv.AlgorithmRSA4096, piv.Version{Major: 5, Minor: 7}, nil},

	"mldsa44-ed25519": {hybridMLDSA44Ed25519.pivAlg, hybridMLDSA44Ed25519.minVersion, hybridMLDSA44Ed25519},
	"mldsa87-p384":    {hybridMLDSA87P384.pivAlg, hybridMLDSA87P384.minVersion, hybridMLDSA87P384},
}

func parseAlgorithm(s string) (algorithmInfo, error) {
	switch strings.ToLower(s) {
	case "ecdsa", "p256", "ecdsa256":
		s = "ecdsa-p256"
	case "p384", "ecdsa384":
		s = "ecdsa-p384"
	case "rsa":
		s = "rsa2048"
	case "ssh-mldsa44-ed25519":
		s = "mldsa44-ed25519"
	case "ssh-mldsa87-p384":
		s = "mldsa87-p384"
	}
	a, ok := algorithms[strings.ToLower(s)]
	if !ok {
		return algorithmInfo{}, fmt.Errorf("invalid algorithm %q: must be one of ed25519, ecdsa-p256, ecdsa-p384, rsa2048, rsa3072, rsa4096, mldsa44-ed25519, mldsa87-p384", s)
	}
	return a, nil
}

func versionAtLeast(v, min piv.Version) bool {
	if v.Major != min.Major {
		return v.Major > min.Major
	}
	if v.Minor != min.Minor {
		return v.Minor > min.Minor
	}
	return v.Patch >= min.Patch
}

func parsePINPolicy(s string) (piv.PINPolicy, error) {
	switch strings.ToLower(s) {
	case "never":
		return piv.PINPolicyNever, nil
	case "once":
		return piv.PINPolicyOnce, nil
	case "always":
		return piv.PINPolicyAlways, nil
	}
	return 0, fmt.Errorf("invalid PIN policy %q: must be one of never, once, always", s)
}

func parseTouchPolicy(s string) (piv.TouchPolicy, error) {
	switch strings.ToLower(s) {
	case "never":
		return piv.TouchPolicyNever, nil
	case "always":
		return piv.TouchPolicyAlways, nil
	case "cached":
		return piv.TouchPolicyCached, nil
	}
	return 0, fmt.Errorf("invalid touch policy %q: must be one of never, always, cached", s)
}

// oidKeyPolicy is the Yubico PIV attestation extension holding the PIN and
// touch policy. age-plugin-yubikey also stores it in the certificates it
// creates, so that the policy is known on firmware without the GET METADATA
// command (before 5.3) without generating an attestation.
var oidKeyPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}

var pinPolicyBytes = map[piv.PINPolicy]byte{
	piv.PINPolicyNever: 1, piv.PINPolicyOnce: 2, piv.PINPolicyAlways: 3,
}

var touchPolicyBytes = map[piv.TouchPolicy]byte{
	piv.TouchPolicyNever: 1, piv.TouchPolicyAlways: 2, piv.TouchPolicyCached: 3,
}

func policyExtension(pp piv.PINPolicy, tp piv.TouchPolicy) pkix.Extension {
	return pkix.Extension{Id: oidKeyPolicy, Value: []byte{pinPolicyBytes[pp], touchPolicyBytes[tp]}}
}

// certPolicy returns the policies recorded in cert, or zero values.
func certPolicy(cert *x509.Certificate) (piv.PINPolicy, piv.TouchPolicy) {
	for _, e := range cert.Extensions {
		if !e.Id.Equal(oidKeyPolicy) || len(e.Value) != 2 {
			continue
		}
		var pp piv.PINPolicy
		var tp piv.TouchPolicy
		for k, v := range pinPolicyBytes {
			if v == e.Value[0] {
				pp = k
			}
		}
		for k, v := range touchPolicyBytes {
			if v == e.Value[1] {
				tp = k
			}
		}
		return pp, tp
	}
	return 0, 0
}

// slotKey is an SSH public key found in a PIV slot.
type slotKey struct {
	slot    piv.Slot
	pub     ssh.PublicKey
	comment string
	cert    *x509.Certificate

	// pinPolicy and touchPolicy are zero if unknown.
	pinPolicy   piv.PINPolicy
	touchPolicy piv.TouchPolicy

	// hybrid is set for post-quantum hybrid keys, in which case pub is the
	// same composite key. seedErr says why its post-quantum private key
	// can't be used, if it can't.
	hybrid  *hybridPublicKey
	seedErr error
}

// policies fills in the key's policies, preferring the YubiKey's own metadata
// (firmware 5.3+), then what the certificate records, then an attestation.
//
// ki and kiErr are the result of yk.KeyInfo(k.slot), queried once by the
// caller.
func (k *slotKey) policies(yk *piv.YubiKey, ki piv.KeyInfo, kiErr error) {
	if kiErr == nil {
		k.pinPolicy, k.touchPolicy = ki.PINPolicy, ki.TouchPolicy
		return
	}
	k.pinPolicy, k.touchPolicy = certPolicy(k.cert)
	if k.pinPolicy != 0 && k.touchPolicy != 0 {
		return
	}
	// Last resort: ask the YubiKey to attest the slot, which records the
	// policies. This only works for keys generated on the device.
	ac, err := yk.AttestationCertificate()
	if err != nil {
		return
	}
	sc, err := yk.Attest(k.slot)
	if err != nil {
		return
	}
	if a, err := piv.Verify(ac, sc); err == nil {
		if k.pinPolicy == 0 {
			k.pinPolicy = a.PINPolicy
		}
		if k.touchPolicy == 0 {
			k.touchPolicy = a.TouchPolicy
		}
	}
}

// isOurs reports whether cert was created by yubikey-agent -setup. Keys made
// by other tools (such as age-plugin-yubikey) are not offered for SSH, except
// in slot 9a, to avoid cross-protocol use of the same key.
func isOurs(slot piv.Slot, issuerOrg []string) bool {
	if slot == piv.SlotAuthentication {
		return true // historical default slot
	}
	for _, o := range issuerOrg {
		if o == "yubikey-agent" {
			return true
		}
	}
	return false
}

// signingKey reports whether cert's key may be used for SSH signatures. Even
// in slot 9a, a key whose certificate says it isn't for signatures is not
// offered: signing with it would use one key for two protocols.
func signingKey(cert *x509.Certificate) bool {
	return cert.KeyUsage == 0 || cert.KeyUsage&x509.KeyUsageDigitalSignature != 0
}

// listSlotKeys returns the SSH-usable keys stored on the YubiKey, identified
// by the certificate stored alongside each key.
func listSlotKeys(yk *piv.YubiKey, serial uint32) ([]slotKey, error) {
	var keys []slotKey
	for _, slot := range allSlots {
		cert, err := yk.Certificate(slot)
		if errors.Is(err, piv.ErrNotFound) {
			continue
		} else if err != nil {
			// If the object itself reads fine, the certificate is just one
			// we can't parse (e.g. a legacy UniversalString name): skip
			// that slot without hiding the others.
			if _, rerr := yk.ReadObject(slot.Object); rerr == nil {
				log.Printf("Skipping slot %s: unreadable certificate: %v", slot, err)
				continue
			}
			return nil, fmt.Errorf("could not read slot %s: %w", slot, err)
		}
		if !isOurs(slot, cert.Issuer.Organization) {
			continue
		}
		if !signingKey(cert) {
			log.Printf("Skipping slot %s: the key is not meant for signatures", slot)
			continue
		}
		switch cert.PublicKey.(type) {
		case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
		default:
			continue
		}
		// A piv-hybrid certificate makes the traditional key one half of a
		// post-quantum composite key; its extension is critical so that the
		// traditional key is never used on its own.
		hybrid, err := hybridFromCertificate(cert)
		if err != nil {
			log.Printf("Skipping slot %s: %v", slot, err)
			continue
		}
		// Ignore certificates with other critical extensions we don't
		// understand, so a key made for another purpose by a newer tool
		// isn't misused.
		unknown := 0
		for _, oid := range cert.UnhandledCriticalExtensions {
			if !oid.Equal(oidHybridPublicKey) {
				unknown++
			}
		}
		if unknown > 0 {
			log.Printf("Skipping slot %s: certificate has unknown critical extensions", slot)
			continue
		}
		// On firmware 5.3+ the YubiKey reports the slot's public key. If the
		// certificate disagrees (e.g. the key was regenerated without updating
		// the certificate), offering it would only produce bad signatures.
		// One GET METADATA per slot serves both this check and the
		// policies: listing runs on every reconnection.
		ki, kiErr := yk.KeyInfo(slot)
		if kiErr == nil && ki.PublicKey != nil {
			if eq, ok := ki.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && !eq.Equal(cert.PublicKey) {
				log.Printf("Skipping slot %s: certificate does not match the key in the slot", slot)
				continue
			}
		}
		if hybrid == nil && hasHybridSeed(yk, slot, cert.PublicKey) {
			log.Printf("Skipping slot %s: it holds a post-quantum seed for this key, but the certificate lacks the hybrid extension", slot)
			continue
		}
		var pk ssh.PublicKey = hybrid
		if hybrid == nil {
			if pk, err = ssh.NewPublicKey(cert.PublicKey); err != nil {
				continue // e.g. an unsupported curve
			}
		}
		comment := fmt.Sprintf("YubiKey #%d PIV Slot %s", serial, slot)
		if cn := cert.Subject.CommonName; cn != "" && cn != "SSH key" { // skip the old fixed name
			comment += " (" + cn + ")"
		}
		k := slotKey{slot: slot, pub: pk, comment: comment, cert: cert, hybrid: hybrid}
		k.policies(yk, ki, kiErr)
		if hybrid != nil {
			// Checked without unsealing.
			k.seedErr = hybridSeedStatus(yk, slot, hybrid)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func pinPolicyName(p piv.PINPolicy) string {
	switch p {
	case piv.PINPolicyNever:
		return "never"
	case piv.PINPolicyOnce:
		return "once"
	case piv.PINPolicyAlways:
		return "always"
	case piv.PINPolicyMatchOnce:
		return "match-once"
	case piv.PINPolicyMatchAlways:
		return "match-always"
	}
	return "unknown"
}

func touchPolicyName(p piv.TouchPolicy) string {
	switch p {
	case piv.TouchPolicyNever:
		return "never"
	case piv.TouchPolicyAlways:
		return "always"
	case piv.TouchPolicyCached:
		return "cached"
	}
	return "unknown"
}

// algorithmName describes the key's algorithm, e.g. "ecdsa-p256".
func algorithmName(pub ssh.PublicKey) string {
	if h, ok := pub.(*hybridPublicKey); ok {
		return strings.TrimPrefix(h.alg.name, "ssh-")
	}
	switch k := pub.(ssh.CryptoPublicKey).CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		return "ed25519"
	case *ecdsa.PublicKey:
		return "ecdsa-" + strings.ToLower(strings.ReplaceAll(k.Curve.Params().Name, "-", ""))
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa%d", k.N.BitLen())
	}
	return pub.Type()
}

// describe returns a one-line summary of the key for -list.
func (k *slotKey) describe() string {
	d := fmt.Sprintf("Slot %s: %s, PIN policy %s, touch policy %s, created %s",
		k.slot, algorithmName(k.pub), pinPolicyName(k.pinPolicy),
		touchPolicyName(k.touchPolicy), k.cert.NotBefore.Format("2006-01-02"))
	if k.hybrid != nil {
		d += ", post-quantum hybrid"
	}
	// Say what made the key: setup records its name and version in the
	// issuer.
	// Not isOurs, which accepts any key in 9a.
	if slices.Contains(k.cert.Issuer.Organization, "yubikey-agent") {
		d += " by yubikey-agent"
		if ou := k.cert.Issuer.OrganizationalUnit; len(ou) > 0 && ou[0] != "" {
			d += " " + ou[0]
		}
	} else {
		d += " by another tool (" + k.cert.Subject.String() + ")"
	}
	return d
}
