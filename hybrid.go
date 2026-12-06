// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

// This file implements hybrid post-quantum SSH keys on YubiKeys, stored as
// C2SP piv-hybrid keys:
//
//   - the traditional private key (Ed25519 or ECDSA P-384) is generated and
//     used on the YubiKey, as for a regular key;
//   - the ML-DSA public key is stored in a critical extension of the slot's
//     certificate, which is unsigned (RFC 9925);
//   - the ML-DSA private seed is stored in the slot's piv-data object, sealed
//     with a PIN-protected key unless the PIN policy is "never".
//
// The signatures are the OpenSSH composite signatures ssh-mldsa44-ed25519 and
// ssh-mldsa87-p384 (draft-ietf-sshm-composite-sigs), with the ML-DSA half
// computed on the host and the traditional half on the YubiKey.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"
)

// hybridAlgorithm is one of the composite SSH signature algorithms.
type hybridAlgorithm struct {
	// name is the SSH key and signature algorithm name.
	name string
	// label is the composite signature label, also the ML-DSA context.
	label  string
	params mldsa.Parameters
	oid    asn1.ObjectIdentifier
	// pivAlg is the traditional algorithm, generated on the YubiKey.
	pivAlg     piv.Algorithm
	minVersion piv.Version
}

var (
	oidMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

	// oidHybridPublicKey is the piv-hybrid certificate extension holding the
	// post-quantum SubjectPublicKeyInfo.
	oidHybridPublicKey = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 3, 1}
	// oidUnsigned is id-alg-unsigned from RFC 9925.
	oidUnsigned = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36}
)

const compositePrefix = "CompositeAlgorithmSignatures2025"

var (
	hybridMLDSA44Ed25519 = &hybridAlgorithm{
		name:       "ssh-mldsa44-ed25519",
		label:      "COMPSIG-MLDSA44-Ed25519-SHA512",
		params:     mldsa.MLDSA44(),
		oid:        oidMLDSA44,
		pivAlg:     piv.AlgorithmEd25519,
		minVersion: piv.Version{Major: 5, Minor: 7},
	}
	hybridMLDSA87P384 = &hybridAlgorithm{
		name:       "ssh-mldsa87-p384",
		label:      "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
		params:     mldsa.MLDSA87(),
		oid:        oidMLDSA87,
		pivAlg:     piv.AlgorithmEC384,
		minVersion: piv.Version{Major: 4},
	}
)

// hybridForTraditional returns the composite algorithm pairing the given
// ML-DSA parameters with the traditional public key, or nil. Only the pairs
// OpenSSH defines are accepted.
func hybridForTraditional(oid asn1.ObjectIdentifier, trad crypto.PublicKey) *hybridAlgorithm {
	switch k := trad.(type) {
	case ed25519.PublicKey:
		if oid.Equal(oidMLDSA44) {
			return hybridMLDSA44Ed25519
		}
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P384() && oid.Equal(oidMLDSA87) {
			return hybridMLDSA87P384
		}
	}
	return nil
}

// compositeMessage returns M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)
// with an empty context, as OpenSSH computes it.
func (h *hybridAlgorithm) compositeMessage(msg []byte) []byte {
	digest := sha512.Sum512(msg)
	m := append([]byte(compositePrefix), h.label...)
	m = append(m, 0) // empty context
	return append(m, digest[:]...)
}

// hybridPublicKey is a composite ML-DSA + traditional SSH public key.
type hybridPublicKey struct {
	alg   *hybridAlgorithm
	mldsa *mldsa.PublicKey
	trad  crypto.PublicKey // ed25519.PublicKey or *ecdsa.PublicKey (P-384)
}

var _ ssh.PublicKey = (*hybridPublicKey)(nil)

func (k *hybridPublicKey) Type() string { return k.alg.name }

// Marshal encodes the key as OpenSSH does: string(name) || string(inner),
// where inner is mldsaPK || ed25519PK for ssh-mldsa44-ed25519, and
// mldsaPK || string(uncompressed point) for ssh-mldsa87-p384.
func (k *hybridPublicKey) Marshal() []byte {
	inner := k.mldsa.Bytes()
	switch t := k.trad.(type) {
	case ed25519.PublicKey:
		inner = append(inner, t...)
	case *ecdsa.PublicKey:
		inner = append(inner, ssh.Marshal(struct{ Point []byte }{ecPointBytes(t)})...)
	}
	return ssh.Marshal(struct{ Name, Inner string }{k.alg.name, string(inner)})
}

func ecPointBytes(k *ecdsa.PublicKey) []byte {
	e, err := k.ECDH()
	if err != nil {
		panic(err) // P-384 keys always convert
	}
	return e.Bytes()
}

// Verify checks a composite signature, as an OpenSSH server would.
func (k *hybridPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	if sig.Format != k.alg.name {
		return fmt.Errorf("signature type %s for key type %s", sig.Format, k.alg.name)
	}
	m := k.alg.compositeMessage(data)
	n := k.alg.params.SignatureSize()
	if len(sig.Blob) < n {
		return errors.New("composite signature too short")
	}
	mldsaSig, tradSig := sig.Blob[:n], sig.Blob[n:]
	if err := mldsa.Verify(k.mldsa, m, mldsaSig, &mldsa.Options{Context: k.alg.label}); err != nil {
		return fmt.Errorf("ML-DSA signature: %w", err)
	}
	switch t := k.trad.(type) {
	case ed25519.PublicKey:
		if len(tradSig) != ed25519.SignatureSize || !ed25519.Verify(t, m, tradSig) {
			return errors.New("invalid Ed25519 signature")
		}
	case *ecdsa.PublicKey:
		var rs struct {
			R, S *big.Int
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(tradSig, &rs); err != nil || len(rs.Rest) != 0 {
			return errors.New("malformed ECDSA signature")
		}
		h := crypto.SHA384.New()
		h.Write(m)
		if !ecdsa.Verify(t, h.Sum(nil), rs.R, rs.S) {
			return errors.New("invalid ECDSA signature")
		}
	}
	return nil
}

// signHybrid produces a composite signature, with the traditional half from
// the YubiKey signer and the ML-DSA half from mldsaKey.
func signHybrid(k *hybridPublicKey, trad crypto.Signer, mldsaKey func() (*mldsa.PrivateKey, error), data []byte) (*ssh.Signature, error) {
	m := k.alg.compositeMessage(data)

	// The traditional half goes first: with PIN policy "always", the private
	// key operation must immediately follow VERIFY, before the sealing key
	// is read.
	var tradSig []byte
	switch k.trad.(type) {
	case ed25519.PublicKey:
		sig, err := trad.Sign(rand.Reader, m, crypto.Hash(0))
		if err != nil {
			return nil, err
		}
		tradSig = sig
	case *ecdsa.PublicKey:
		h := crypto.SHA384.New()
		h.Write(m)
		der, err := trad.Sign(rand.Reader, h.Sum(nil), crypto.SHA384)
		if err != nil {
			return nil, err
		}
		var rs struct{ R, S *big.Int }
		if rest, err := asn1.Unmarshal(der, &rs); err != nil || len(rest) != 0 {
			return nil, errors.New("malformed ECDSA signature from the YubiKey")
		}
		tradSig = ssh.Marshal(rs)
	}

	sk, err := mldsaKey()
	if err != nil {
		return nil, err
	}
	mldsaSig, err := sk.Sign(nil, m, &mldsa.Options{Context: k.alg.label})
	if err != nil {
		return nil, err
	}
	sig := &ssh.Signature{Format: k.alg.name, Blob: append(mldsaSig, tradSig...)}
	// Catch any mismatch (wrong seed, YubiKey error) before a server does.
	if err := k.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("produced an invalid signature: %w", err)
	}
	return sig, nil
}

// marshalMLDSASPKI returns the DER SubjectPublicKeyInfo of an ML-DSA key
// (RFC 9881): no parameters, and the raw public key as the BIT STRING.
func marshalMLDSASPKI(oid asn1.ObjectIdentifier, pk []byte) []byte {
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: pk, BitLength: 8 * len(pk)},
	})
	if err != nil {
		panic(err)
	}
	return der
}

// parseMLDSASPKI parses an ML-DSA SubjectPublicKeyInfo, returning the OID and
// the public key, which is checked to be valid for the parameters.
func parseMLDSASPKI(der []byte) (asn1.ObjectIdentifier, *mldsa.PublicKey, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 || len(spki.Algorithm.Parameters.FullBytes) != 0 ||
		spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return nil, nil, errors.New("malformed post-quantum public key")
	}
	var params mldsa.Parameters
	switch {
	case spki.Algorithm.Algorithm.Equal(oidMLDSA44):
		params = mldsa.MLDSA44()
	case spki.Algorithm.Algorithm.Equal(oidMLDSA87):
		params = mldsa.MLDSA87()
	default:
		return nil, nil, fmt.Errorf("unsupported post-quantum algorithm %v", spki.Algorithm.Algorithm)
	}
	pk, err := mldsa.NewPublicKey(params, spki.PublicKey.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return spki.Algorithm.Algorithm, pk, nil
}

// marshalMLDSASeed encodes an ML-DSA seed as a OneAsymmetricKey (RFC 5958 v1,
// RFC 9881 seed form, no attributes), as piv-hybrid requires.
func marshalMLDSASeed(oid asn1.ObjectIdentifier, seed []byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(0)
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oid)
		})
		b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
			// ML-DSA-PrivateKey ::= CHOICE { seed [0] IMPLICIT OCTET STRING (SIZE (32)), ... }
			b.AddASN1(cbasn1.Tag(0).ContextSpecific(), func(b *cryptobyte.Builder) {
				b.AddBytes(seed)
			})
		})
	})
	return b.BytesOrPanic()
}

// parseMLDSASeed decodes a OneAsymmetricKey written by marshalMLDSASeed.
func parseMLDSASeed(der []byte, oid asn1.ObjectIdentifier) ([]byte, error) {
	s := cryptobyte.String(der)
	var key, algID, privateKey, seed cryptobyte.String
	var version int64
	var gotOID asn1.ObjectIdentifier
	if !s.ReadASN1(&key, cbasn1.SEQUENCE) || !s.Empty() ||
		!key.ReadASN1Integer(&version) || version != 0 ||
		!key.ReadASN1(&algID, cbasn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&gotOID) || !algID.Empty() ||
		!key.ReadASN1(&privateKey, cbasn1.OCTET_STRING) || !key.Empty() ||
		!privateKey.ReadASN1(&seed, cbasn1.Tag(0).ContextSpecific()) || !privateKey.Empty() ||
		len(seed) != mldsa.PrivateKeySize {
		return nil, errHybridKeyInvalid
	}
	if !gotOID.Equal(oid) {
		return nil, errHybridKeyInvalid
	}
	return bytes.Clone(seed), nil
}

// hybridCertificate builds the slot certificate for a hybrid key: a
// slotCertificate for the traditional key, with the ML-DSA public key in a
// critical piv-hybrid extension.
func hybridCertificate(trad crypto.PublicKey, alg *hybridAlgorithm, pq *mldsa.PublicKey, name string, pp piv.PINPolicy, tp piv.TouchPolicy) ([]byte, error) {
	return slotCertificate(trad, name, pp, tp,
		pkix.Extension{Id: oidHybridPublicKey, Critical: true, Value: marshalMLDSASPKI(alg.oid, pq.Bytes())})
}

// checkHybridCertificateSize checks, before anything is generated on the
// YubiKey, that the certificate for a hybrid key with this name will fit,
// by building one for throwaway keys of the same types and sizes.
func checkHybridCertificateSize(alg *hybridAlgorithm, name string, pp piv.PINPolicy, tp piv.TouchPolicy) error {
	var trad crypto.PublicKey
	switch alg.pivAlg {
	case piv.AlgorithmEd25519:
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		trad = pub
	case piv.AlgorithmEC384:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return err
		}
		trad = k.Public()
	default:
		return fmt.Errorf("unexpected hybrid algorithm %v", alg.pivAlg)
	}
	sk, err := mldsa.GenerateKey(alg.params)
	if err != nil {
		return err
	}
	hpub := &hybridPublicKey{alg: alg, mldsa: sk.PublicKey(), trad: trad}
	_, err = hybridCertificate(trad, alg, hpub.mldsa, commonName(name, hpub), pp, tp)
	return err
}

// A YubiKey data object holds at most 3052 bytes. SetCertificate wraps the
// certificate in 70 82 xx xx ... 71 01 00 fe 00.
const (
	maxCertObject      = 3052
	certObjectOverhead = 4 + 3 + 2
)

// hybridFromCertificate returns the hybrid public key described by cert, nil
// if cert isn't a piv-hybrid certificate, or an error if it is one we can't
// use.
func hybridFromCertificate(cert *x509.Certificate) (*hybridPublicKey, error) {
	var ext *pkix.Extension
	for i, e := range cert.Extensions {
		if e.Id.Equal(oidHybridPublicKey) {
			ext = &cert.Extensions[i]
		}
	}
	if ext == nil {
		return nil, nil
	}
	if !ext.Critical {
		return nil, errors.New("the post-quantum public key extension is not critical")
	}
	oid, pq, err := parseMLDSASPKI(ext.Value)
	if err != nil {
		return nil, err
	}
	alg := hybridForTraditional(oid, cert.PublicKey)
	if alg == nil {
		return nil, fmt.Errorf("unsupported hybrid combination %v with %T", oid, cert.PublicKey)
	}
	return &hybridPublicKey{alg: alg, mldsa: pq, trad: cert.PublicKey}, nil
}

// requiresSealing reports whether the post-quantum seed must be sealed for a
// slot with this PIN policy. piv-hybrid: sealed for "once" and "always",
// plaintext for "never".
func requiresSealing(pp piv.PINPolicy) bool {
	return pp != piv.PINPolicyNever
}

// storeHybridSeed writes the ML-DSA seed to the slot's piv-data object. With
// a sealing PIN policy, the PIN must have been verified on this connection.
func storeHybridSeed(yk *piv.YubiKey, mgmtKey []byte, slot piv.Slot, trad crypto.PublicKey, alg *hybridAlgorithm, seed []byte, pp piv.PINPolicy) error {
	spki, err := x509.MarshalPKIXPublicKey(trad)
	if err != nil {
		return err
	}
	d, err := readSlotData(yk, slot, spki)
	if err != nil {
		return err
	}
	var sealingKey []byte
	if requiresSealing(pp) {
		if sealingKey, err = ensureSealingKey(yk, mgmtKey); err != nil {
			return err
		}
		defer clear(sealingKey)
	}
	der := marshalMLDSASeed(alg.oid, seed)
	defer clear(der)
	if err := d.setHybridKey(der, sealingKey); err != nil {
		return err
	}
	return d.write(yk, mgmtKey)
}

// hybridSeedStatus checks, without unsealing, whether the slot's piv-data
// object holds a post-quantum private key for k. It returns nil if so.
func hybridSeedStatus(yk *piv.YubiKey, slot piv.Slot, k *hybridPublicKey) error {
	spki, err := x509.MarshalPKIXPublicKey(k.trad)
	if err != nil {
		return err
	}
	d, err := readSlotData(yk, slot, spki)
	if err != nil {
		return err
	}
	if d.foreign {
		return errForeignPIVData
	}
	_, err = d.hybridSealed()
	return err
}

// loadHybridKey reads the ML-DSA private key for k from the slot, unsealing
// it if needed (the PIN must then have been verified on this connection), and
// checks that it matches the certificate's public key, as piv-hybrid requires.
// The entry must be sealed exactly when pp requires it.
func loadHybridKey(yk *piv.YubiKey, slot piv.Slot, k *hybridPublicKey, pp piv.PINPolicy) (*mldsa.PrivateKey, error) {
	spki, err := x509.MarshalPKIXPublicKey(k.trad)
	if err != nil {
		return nil, err
	}
	d, err := readSlotData(yk, slot, spki)
	if err != nil {
		return nil, err
	}
	sealed, err := d.hybridSealed()
	if err != nil {
		return nil, err
	}
	// An unknown policy (zero) counts as one that requires sealing: a
	// plaintext seed is only accepted for "never".
	if sealed != requiresSealing(pp) {
		return nil, fmt.Errorf("the post-quantum private key's protection doesn't match the slot's PIN policy %s", pinPolicyName(pp))
	}
	var sealingKey []byte
	if sealed {
		if sealingKey, err = readSealingKey(yk); err != nil {
			return nil, err
		}
		defer clear(sealingKey)
	}
	der, err := d.hybridKey(sealingKey)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	seed, err := parseMLDSASeed(der, k.alg.oid)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	sk, err := mldsa.NewPrivateKey(k.alg.params, seed)
	if err != nil {
		return nil, errHybridKeyInvalid
	}
	if !sk.PublicKey().Equal(k.mldsa) {
		return nil, errors.New("the stored post-quantum private key doesn't match the certificate")
	}
	return sk, nil
}

// hasHybridSeed reports whether the slot's piv-data object holds a hybrid
// entry bound to trad. A plain certificate for such a key means the hybrid
// extension was removed (e.g. by rewriting the certificate with another
// tool), so the key must not be used on its own:
// that would defeat the extension being critical. Errors count as a seed,
// so that an unreadable or malformed object can't unlock the key on its own.
func hasHybridSeed(yk *piv.YubiKey, slot piv.Slot, trad crypto.PublicKey) bool {
	spki, err := x509.MarshalPKIXPublicKey(trad)
	if err != nil {
		return true
	}
	d, err := readSlotData(yk, slot, spki)
	if err != nil {
		return true
	}
	return d.entry(hybridEntry) != nil
}

// hybridPreflight checks, before any key is generated, that a hybrid key can
// be completed in slot: the slot's data object must not belong to another
// application, and if the seed will be sealed, the Iris object must be able
// to hold the sealing key. The PIN must have been verified on this connection.
func hybridPreflight(yk *piv.YubiKey, slot piv.Slot, pp piv.PINPolicy) error {
	b, err := yk.ReadObject(slotDataObject(slot))
	switch {
	case errors.Is(err, piv.ErrNotFound):
	case err != nil:
		return fmt.Errorf("reading slot data object: %w", err)
	case !bytes.HasPrefix(b, []byte(pivDataMagic)):
		return errForeignPIVData
	}
	if requiresSealing(pp) {
		b, err := yk.ReadObject(irisObject)
		switch {
		case errors.Is(err, piv.ErrNotFound):
		case err != nil:
			return fmt.Errorf("reading sealing key: %w", err)
		default:
			if _, _, err := parseIris(b); err != nil {
				return err
			}
		}
	}
	return nil
}
