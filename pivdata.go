// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

// This file implements C2SP piv-data (application data objects on PIV tokens,
// optionally sealed with a PIN-protected key) and the piv-hybrid entry that
// holds the post-quantum half of a hybrid key.
//
// https://github.com/C2SP/C2SP/blob/deaefb51e21f85c1ba769f423e1fcaf967602b9e/piv-data.md
// https://github.com/C2SP/C2SP/blob/deaefb51e21f85c1ba769f423e1fcaf967602b9e/piv-hybrid.md

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
)

const (
	pivDataMagic = "c2sp.org/piv-data"
	hybridEntry  = "c2sp.org/piv-hybrid"
	irisObject   = 0x5fc121

	entryPlaintext = 0x00
	entrySealed    = 0x01
)

var (
	errForeignPIVData   = errors.New("the slot's data object was not written for piv-data and won't be overwritten")
	errNoHybridKey      = errors.New("no post-quantum private key is stored for this slot")
	errInvalidPIVData   = errors.New("invalid piv-data object")
	errNoSealingKey     = errors.New("the sealing key is not available")
	errHybridKeyInvalid = errors.New("the stored post-quantum private key is invalid")
	errSealingKeyRace   = errors.New("the sealing key read back differs from the one written: another tool may be provisioning this YubiKey at the same time")
)

// slotDataObject returns the ID of the piv-data object associated with slot.
func slotDataObject(slot piv.Slot) uint32 {
	return 0x5fa100 | slot.Key
}

type pivDataEntry struct {
	name  string
	kind  byte
	value []byte
}

// slotData is a slot-associated piv-data object.
type slotData struct {
	objectID uint32
	binding  [32]byte
	entries  []pivDataEntry
	// foreign is set if the object exists but isn't a piv-data object. It
	// says nothing about this key, and isn't ours to overwrite.
	foreign bool
}

// spkiBinding returns the binding for a slot's public key: the SHA-256 of its
// DER SubjectPublicKeyInfo, with EC points uncompressed and named curves, as
// produced by x509.MarshalPKIXPublicKey.
func spkiBinding(spkiDER []byte) [32]byte {
	return sha256.Sum256(spkiDER)
}

// readSlotData reads the slot's object. A missing object, or one bound to a
// different public key, yields an empty object that may be written over.
func readSlotData(yk *piv.YubiKey, slot piv.Slot, spkiDER []byte) (*slotData, error) {
	d := &slotData{objectID: slotDataObject(slot), binding: spkiBinding(spkiDER)}
	b, err := yk.ReadObject(d.objectID)
	if errors.Is(err, piv.ErrNotFound) {
		return d, nil
	} else if err != nil {
		return nil, fmt.Errorf("reading slot data object: %w", err)
	}
	return d, d.parse(b)
}

func (d *slotData) parse(b []byte) error {
	d.entries = nil
	if !bytes.HasPrefix(b, []byte(pivDataMagic)) {
		// Even an empty object was written by someone, and not for us.
		d.foreign = true
		return nil
	}
	b = b[len(pivDataMagic):]
	if len(b) < 32 {
		return errInvalidPIVData
	}
	if !bytes.Equal(b[:32], d.binding[:]) {
		// Left behind by another key in this slot: doesn't apply to this key.
		return nil
	}
	b = b[32:]
	var entries []pivDataEntry
	for len(b) > 0 {
		nameLen := int(b[0])
		b = b[1:]
		if nameLen == 0 || len(b) < nameLen+3 {
			return errInvalidPIVData
		}
		name := b[:nameLen]
		for _, c := range name {
			if c < 0x21 || c > 0x7e {
				return errInvalidPIVData
			}
		}
		kind := b[nameLen]
		valueLen := int(binary.BigEndian.Uint16(b[nameLen+1:]))
		b = b[nameLen+3:]
		if len(b) < valueLen {
			return errInvalidPIVData
		}
		for _, e := range entries {
			if e.name == string(name) {
				return errInvalidPIVData
			}
		}
		entries = append(entries, pivDataEntry{
			name:  string(name),
			kind:  kind,
			value: bytes.Clone(b[:valueLen]),
		})
		b = b[valueLen:]
	}
	if len(entries) == 0 {
		return errInvalidPIVData
	}
	d.entries = entries
	return nil
}

func (d *slotData) encode() ([]byte, error) {
	b := append([]byte(pivDataMagic), d.binding[:]...)
	for _, e := range d.entries {
		if len(e.name) == 0 || len(e.name) > 255 || len(e.value) > 0xffff {
			return nil, errInvalidPIVData
		}
		b = append(b, byte(len(e.name)))
		b = append(b, e.name...)
		b = append(b, e.kind)
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.value)))
		b = append(b, e.value...)
	}
	return b, nil
}

func (d *slotData) write(yk *piv.YubiKey, mgmtKey []byte) error {
	if d.foreign {
		return errForeignPIVData
	}
	b, err := d.encode()
	if err != nil {
		return err
	}
	return yk.WriteObject(mgmtKey, d.objectID, b)
}

func (d *slotData) entry(name string) *pivDataEntry {
	for i := range d.entries {
		if d.entries[i].name == name {
			return &d.entries[i]
		}
	}
	return nil
}

// aad is the additional data for a sealed entry: the object ID, the binding,
// and the entry name.
func (d *slotData) aad(name string) []byte {
	aad := []byte{byte(d.objectID >> 16), byte(d.objectID >> 8), byte(d.objectID)}
	aad = append(aad, d.binding[:]...)
	return append(aad, name...)
}

// hybridSealed reports whether the hybrid entry is sealed.
func (d *slotData) hybridSealed() (bool, error) {
	e := d.entry(hybridEntry)
	switch {
	case e == nil:
		return false, errNoHybridKey
	case e.kind == entryPlaintext:
		return false, nil
	case e.kind == entrySealed:
		return true, nil
	}
	return false, fmt.Errorf("unsupported piv-data entry type %d", e.kind)
}

// hybridKey returns the plaintext of the hybrid entry, unsealing it with
// sealingKey if needed.
func (d *slotData) hybridKey(sealingKey []byte) ([]byte, error) {
	e := d.entry(hybridEntry)
	if e == nil {
		return nil, errNoHybridKey
	}
	switch e.kind {
	case entryPlaintext:
		return bytes.Clone(e.value), nil
	case entrySealed:
		if sealingKey == nil {
			return nil, errNoSealingKey
		}
		aead, err := newSealingAEAD(sealingKey)
		if err != nil {
			return nil, err
		}
		if len(e.value) < aead.NonceSize() {
			return nil, errHybridKeyInvalid
		}
		nonce, ct := e.value[:aead.NonceSize()], e.value[aead.NonceSize():]
		pt, err := aead.Open(nil, nonce, ct, d.aad(hybridEntry))
		if err != nil {
			return nil, errHybridKeyInvalid
		}
		return pt, nil
	}
	return nil, fmt.Errorf("unsupported piv-data entry type %d", e.kind)
}

// setHybridKey stores value as the hybrid entry, sealed if sealingKey is not
// nil. Other entries are preserved.
func (d *slotData) setHybridKey(value, sealingKey []byte) error {
	if e := d.entry(hybridEntry); e != nil && e.kind > entrySealed {
		// A reserved type belongs to a future specification.
		return fmt.Errorf("unsupported piv-data entry type %d", e.kind)
	}
	kind := byte(entryPlaintext)
	if sealingKey != nil {
		aead, err := newSealingAEAD(sealingKey)
		if err != nil {
			return err
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		value = aead.Seal(nonce, nonce, value, d.aad(hybridEntry))
		kind = entrySealed
	}
	var entries []pivDataEntry
	for _, e := range d.entries {
		if e.name != hybridEntry {
			entries = append(entries, e)
		}
	}
	d.entries = append(entries, pivDataEntry{name: hybridEntry, kind: kind, value: value})
	return nil
}

func newSealingAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errNoSealingKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// readSealingKey returns the sealing key from the Iris object. The PIN must
// have been verified on this connection. With PIN policy "always", call it
// only after the private key operation, which must immediately follow VERIFY.
func readSealingKey(yk *piv.YubiKey) ([]byte, error) {
	b, err := yk.ReadObject(irisObject)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, errNoSealingKey
	} else if err != nil {
		return nil, fmt.Errorf("reading sealing key: %w", err)
	}
	_, key, err := parseIris(b)
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, errNoSealingKey
	}
	return key, nil
}

// ensureSealingKey returns the sealing key, generating and storing it if the
// Iris object has none. The PIN must have been verified on this connection.
// The sealing key is never replaced, as that would make existing sealed
// entries unreadable.
func ensureSealingKey(yk *piv.YubiKey, mgmtKey []byte) ([]byte, error) {
	b, err := yk.ReadObject(irisObject)
	var fields []byte
	switch {
	case errors.Is(err, piv.ErrNotFound):
	case err != nil:
		return nil, fmt.Errorf("reading sealing key: %w", err)
	default:
		var key []byte
		fields, key, err = parseIris(b)
		if err != nil {
			return nil, err
		}
		if key != nil {
			return key, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	fields = append(fields, 0xc1, 32)
	fields = append(fields, key...)
	enc := append([]byte{0xe1}, berLength(len(fields))...)
	enc = append(enc, fields...)
	defer clear(fields)
	defer clear(enc)
	if err := yk.WriteObject(mgmtKey, irisObject, enc); err != nil {
		clear(key)
		return nil, fmt.Errorf("storing sealing key: %w", err)
	}
	// Read it back. If another tool wrote its
	// own sealing key in the meantime, one of the two keys is lost. Don't
	// retry: the other tool may already have sealed an entry with its key.
	// This doesn't catch a write that lands after the read-back.
	got, err := yk.ReadObject(irisObject)
	if err != nil || !bytes.Equal(got, enc) {
		clear(key)
		clear(got)
		return nil, errSealingKeyRace
	}
	clear(got)
	return key, nil
}

// parseIris parses the Iris object: E1 len { C1 20 key, other tags... }.
// It returns the other tags (to be preserved) and the key, if present. An
// object without an E1 tag can't hold a sealing key, so it's an error.
func parseIris(b []byte) (others, key []byte, err error) {
	if len(b) == 0 || b[0] != 0xe1 {
		return nil, nil, errors.New("the Cardholder Iris Images object is used by another application")
	}
	inner, rest, err := berValue(b[1:])
	if err != nil || len(rest) != 0 {
		return nil, nil, errInvalidPIVData
	}
	for len(inner) > 0 {
		// Reserved fields may use the BER high-tag-number form, where the
		// tag continues in bytes with the top bit set. Skip over it, so the
		// field is preserved as written.
		tagLen := 1
		if inner[0]&0x1f == 0x1f {
			for {
				if tagLen >= len(inner) {
					return nil, nil, errInvalidPIVData
				}
				c := inner[tagLen]
				tagLen++
				if c&0x80 == 0 {
					break
				}
			}
		}
		v, r, err := berValue(inner[tagLen:])
		if err != nil {
			return nil, nil, errInvalidPIVData
		}
		if tagLen == 1 && inner[0] == 0xc1 {
			if len(v) != 32 || key != nil {
				return nil, nil, errInvalidPIVData
			}
			key = bytes.Clone(v)
		} else {
			others = append(others, inner[:len(inner)-len(r)]...)
		}
		inner = r
	}
	return others, key, nil
}

// berValue parses a BER definite length followed by the value.
func berValue(b []byte) (value, rest []byte, err error) {
	if len(b) == 0 {
		return nil, nil, errInvalidPIVData
	}
	n, hdr := int(b[0]), 1
	switch {
	case b[0] < 0x80:
	case b[0] == 0x81 && len(b) >= 2:
		n, hdr = int(b[1]), 2
	case b[0] == 0x82 && len(b) >= 3:
		n, hdr = int(binary.BigEndian.Uint16(b[1:])), 3
	default:
		return nil, nil, errInvalidPIVData
	}
	if len(b) < hdr+n {
		return nil, nil, errInvalidPIVData
	}
	return b[hdr : hdr+n], b[hdr+n:], nil
}

func berLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	default:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
}
