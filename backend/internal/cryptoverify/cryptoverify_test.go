package cryptoverify

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type fixture struct {
	Nonce, KeyID, SpkiA, X, Y, SigA, SigB, SpkiB, SpkiP384, DocHash, DocSigA, DocSigB string
}

func load(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/pop_fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Nonce    string `json:"nonce"`
		KeyID    string `json:"keyId"`
		SpkiA    string `json:"spkiA"`
		X        string `json:"x"`
		Y        string `json:"y"`
		SigA     string `json:"sigA"`
		SigB     string `json:"sigB"`
		SpkiB    string `json:"spkiB"`
		SpkiP384 string `json:"spkiP384"`
		DocHash  string `json:"docHash"`
		DocSigA  string `json:"docSigA"`
		DocSigB  string `json:"docSigB"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return fixture{f.Nonce, f.KeyID, f.SpkiA, f.X, f.Y, f.SigA, f.SigB, f.SpkiB, f.SpkiP384, f.DocHash, f.DocSigA, f.DocSigB}
}

func dec(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseSPKIMatchesWebCrypto(t *testing.T) {
	f := load(t)
	k, err := ParseSPKI(dec(t, f.SpkiA))
	if err != nil {
		t.Fatal(err)
	}
	if k.KeyID != f.KeyID {
		t.Errorf("KeyID Go %s != KeyID browser %s", k.KeyID, f.KeyID)
	}
	if k.JWK["x"] != f.X || k.JWK["y"] != f.Y {
		t.Error("koordinat JWK turunan Go berbeda dengan JWK dari Web Crypto")
	}
}

func TestVerifySignatureFromWebCrypto(t *testing.T) {
	f := load(t)
	k, _ := ParseSPKI(dec(t, f.SpkiA))
	msg := PublishMessage(f.Nonce, k.KeyID)
	if !VerifyP1363(k.Pub, msg, dec(t, f.SigA)) {
		t.Fatal("signature sah dari Web Crypto harus lolos di Go")
	}
}

func TestVerifyRejects(t *testing.T) {
	f := load(t)
	k, _ := ParseSPKI(dec(t, f.SpkiA))
	good := dec(t, f.SigA)
	msg := PublishMessage(f.Nonce, k.KeyID)

	if VerifyP1363(k.Pub, PublishMessage(f.Nonce+"0", k.KeyID), good) {
		t.Error("pesan berbeda harus ditolak")
	}
	if VerifyP1363(k.Pub, msg, dec(t, f.SigB)) {
		t.Error("signature milik kunci lain harus ditolak")
	}
	flipped := append([]byte{}, good...)
	flipped[10] ^= 0x01
	if VerifyP1363(k.Pub, msg, flipped) {
		t.Error("signature yang diubah 1 bit harus ditolak")
	}
	if VerifyP1363(k.Pub, msg, good[:63]) || VerifyP1363(k.Pub, msg, append(good, 0)) {
		t.Error("panjang signature selain 64 byte harus ditolak")
	}
	if VerifyP1363(k.Pub, msg, make([]byte, 64)) {
		t.Error("signature nol harus ditolak")
	}
}

func TestParseSPKIRejects(t *testing.T) {
	f := load(t)
	if _, err := ParseSPKI(dec(t, f.SpkiP384)); err == nil {
		t.Error("kurva P-384 harus ditolak")
	}
	good := dec(t, f.SpkiA)
	for name, in := range map[string][]byte{
		"kosong":        {},
		"sampah":        []byte("bukan-der"),
		"terpotong":     good[:len(good)-1],
		"data berlebih": append(append([]byte{}, good...), 0x00),
	} {
		if _, err := ParseSPKI(in); err == nil {
			t.Errorf("%s harus ditolak", name)
		}
	}
}

func TestVerifyDocumentDigestFromWebCrypto(t *testing.T) {
	f := load(t)
	k, _ := ParseSPKI(dec(t, f.SpkiA))
	digest, err := hex.DecodeString(f.DocHash)
	if err != nil {
		t.Fatal(err)
	}
	// Web Crypto menandatangani byte dokumen; Go memverifikasi cukup dengan hash-nya.
	if !VerifyDigestP1363(k.Pub, digest, dec(t, f.DocSigA)) {
		t.Fatal("signature dokumen dari Web Crypto harus lolos pada level digest")
	}
	changed := append([]byte{}, digest...)
	changed[0] ^= 0x01
	if VerifyDigestP1363(k.Pub, changed, dec(t, f.DocSigA)) {
		t.Error("hash yang berbeda 1 bit harus ditolak")
	}
	if VerifyDigestP1363(k.Pub, digest, dec(t, f.DocSigB)) {
		t.Error("signature kunci lain harus ditolak")
	}
	if VerifyDigestP1363(k.Pub, digest[:31], dec(t, f.DocSigA)) {
		t.Error("digest bukan 32 byte harus ditolak")
	}
}
