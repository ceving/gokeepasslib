package gokeepasslib

import (
	"bytes"
	"reflect"
	"testing"
)

// The example file was converted from Argon2d to Argon2id and saved again by
// KeePassXC, which keeps the key derivation function
func TestDecodeArgon2idFileHasArgon2idHeader(t *testing.T) {
	db := decodeDatabase(t, "tests/kdbx4/example-chacha-argon2id.kdbx", examplePassword)
	if !reflect.DeepEqual(db.Header.FileHeaders.KdfParameters.UUID, KdfArgon2id) {
		t.Fatalf("KDF is %x, not Argon2id", db.Header.FileHeaders.KdfParameters.UUID)
	}
}

func TestEncodeArgon2idRoundTrip(t *testing.T) {
	db := NewDatabase(WithDatabaseKDBXVersion4())
	db.Header.FileHeaders.KdfParameters.UUID = KdfArgon2id
	db.Credentials = NewPasswordCredentials(password)
	entry := NewEntry()
	entry.Values = append(entry.Values, ValueData{Key: "Title", Value: V{Content: "Argon2id"}})
	db.Content.Root.Groups[0].Entries = append(db.Content.Root.Groups[0].Entries, entry)
	if err := db.LockProtectedEntries(); err != nil {
		t.Fatal(err)
	}

	var buffer bytes.Buffer
	if err := NewEncoder(&buffer).Encode(db); err != nil {
		t.Fatalf("Failed to encode: %s", err)
	}

	decoded := NewDatabase()
	decoded.Credentials = NewPasswordCredentials(password)
	if err := NewDecoder(bytes.NewReader(buffer.Bytes())).Decode(decoded); err != nil {
		t.Fatalf("Failed to decode: %s", err)
	}
	if !reflect.DeepEqual(decoded.Header.FileHeaders.KdfParameters.UUID, KdfArgon2id) {
		t.Fatalf("KDF is %x after the round trip, not Argon2id", decoded.Header.FileHeaders.KdfParameters.UUID)
	}
	entries := decoded.Content.Root.Groups[0].Entries
	if len(entries) != 2 || entries[1].GetTitle() != "Argon2id" {
		t.Fatalf("Entries after the round trip: %d", len(entries))
	}

	decoded = NewDatabase()
	decoded.Credentials = NewPasswordCredentials(anotherPassword)
	if err := NewDecoder(bytes.NewReader(buffer.Bytes())).Decode(decoded); err == nil {
		t.Fatal("Decoding with a wrong password succeeded")
	}
}

// Argon2d and Argon2id must not be mixed up, they derive different keys from
// the same parameters
func TestArgon2VariantsDeriveDifferentKeys(t *testing.T) {
	keys := map[string][]byte{}
	for name, uuid := range map[string][]byte{"Argon2d": KdfArgon2, "Argon2id": KdfArgon2id} {
		db := NewDatabase(WithDatabaseKDBXVersion4())
		db.Header.FileHeaders.KdfParameters.UUID = uuid
		key, err := NewPasswordCredentials(password).buildTransformedKey(db)
		if err != nil {
			t.Fatalf("%s: %s", name, err)
		}
		keys[name] = key
	}
	if bytes.Equal(keys["Argon2d"], keys["Argon2id"]) {
		t.Fatal("Argon2d and Argon2id derived the same key")
	}
}
