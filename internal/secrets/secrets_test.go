package secrets

import "testing"

func TestRoundTrip(t *testing.T) {
	u, err := Unlock("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := u.Encrypt("hunter2")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := u.Decrypt(ct)
	if err != nil {
		t.Fatal(err)
	}
	if pt != "hunter2" {
		t.Errorf("decrypt = %q, want hunter2", pt)
	}
}

func TestWrongPassphrase(t *testing.T) {
	u1, _ := Unlock("right-passphrase")
	ct, err := u1.Encrypt(VerifyToken)
	if err != nil {
		t.Fatal(err)
	}
	u2, _ := Unlock("wrong-passphrase")
	if _, err := u2.Decrypt(ct); err == nil {
		t.Fatal("decrypt with wrong passphrase should fail")
	}
}

func TestEmptyPassphrase(t *testing.T) {
	if _, err := Unlock(""); err == nil {
		t.Fatal("empty passphrase should error")
	}
}

func TestCiphertextHasNoPlaintext(t *testing.T) {
	u, _ := Unlock("pw")
	ct, _ := u.Encrypt("super-secret-value")
	if want := []byte("super-secret-value"); contains(ct, want) {
		t.Fatal("plaintext leaked into ciphertext")
	}
}

func contains(haystack, needle []byte) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}
