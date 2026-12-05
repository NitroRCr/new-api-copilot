package risk

import "testing"

func TestNormalizeEmail(t *testing.T) {
	norm, dom, alias, dots := NormalizeEmail("A.B.C+test@GoogleMail.com")
	if norm != "abc@gmail.com" || dom != "gmail.com" || !alias || dots != 2 {
		t.Fatalf("unexpected normalize result: norm=%q dom=%q alias=%v dots=%d", norm, dom, alias, dots)
	}
}

func TestIsDisposableDomain(t *testing.T) {
	if !IsDisposableDomain("mailinator.com") {
		t.Fatal("expected mailinator.com to be disposable")
	}
	if !IsDisposableDomain("sub.yopmail.com") {
		t.Fatal("expected sub.yopmail.com to be disposable")
	}
	if IsDisposableDomain("gmail.com") {
		t.Fatal("expected gmail.com not to be disposable")
	}
}

func TestLooksGibberish(t *testing.T) {
	if !LooksGibberish("xkqzptmwr") {
		t.Fatal("expected consonant-only string to look gibberish")
	}
	if !LooksGibberish("84920174") {
		t.Fatal("expected pure digits to look gibberish")
	}
	if LooksGibberish("alice_dev") {
		t.Fatal("expected normal username not to look gibberish")
	}
}

func TestIPSubnet(t *testing.T) {
	if got := IPSubnet("192.168.10.42"); got != "192.168.10.0/24" {
		t.Fatalf("got %q, want 192.168.10.0/24", got)
	}
}
