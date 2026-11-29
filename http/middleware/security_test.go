package middleware

import "testing"

func TestPeerKeyGroupsIPv6ByNetwork(t *testing.T) {
	for address, want := range map[string]string{
		"203.0.113.9:4431":                    "203.0.113.9",
		"203.0.113.9":                         "203.0.113.9",
		"[::ffff:203.0.113.9]:80":             "203.0.113.9",
		"[2001:db8:1:2:aaaa::1]:443":          "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff:ffff:ffff:1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:443":               "2001:db8:1:3::/64",
		"not-an-address":                      "not-an-address",
	} {
		if got := PeerKey(address); got != want {
			t.Errorf("PeerKey(%q) = %q, want %q", address, got, want)
		}
	}
}

func TestAccountKeyNormalisesWithoutLeakingTheAddress(t *testing.T) {
	a := AccountKey("Org.Example.test", " Member@Example.test ")
	if a != AccountKey("org.example.test", "member@example.test") {
		t.Fatal("case or spacing changed the account key")
	}
	if a == AccountKey("other.example.test", "member@example.test") {
		t.Fatal("hosts share one account budget")
	}
	if len(a) != 64 {
		t.Fatalf("key %q is not a digest", a)
	}
}
