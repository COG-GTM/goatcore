package access

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"github.com/usareur-af/goatcore/ops/goat-zenoh-portal/internal/peername"
)

func TestMatchLongestKeyInSetAgreesWithMatchLongestKey(t *testing.T) {
	keys := []string{"", "ada", "ada-smith", "sam", "sam-baxter", "sam-baxter-1", "x", "a-b-c", "zz-"}
	set := map[string]struct{}{}
	maxLen := 0
	for _, k := range keys {
		if k != "" {
			set[k] = struct{}{}
			maxLen = max(maxLen, len(k))
		}
	}
	names := []string{
		"", "peer-", "peer--", "ada-smith-site", "peer-ada-smith-galaxy-2000-01-01",
		"peer-ada-galaxy", "peer-ada", "peer-adam-galaxy", "peer-sam-baxter-1-site",
		"peer-sam-baxter-10-site", "peer-x-", "peer-a-b-c-d", "peer-zz--q", "machine-sam-baxter",
		"peer-sam-baxter-1-" + strings.Repeat("-", 10000), "peer-" + strings.Repeat("a-", 10000),
	}
	rng := rand.New(rand.NewSource(1))
	alphabet := []string{"a", "b", "c", "-", "ada", "sam", "baxter", "1", "smith", "x", "z"}
	for i := 0; i < 20000; i++ {
		n := "peer-"
		for j := rng.Intn(8); j >= 0; j-- {
			n += alphabet[rng.Intn(len(alphabet))]
		}
		names = append(names, n)
	}
	for _, n := range names {
		want := peername.MatchLongestKey(n, keys)
		if got := matchLongestKeyInSet(n, set, maxLen); got != want {
			t.Fatalf("matchLongestKeyInSet(%q) = %q, want %q", n, got, want)
		}
	}
}

func peerHandleSources(n int) Sources {
	s := Sources{}
	for i := 0; i < n; i++ {
		h := fmt.Sprintf("member-%d", i)
		s.Roster = append(s.Roster, RosterEntry{Handle: h, Type: "person", Org: "zagros", Status: "active", EmailHash: EmailHash(h + "@example.org")})
		s.Identities = append(s.Identities, IdentityIn{ID: fmt.Sprintf("id-%d", i), Email: h + "@example.org", Vendor: "zagros"})
		s.Peers = append(s.Peers, PeerIn{ID: fmt.Sprintf("p%d", i), Name: peername.Mint(h, "zagros", "site", "2000-01-01"), Connected: i%2 == 0, LastSeenUnix: int64(i)})
	}
	return s
}

func BenchmarkAssemblePeerHandles(b *testing.B) {
	for _, n := range []int{250, 1000, 4000} {
		s := peerHandleSources(n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				Assemble(s)
			}
		})
	}
}
