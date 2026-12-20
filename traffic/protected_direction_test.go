package traffic

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/google/uuid"
)

// Counts are anonymous joint header-name frequencies. Values are inert placeholders,
// not copies of production data. Do not interpret the counts as login labels.
func TestProtectedHeaderDirection(t *testing.T) {
	tr := protectedTraffic(t, t.TempDir())
	sink := tr.proxy.Addons[0].(*sink)
	var events []ProtectedObservation
	tr.SetProtectedObserver(func(o ProtectedObservation) { events = append(events, o) })
	total := 0
	for _, row := range []struct {
		tagged, cookie, set, auth bool
		count                     int
		want                      string
	}{
		{false, false, false, false, 299, ""},
		{false, false, true, false, 463, ""},
		{false, false, true, true, 5, ""},
		{false, true, false, false, 976, ""},
		{false, true, true, false, 112, ""},
		{true, false, false, false, 159, ""},
		{true, false, true, false, 1655, "response_only"},
		{true, false, true, true, 25, "authorization"},
		{true, true, false, false, 7, "cookie"},
		{true, true, true, false, 32, "cookie"},
	} {
		for range row.count {
			total++
			f := newFlow("fixture.invalid", "GET", "/", nil, nil)
			f.StartTime = time.Now()
			f.Id = uuid.New()
			if row.tagged {
				tr.flowTasks.Store(keyOf(f), "1")
			}
			if row.cookie {
				f.Request.Header["coOkie"] = []string{"theme=demo"}
			}
			if row.set {
				f.Response.Header.Add("Set-Cookie", "lang=demo")
			}
			if row.auth {
				f.Request.Header.Add("Authorization", "synthetic")
			}
			before := len(events)
			sink.Responseheaders(f)
			if row.want == "" {
				if len(events) != before {
					t.Fatal("unattributed or empty record kept")
				}
				continue
			}
			if len(events) != before+1 {
				t.Fatal("missing observation")
			}
			o := events[before]
			if got := db.ObservationKind(o.HasCookie, o.HasAuthorization, o.SetsCookie); got != row.want || o.SetsCookie != row.set {
				t.Fatalf("kind %s, expected %s", got, row.want)
			}
		}
	}
	if total != 3733 || len(events) != 1719 {
		t.Fatal("incorrect distribution")
	}
	counts := map[string]int{}
	for _, o := range events {
		counts[db.ObservationKind(o.HasCookie, o.HasAuthorization, o.SetsCookie)]++
	}
	t.Logf("AV_METRIC anonymous header population n=%d observable=%d response_only=%d cookie=%d authorization=%d composite=%d", total, len(events), counts["response_only"], counts["cookie"], counts["authorization"], counts["composite"])
}

func TestProtectedBlankAndMixedFields(t *testing.T) {
	tr := protectedTraffic(t, t.TempDir())
	sink := tr.proxy.Addons[0].(*sink)
	var events []ProtectedObservation
	tr.SetProtectedObserver(func(o ProtectedObservation) { events = append(events, o) })
	f := newFlow("fixture.invalid", "GET", "/", nil, []byte("fixture"))
	f.Id = uuid.New()
	f.StartTime = time.Now()
	f.Request.Header["Authorization"] = []string{"", " \t"}
	f.Request.Header["Cookie"] = nil
	f.Response.Header["Set-Cookie"] = []string{" "}
	tr.flowTasks.Store(keyOf(f), "1")
	sink.Responseheaders(f)
	if len(events) != 0 {
		t.Fatal("empty headers yielded an observation")
	}
	f.Id = uuid.New()
	tr.flowTasks.Store(keyOf(f), "1")
	f.Request.Header.Add("Authorization", "mock")
	f.Request.Header.Add("Cookie", "lang=demo")
	f.Response.Header.Add("Set-Cookie", "lang=; Max-Age=0")
	sink.Responseheaders(f)
	if len(events) != 1 || !events[0].SetsCookie || !events[0].HasCookie || !events[0].HasAuthorization {
		t.Fatal("mixed fields lost")
	}
	if db.ObservationKind(true, true, true) != "composite" {
		t.Fatal("two request fields not recognized")
	}
}
