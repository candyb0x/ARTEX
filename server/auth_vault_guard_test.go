package server

import (
	"github.com/Autumn-27/artex/traffic"
	"testing"
)

func TestVaultPrivateRoutes(t *testing.T) {
	for _, pattern := range []string{"GET /api/traffic", "GET /api/traffic/blob", "POST /api/traffic/replay", "GET /api/exploration/findings/{id}/traffic/{binding_id}/body", "GET /api/tasks/{id}/credentials", "POST /api/tasks/{id}/archive", "POST /api/task-archives/{id}/restore", "GET /api/llm/records"} {
		if !hiddenInVault(pattern) {
			t.Fatal(pattern)
		}
	}
	if hiddenInVault("GET /api/tasks/{id}/auth-sessions") {
		t.Fatal("vault blocked")
	}
}
func TestVaultObservationBounded(t *testing.T) {
	v := vaultService{enabled: true, isolated: true, observations: make(chan traffic.ProtectedObservation, 1)}
	v.observe(traffic.ProtectedObservation{})
	v.observe(traffic.ProtectedObservation{})
	if v.dropped.Load() != 1 {
		t.Fatal("queue overflow was not recorded")
	}
}
