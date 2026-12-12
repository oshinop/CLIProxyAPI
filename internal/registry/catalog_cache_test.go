package registry

import (
	"context"
	"slices"
	"testing"
)

func TestCatalogRefreshWithoutPreviousCatalogNotifiesEveryProvider(t *testing.T) {
	original := getModels()
	refreshCallbackMu.Lock()
	previousCallback, previousPending := refreshCallback, pendingRefreshChanges
	pendingRefreshChanges = nil
	var notifications [][]string
	refreshCallback = func(providers []string) { notifications = append(notifications, providers) }
	refreshCallbackMu.Unlock()
	t.Cleanup(func() {
		refreshCallbackMu.Lock()
		refreshCallback, pendingRefreshChanges = previousCallback, previousPending
		refreshCallbackMu.Unlock()
		modelsCatalogStore.mu.Lock()
		modelsCatalogStore.data = original
		modelsCatalogStore.mu.Unlock()
	})

	modelsCatalogStore.mu.Lock()
	modelsCatalogStore.data = nil
	modelsCatalogStore.mu.Unlock()

	u := &catalogUpdater{
		fetch:   func(context.Context, string) ([]byte, error) { return embeddedModelsJSON, nil },
		publish: publishCatalogBytes,
	}
	u.refresh(context.Background(), "test", 0)
	if len(notifications) != 1 || !slices.Contains(notifications[0], "claude") || !slices.Contains(notifications[0], "codex") {
		t.Fatalf("first catalog notifications = %v, want one notification naming claude and codex", notifications)
	}

	u.refresh(context.Background(), "test", 0)
	if len(notifications) != 1 {
		t.Fatalf("unchanged catalog notified again: %v", notifications)
	}
}
