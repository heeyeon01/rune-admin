package server

import (
	"context"

	"github.com/CryptoLabInc/rune-admin/vault/internal/crypto"
)

// vaultEngine is the runespace engine surface the handlers depend on. It exists
// so the gRPC handlers can be unit-tested with a fake (observing the recall
// scope passed to Search — the fail-OPEN sentinel regression, plan §0/§6-D5)
// without a live runespace. *crypto.Engine satisfies it as written (keys.go),
// so production wiring in daemon.go is unchanged.
type vaultEngine interface {
	Insert(ctx context.Context, vec []float32, sealedMeta string, filterTags ...string) (string, error)
	Search(ctx context.Context, vec []float32, topK int, filterScope ...string) ([]crypto.SearchHit, error)
	GetTagStats(ctx context.Context, tags []string) ([]crypto.TagStat, error)
	PurgeTag(ctx context.Context, tag string) (crypto.PurgeResult, error)
	Close() error
}
