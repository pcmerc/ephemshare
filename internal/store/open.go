package store

import (
	"context"
	"fmt"
	"time"
)

// Open returns the Store for driver: memory, sqlite, redis, mysql or postgres.
func Open(ctx context.Context, driver, dsn string, retention time.Duration) (Store, error) {
	switch driver {
	case "memory":
		return NewMemory(), nil
	case "sqlite", "mysql", "postgres":
		return OpenSQL(ctx, driver, dsn)
	case "redis":
		return OpenRedis(ctx, dsn, retention)
	default:
		return nil, fmt.Errorf("unknown database driver %q (want memory, sqlite, redis, mysql or postgres)", driver)
	}
}
