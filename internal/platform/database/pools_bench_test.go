package database

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// BenchmarkPoolChurn models workspace cache churn against a single disposable
// database. It does not replace a benchmark of independent physical databases.
func BenchmarkPoolChurn(b *testing.B) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		b.Skip("requires disposable PostgreSQL")
	}
	for _, n := range []int{100, 1000} {
		b.Run(fmt.Sprintf("workspaces_%d", n), func(b *testing.B) {
			ctx := context.Background()
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				pools := make([]*pgxpool.Pool, 0, 32)
				for j := 0; j < n; j++ {
					if len(pools) == 32 {
						pools[0].Close()
						pools = pools[1:]
					}
					c, err := pgxpool.ParseConfig(dsn)
					if err != nil {
						b.Fatal("invalid configuration")
					}
					c.MaxConns = 4
					c.MinConns = 0
					pool, err := pgxpool.NewWithConfig(ctx, c)
					if err != nil {
						b.Fatal("pool failed")
					}
					if err = pool.Ping(ctx); err != nil {
						b.Fatal("ping failed")
					}
					pools = append(pools, pool)
				}
				for _, p := range pools {
					p.Close()
				}
			}
			b.StopTimer()
			runtime.GC()
			runtime.ReadMemStats(&after)
			b.ReportMetric(float64(after.TotalAlloc-before.TotalAlloc)/float64(b.N), "allocated-bytes/run")
			b.ReportMetric(32, "max-cached-pools")
		})
	}
}
