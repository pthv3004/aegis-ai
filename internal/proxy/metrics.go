package proxy

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

type Metrics struct {
	RequestsTotal          atomic.Int64
	BlockedTotal           atomic.Int64
	RedactedTotal          atomic.Int64
	OutputDLPBlockedTotal  atomic.Int64
	RateLimitDegradedTotal atomic.Int64
	CacheHitsTotal         atomic.Int64
	LatencyMsSum           atomic.Int64
}

func (m *Metrics) HandleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = fmt.Fprintf(w,
		"# TYPE aegis_gateway_requests_total counter\n"+
			"aegis_gateway_requests_total %d\n"+
			"# TYPE aegis_gateway_blocked_total counter\n"+
			"aegis_gateway_blocked_total %d\n"+
			"# TYPE aegis_gateway_redacted_total counter\n"+
			"aegis_gateway_redacted_total %d\n"+
			"# TYPE aegis_gateway_output_dlp_blocked_total counter\n"+
			"aegis_gateway_output_dlp_blocked_total %d\n"+
			"# TYPE aegis_gateway_ratelimit_degraded_total counter\n"+
			"aegis_gateway_ratelimit_degraded_total %d\n"+
			"# TYPE aegis_gateway_cache_hits_total counter\n"+
			"aegis_gateway_cache_hits_total %d\n"+
			"# TYPE aegis_gateway_latency_ms_sum counter\n"+
			"aegis_gateway_latency_ms_sum %d\n",
		m.RequestsTotal.Load(),
		m.BlockedTotal.Load(),
		m.RedactedTotal.Load(),
		m.OutputDLPBlockedTotal.Load(),
		m.RateLimitDegradedTotal.Load(),
		m.CacheHitsTotal.Load(),
		m.LatencyMsSum.Load(),
	)
}
