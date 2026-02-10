package aidrr

import (
    "context"

    "github.com/coredns/coredns/plugin"
    "github.com/miekg/dns"
)

// AidRR is a no-op plugin whose only purpose is to ensure the package is linked
// and our init() registration of the AID RR type runs.
type AidRR struct {
    Next plugin.Handler
}

func (a AidRR) Name() string { return "aidrr" }

func (a AidRR) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
    return plugin.NextOrFailure(a.Name(), a.Next, ctx, w, r)
}
