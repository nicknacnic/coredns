package aidrr

import (
    "github.com/coredns/caddy"
    "github.com/coredns/coredns/core/dnsserver"
    "github.com/coredns/coredns/plugin"
)

// We register as a normal CoreDNS plugin so the package is imported into the build,
// and init() (in aid.go) runs.
func init() { plugin.Register("aidrr", setup) }

func setup(c *caddy.Controller) error {
    c.Next() // consume "aidrr"
    dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
        return AidRR{Next: next}
    })
    return nil
}
