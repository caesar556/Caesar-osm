package tools

import (
	"caesar-osm/modules/recon"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type caidaAS struct {
	ASN  string `json:"asn"`
	Name string `json:"asnName"`
	Org  struct {
		Name    string `json:"orgName"`
		Members struct {
			ASNs struct {
				Edges []struct{ Node caidaAS }
			} `json:"asns"`
		} `json:"members"`
	} `json:"organization"`
}

func (t *Tools) caida(ctx context.Context, into any, query string) error {
	b, _ := json.Marshal(map[string]string{"query": query})
	return t.askJSON(ctx, into, "POST", "https://api.asrank.caida.org/v2/graphql", string(b), "Content-Type", "application/json")
}

// srcASN: the networks registered under a name (Jason: bgp.he.net; CAIDA's register can be read by a program), or the network of an address.
func (t *Tools) srcASN(ctx context.Context, m *recon.Map, q string) answer {
	var a answer
	if _, kind := recon.Normal(q); kind == "ip" {
		as, holder, prefix, err := t.network(ctx, q)
		if err != nil {
			return failed("RIPEstat", err)
		}
		if as == "" {
			return answer{status: "empty", text: q + " is in no announced network"}
		}
		return answer{status: "ok", text: fmt.Sprintf("%s is in %s, %s (%s)", q, prefix, as, holder),
			facts: []recon.Fact{{To: q, Kind: "ip"}, {From: q, Rel: "in network", To: as, Kind: "asn", Note: holder}}}
	}
	var r struct {
		Data struct {
			ASNs struct {
				Total int `json:"totalCount"`
				Edges []struct{ Node caidaAS }
			}
			Orgs struct {
				Edges []struct {
					Node struct {
						Name    string `json:"orgName"`
						Members struct {
							ASNs struct{ Edges []struct{ Node caidaAS } }
						}
					}
				}
			} `json:"organizations"`
		}
	}
	name, _ := json.Marshal(q)
	if err := t.caida(ctx, &r, `{ asns(name:`+string(name)+`, first:60){ totalCount edges{ node{ asn asnName organization{ orgName } } } } organizations(name:`+string(name)+`, first:20){ edges{ node{ orgName members{ asns{ edges{ node{ asn asnName } } } } } } } }`); err != nil {
		return failed("CAIDA AS Rank", err)
	}
	seen, other := map[string]bool{}, 0
	var lines []string
	put := func(as, asName, org string) {
		if holder := strings.TrimSpace(asName + " " + org); seen[as] {
		} else if seen[as] = true; !recon.Alike(holder, q) {
			other++ // the search finds "ripe" in "Stripe"
		} else if len(lines) < 25 {
			lines = append(lines, "AS"+as+" "+holder)
			a.facts = append(a.facts, recon.Fact{From: m.Target, Rel: "name matches", To: "AS" + as, Kind: "asn", Note: holder})
		}
	}
	for _, o := range r.Data.Orgs.Edges {
		for _, e := range o.Node.Members.ASNs.Edges {
			put(e.Node.ASN, e.Node.Name, o.Node.Name)
		}
	}
	for _, e := range r.Data.ASNs.Edges {
		put(e.Node.ASN, e.Node.Name, e.Node.Org.Name)
	}
	if len(lines) == 0 {
		return answer{status: "empty", text: fmt.Sprintf("no network is registered under %q. Either all of it is in clouds, or its networks carry another name: dns shows in whose network the mail server is, and that holder's name is the next search", q)}
	}
	a.status, a.text = "ok", fmt.Sprintf("Networks whose name matches %q (a match is no proof):\n%s", q, strings.Join(lines, "\n"))
	if other > 0 {
		a.text += fmt.Sprintf("\n(%d more only hold the letters inside another word)", other)
	}
	return a
}

// srcRelated: the other networks of the same organisation (Jason: asrank.caida.org, T-Mobile and Clearwire).
func (t *Tools) srcRelated(ctx context.Context, m *recon.Map, q string) answer {
	var r struct{ Data struct{ ASN *caidaAS } }
	if err := t.caida(ctx, &r, `{ asn(asn:"`+strings.TrimPrefix(q, "AS")+`"){ asn asnName organization{ orgName members{ asns{ edges{ node{ asn asnName } } } } } } }`); err != nil {
		return failed("CAIDA AS Rank", err)
	}
	if r.Data.ASN == nil {
		return answer{status: "empty", text: q + " is not in CAIDA's data"}
	}
	org := r.Data.ASN.Org.Name
	a := answer{status: "ok", text: q + " " + r.Data.ASN.Name + " belongs to " + cmp.Or(org, "an unnamed organisation"),
		facts: []recon.Fact{{To: q, Kind: "asn", Note: strings.TrimSpace(r.Data.ASN.Name + " " + org)}}}
	n := 0
	for _, e := range r.Data.ASN.Org.Members.ASNs.Edges {
		if as := "AS" + e.Node.ASN; as != q {
			n++
			a.text += "\n" + as + " " + e.Node.Name
			a.facts = append(a.facts, recon.Fact{From: q, Rel: "same organisation as", To: as, Kind: "asn", Note: strings.TrimSpace(e.Node.Name + " " + org)})
		}
	}
	if n == 0 {
		a.text += ", which has no other network"
	}
	return a
}

func (t *Tools) srcRanges(ctx context.Context, m *recon.Map, q string) answer {
	var r struct {
		Data struct{ Prefixes []struct{ Prefix string } }
	}
	if err := t.askJSON(ctx, &r, "GET", "https://stat.ripe.net/data/announced-prefixes/data.json?resource="+q, ""); err != nil {
		return failed("RIPEstat", err)
	}
	var ps []netip.Prefix
	for _, x := range r.Data.Prefixes {
		if p, err := netip.ParsePrefix(x.Prefix); err == nil {
			ps = append(ps, p)
		}
	}
	slices.SortFunc(ps, func(x, y netip.Prefix) int { // larger ones first, IPv4 before IPv6
		return cmp.Or(x.Addr().BitLen()-y.Addr().BitLen(), x.Bits()-y.Bits(), x.Addr().Compare(y.Addr()))
	})
	var top []netip.Prefix
	for _, p := range ps {
		if !slices.ContainsFunc(top, func(o netip.Prefix) bool { return o.Contains(p.Addr()) }) {
			top = append(top, p)
		}
	}
	if len(top) == 0 {
		return answer{status: "empty", text: q + " announces nothing now"}
	}
	a := answer{status: "ok", text: fmt.Sprintf("%s announces %d ranges:", q, len(top)), facts: []recon.Fact{{To: q, Kind: "asn"}}}
	for i, p := range top {
		if i < 60 {
			a.text += " " + p.String()
			a.facts = append(a.facts, recon.Fact{From: q, Rel: "announces", To: p.String(), Kind: "range"})
		}
	}
	return a
}

// network: who announces an address.
func (t *Tools) network(ctx context.Context, ip string) (as, holder, prefix string, err error) {
	var r struct {
		Data struct {
			Resource string
			ASNs     []struct {
				ASN    int
				Holder string
			}
		}
	}
	if err := t.askJSON(ctx, &r, "GET", "https://stat.ripe.net/data/prefix-overview/data.json?resource="+ip, ""); err != nil {
		return "", "", "", err
	}
	if len(r.Data.ASNs) == 0 {
		return "", "", "", nil
	}
	return "AS" + strconv.Itoa(r.Data.ASNs[0].ASN), r.Data.ASNs[0].Holder, r.Data.Resource, nil
}
