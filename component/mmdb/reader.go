package mmdb

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/log"
	"github.com/oschwald/maxminddb-golang"
)

type geoip2Country struct {
	Country struct {
		IsoCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type IPReader struct {
	*maxminddb.Reader
	databaseType
}

type ASNReader struct {
	*maxminddb.Reader
}

type GeoLite2 struct {
	AutonomousSystemNumber       uint32 `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

type IPInfo struct {
	ASN  string `maxminddb:"asn"`
	Name string `maxminddb:"name"`
}

const (
	geoLiteASN = "GeoLite2-ASN"
	dbipASN    = "DBIP-ASN-Lite (compat=GeoLite2-ASN)"
	ipInfoASN  = "ipinfo generic_asn_free.mmdb"
)

func (r ASNReader) CanEnumerate(asn string) bool {
	switch r.Metadata.DatabaseType {
	case geoLiteASN, dbipASN:
		// LookupASN also returns "0" for addresses absent from the database.
		return asn != "0"
	case ipInfoASN:
		return true
	}
	return false
}

func (r IPReader) LookupCode(ipAddress net.IP) []string {
	return r.codes(func(v any) { _ = r.Lookup(ipAddress, v) })
}

func NewIPReader(db *maxminddb.Reader) IPReader {
	r := IPReader{Reader: db}
	switch db.Metadata.DatabaseType {
	case "sing-geoip":
		r.databaseType = typeSing
	case "Meta-geoip0":
		r.databaseType = typeMetaV0
	}
	return r
}

func (r IPReader) codes(decode func(any)) []string {
	switch r.databaseType {
	case typeMaxmind:
		var country geoip2Country
		decode(&country)
		if country.Country.IsoCode == "" {
			return []string{}
		}
		return []string{strings.ToLower(country.Country.IsoCode)}

	case typeSing:
		var code string
		decode(&code)
		if code == "" {
			return []string{}
		}
		return []string{code}

	case typeMetaV0:
		var record any
		decode(&record)
		switch record := record.(type) {
		case string:
			return []string{record}
		case []any: // lookup returned type of slice is []any
			result := make([]string, 0, len(record))
			for _, item := range record {
				result = append(result, item.(string))
			}
			return result
		}
		return []string{}

	default:
		panic(fmt.Sprint("unknown geoip database type:", r.databaseType))
	}
}

func (r ASNReader) LookupASN(ip net.IP) (string, string) {
	return r.asn(func(v any) { _ = r.Lookup(ip, v) })
}

func (r ASNReader) asn(decode func(any)) (string, string) {
	switch r.Metadata.DatabaseType {
	case geoLiteASN, dbipASN:
		var result GeoLite2
		decode(&result)
		return fmt.Sprint(result.AutonomousSystemNumber), result.AutonomousSystemOrganization
	case ipInfoASN:
		var result IPInfo
		decode(&result)
		if len(result.ASN) >= 2 {
			return result.ASN[2:], result.Name
		}
	default:
		log.Warnln("Unsupported ASN type: %s", r.Metadata.DatabaseType)
	}
	return "", ""
}

func (r IPReader) NetworksForCodes(codes map[string]bool, add func(netip.Prefix) error) error {
	return networks(r.Reader, func(decode func(any)) bool {
		for _, code := range r.codes(decode) {
			if codes[code] {
				return true
			}
		}
		return false
	}, add)
}

func (r ASNReader) NetworksForASNs(asns map[string]bool, add func(netip.Prefix) error) error {
	return networks(r.Reader, func(decode func(any)) bool {
		asn, _ := r.asn(decode)
		return asns[asn]
	}, add)
}

func networks(db *maxminddb.Reader, matches func(func(any)) bool, add func(netip.Prefix) error) error {
	it := db.Networks(maxminddb.SkipAliasedNetworks)
	var n *net.IPNet
	var err error
	decode := func(v any) { n, err = it.Network(v) }
	for it.Next() {
		match := matches(decode)
		if err != nil {
			return err
		}
		if match {
			ip, _ := netip.AddrFromSlice(n.IP)
			bits, _ := n.Mask.Size()
			if err := add(netip.PrefixFrom(ip, bits)); err != nil {
				return err
			}
		}
	}
	return it.Err()
}
