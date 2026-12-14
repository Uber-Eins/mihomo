package provider

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/geodata"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

const (
	domainFile    = "domain.mrs"
	ipFile        = "ipcidr.mrs"
	classicalFile = "classical.txt"
	metadataFile  = "fingerprint.json"
)

// Keep the individual fingerprints so cache hits need not expand classical
// providers to rediscover their transitive dependencies.
type cacheMetadata struct {
	Payload       string
	Providers     map[string]string
	GeoSite       string
	GeoIP         string
	ASN           string
	DroppedParams bool
}

type compressSource struct {
	behavior P.RuleBehavior
	format   P.RuleFormat
	data     []byte
	inline   []string
}

func readSource(provider P.RuleProvider) (compressSource, error) {
	switch p := provider.(type) {
	case *InlineProvider:
		return compressSource{behavior: p.Behavior(), inline: p.payload}, nil
	case *RuleSetProvider:
		if fallback := p.fallback.Load(); fallback != nil {
			return compressSource{behavior: p.Behavior(), inline: *fallback}, nil
		}
		data, err := os.ReadFile(p.Vehicle().Path())
		return compressSource{behavior: p.Behavior(), format: p.format, data: data}, err
	default:
		return compressSource{}, errors.New("missing or unsupported rule provider")
	}
}

func (s compressSource) hash() string {
	h := sha256.New()
	if s.data != nil {
		fmt.Fprintf(h, "%s:%s:", s.behavior, s.format)
		h.Write(s.data)
	} else {
		fmt.Fprintf(h, "%s:inline:", s.behavior)
		for _, line := range s.inline {
			io.WriteString(h, line)
			h.Write([]byte{0})
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func geoHash(init func() error, path func() string) (string, error) {
	if err := init(); err != nil {
		return "", err
	}
	f, err := os.Open(path())
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return fmt.Sprintf("%x", h.Sum(nil)), err
}

func geoIPHash() (string, error) {
	if geodata.GeodataMode() {
		return geoHash(geodata.InitGeoIP, C.Path.GeoIP)
	}
	return geoHash(geodata.InitGeoIP, C.Path.MMDB)
}

func (s *CompressedSet) fingerprint() string {
	h := sha256.New()
	fmt.Fprintf(h, "compress-rules:mrs:v2:%t", geodata.GeodataMode())
	for _, line := range s.payload {
		h.Write([]byte{0})
		io.WriteString(h, strings.TrimSpace(line))
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (s *CompressedSet) build(payload string, providers map[string]P.RuleProvider) (*compressedMatcher, error) {
	b := compressBuilder{
		set: s, providers: providers, ips: cidr.NewIpCidrSet(), seen: make(map[string]bool),
		sources: cacheMetadata{Payload: payload, Providers: make(map[string]string)},
	}
	m, err := b.build()
	if err != nil {
		return nil, err
	}
	if err := s.save(m, b.leftovers.String()); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *CompressedSet) cached(payload string, providers map[string]P.RuleProvider) *compressedMatcher {
	data, err := os.ReadFile(filepath.Join(s.dir, metadataFile))
	m := &compressedMatcher{}
	if err != nil || json.Unmarshal(data, &m.sources) != nil || m.sources.Payload != payload {
		return nil
	}
	for name, hash := range m.sources.Providers {
		src, err := readSource(providers[name])
		if err != nil || src.hash() != hash {
			return nil
		}
	}
	if m.sources.GeoSite != "" {
		hash, err := geoHash(geodata.InitGeoSite, C.Path.GeoSite)
		if err != nil || hash != m.sources.GeoSite {
			return nil
		}
	}
	if m.sources.GeoIP != "" {
		hash, err := geoIPHash()
		if err != nil || hash != m.sources.GeoIP {
			return nil
		}
	}
	if m.sources.ASN != "" {
		hash, err := geoHash(geodata.InitASN, C.Path.ASN)
		if err != nil || hash != m.sources.ASN {
			return nil
		}
	}
	for name, strategy := range map[string]mrsRuleStrategy{domainFile: &m.domains, ipFile: &m.ips} {
		data, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			return nil
		}
		if _, err := rulesParse(data, strategy, P.MrsRule); err != nil {
			return nil
		}
	}
	data, err = os.ReadFile(filepath.Join(s.dir, classicalFile))
	if err != nil || m.parseClassical(string(data), s.parse) != nil {
		return nil
	}
	return m
}

func (s *CompressedSet) save(m *compressedMatcher, text string) error {
	if err := os.MkdirAll(s.dir, 0755); err != nil {
		return err
	}
	// Invalidate the previous generation before replacing any output. A failed
	// write cannot leave a fingerprint pointing at mixed generations.
	path := filepath.Join(s.dir, metadataFile)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	for name, strategy := range map[string]mrsRuleStrategy{domainFile: &m.domains, ipFile: &m.ips} {
		f, err := os.Create(filepath.Join(s.dir, name))
		if err != nil {
			return err
		}
		err = writeMrs(f, strategy)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, classicalFile), []byte(text), 0644); err != nil {
		return err
	}
	data, err := json.Marshal(m.sources)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}
