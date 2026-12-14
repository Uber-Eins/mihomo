package trie

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"unicode/utf8"

	"golang.org/x/exp/slices"
)

// CollapsedDomainBuilder stores reversed trie paths in a single arena. Each
// entry is a one-byte length, the reversed key and, for suffix keys, a spare
// byte for the '+' marker. Offsets carry view flags in their top bits.
type CollapsedDomainBuilder struct {
	arena   []byte
	offsets []uint32
}

var ErrDomainArenaFull = errors.New("domain arena exceeds 1 GiB")

const (
	exactView = 1 << 31 // the exact parent of a "+." entry: the key without its trailing '.'
	plusView  = 1 << 30 // a kept suffix key including its '+' marker
	viewMask  = exactView | plusView
)

func (b *CollapsedDomainBuilder) Insert(pattern string) error {
	if _, err := ValidAndSplitDomain(pattern); err != nil {
		return err
	}
	pattern = strings.ToLower(pattern)
	plus := pattern[0] == '+'
	if plus {
		pattern = pattern[1:]
	}
	if len(pattern) > math.MaxUint8 {
		return invalidDomainError(pattern, "too long")
	}
	if len(b.arena)+len(pattern)+2 > viewMask^math.MaxUint32 {
		return ErrDomainArenaFull
	}
	offset := uint32(len(b.arena))
	b.offsets = append(b.offsets, offset)
	if plus {
		b.offsets = append(b.offsets, offset|exactView)
	}
	b.arena = append(b.arena, byte(len(pattern)))
	suffix := pattern[0] == '.'
	for len(pattern) > 0 {
		_, size := utf8.DecodeLastRuneInString(pattern)
		b.arena = append(b.arena, pattern[len(pattern)-size:]...)
		pattern = pattern[:len(pattern)-size]
	}
	if suffix {
		// Keep the suffix before every child (including '*') until collapse.
		b.arena = append(b.arena, 0)
	}
	return nil
}

func (b *CollapsedDomainBuilder) key(offset uint32) []byte {
	i := int(offset &^ viewMask)
	n := int(b.arena[i])
	switch {
	case offset&exactView != 0:
		n--
	case offset&plusView != 0:
		n++
	}
	return b.arena[i+1 : i+1+n]
}

// Build consumes the builder and returns the set and number of surviving terminals.
func (b *CollapsedDomainBuilder) Build() (*DomainSet, int) {
	if len(b.offsets) == 0 {
		return nil, 0
	}
	slices.SortFunc(b.offsets, func(a, c uint32) int {
		return bytes.Compare(b.key(a), b.key(c))
	})
	// Each subtree is contiguous. A terminal ending in '.' covers that subtree
	// but not the exact parent or a sibling with a longer final label.
	kept := b.offsets[:0]
	var previous, covered []byte
	for _, offset := range b.offsets {
		key := b.key(offset)
		if bytes.Equal(key, previous) || covered != nil && bytes.HasPrefix(key, covered) {
			continue
		}
		previous = key
		if key[len(key)-1] == '.' {
			covered = key
			b.arena[int(offset)+1+len(key)] = '+'
			offset |= plusView
		}
		kept = append(kept, offset)
	}
	set := buildSortedDomainSet(len(kept), func(i int) []byte { return b.key(kept[i]) }, nil)
	*b = CollapsedDomainBuilder{}
	return set, len(kept)
}
