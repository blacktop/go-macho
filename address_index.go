package macho

import (
	"cmp"
	"slices"
	"sort"
	"sync/atomic"

	"github.com/blacktop/go-macho/types"
)

// addressIndex finds the items of a slice by address without scanning them.
type addressIndex[T any] struct {
	items   []T
	entries []addressIndexEntry // sorted by address, then by position in items
}

type addressIndexEntry struct {
	address  uint64
	position int
}

func newAddressIndex[T any](items []T, address func(*T) uint64) *addressIndex[T] {
	entries := make([]addressIndexEntry, len(items))
	for i := range items {
		entries[i] = addressIndexEntry{address: address(&items[i]), position: i}
	}
	slices.SortFunc(entries, func(a, b addressIndexEntry) int {
		if a.address != b.address {
			return cmp.Compare(a.address, b.address)
		}
		return cmp.Compare(a.position, b.position)
	})
	return &addressIndex[T]{items: items, entries: entries}
}

// entriesAt returns the entries of the items at addr in the order of the items.
// It uses the index in cache if that was built from items, and otherwise builds
// and stores one. It sees that the caller reordered items, because then an entry
// for addr is at an item with another address, but not every address that the
// caller changed in place.
func entriesAt[T any](
	cache *atomic.Pointer[addressIndex[T]], items []T, address func(*T) uint64, addr uint64,
) []addressIndexEntry {
	if index := cache.Load(); index != nil && sameSlice(index.items, items) {
		entries := index.at(addr)
		if !slices.ContainsFunc(entries, func(entry addressIndexEntry) bool {
			return address(&items[entry.position]) != addr
		}) {
			return entries
		}
	}
	index := newAddressIndex(items, address)
	cache.Store(index)
	return index.at(addr)
}

// at returns the entries for address in the order of their items.
func (ix *addressIndex[T]) at(address uint64) []addressIndexEntry {
	first, _ := slices.BinarySearchFunc(ix.entries, address,
		func(entry addressIndexEntry, address uint64) int {
			return cmp.Compare(entry.address, address)
		})
	end := first
	for end < len(ix.entries) && ix.entries[end].address == address {
		end++
	}
	return ix.entries[first:end]
}

// functionIndex finds the functions that can contain an address.
type functionIndex struct {
	*addressIndex[types.Function]

	// disjoint is set if each function ends before the next one starts.
	// LC_FUNCTION_STARTS deltas that wrap the address space break that.
	disjoint bool
}

func newFunctionIndex(funcs []types.Function) *functionIndex {
	index := newAddressIndex(funcs, func(fn *types.Function) uint64 { return fn.StartAddr })
	disjoint := true
	for i := 1; i < len(index.entries) && disjoint; i++ {
		prev, start := funcs[index.entries[i-1].position], index.entries[i].address
		disjoint = prev.StartAddr < start && prev.EndAddr <= start
	}
	return &functionIndex{addressIndex: index, disjoint: disjoint}
}

// candidates returns the functions that can contain addr.
func (ix *functionIndex) candidates(addr uint64) []types.Function {
	if !ix.disjoint {
		return ix.items
	}
	// Only the last function that starts at or before addr can contain it.
	next := sort.Search(len(ix.entries), func(i int) bool { return ix.entries[i].address > addr })
	if next == 0 {
		return nil
	}
	last := ix.entries[next-1].position
	return ix.items[last : last+1]
}

// sameSlice reports whether a and b are the same elements in memory.
func sameSlice[T any](a, b []T) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}
