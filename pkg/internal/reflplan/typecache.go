package reflplan

import (
	"iter"
	"reflect"
	"sync"
	"sync/atomic"
)

// TypeCache maps types to values computed once per type. Lookups take no lock
// and cost a few instructions, where a sync.Map hashes the interface key and
// follows several pointers; the tree walkers look a type up on every node they
// visit. The number of keys is bounded by the program's types. The zero value
// is ready to use, and all methods are safe for concurrent use.
type TypeCache[V any] struct {
	table atomic.Pointer[typeTable[V]]
	mu    sync.Mutex // serializes LoadOrStore's copies
}

// typeTable is an immutable open-addressed hash table, at most half full.
type typeTable[V any] struct {
	slots []typeSlot[V] // power-of-two length
	used  int
}

type typeSlot[V any] struct {
	id  uintptr // address of the type descriptor; 0 marks an empty slot
	t   reflect.Type
	val *V
}

// typeID identifies t by the address of its descriptor, which is unique per
// type and does not move.
func typeID(t reflect.Type) uintptr { return reflect.ValueOf(t).Pointer() }

func slotOf(id uintptr, n int) int {
	// Descriptors are aligned, so the low bits carry nothing.
	h := uint32(id>>4) * 0x9E3779B1
	return int(h>>12) & (n - 1)
}

func (tab *typeTable[V]) find(id uintptr) *V {
	if tab == nil {
		return nil
	}
	slots := tab.slots
	for i := slotOf(id, len(slots)); ; i++ {
		s := &slots[i&(len(slots)-1)]
		if s.id == id {
			return s.val
		}
		if s.id == 0 {
			return nil
		}
	}
}

func (tab *typeTable[V]) insert(s typeSlot[V]) {
	i := slotOf(s.id, len(tab.slots))
	for tab.slots[i&(len(tab.slots)-1)].id != 0 {
		i++
	}
	tab.slots[i&(len(tab.slots)-1)] = s
	tab.used++
}

// Load returns the value stored for t, or nil.
func (c *TypeCache[V]) Load(t reflect.Type) *V { return c.table.Load().find(typeID(t)) }

// LoadOrStore stores val for t unless t already has a value, and returns the
// value t ends up with.
func (c *TypeCache[V]) LoadOrStore(t reflect.Type, val *V) *V {
	c.storeAll([]reflect.Type{t}, []*V{val})
	return c.Load(t)
}

// All iterates over the types stored when it starts, in no particular order.
func (c *TypeCache[V]) All() iter.Seq2[reflect.Type, *V] {
	return func(yield func(reflect.Type, *V) bool) {
		tab := c.table.Load()
		if tab == nil {
			return
		}
		for _, s := range tab.slots {
			if s.id != 0 && !yield(s.t, s.val) {
				return
			}
		}
	}
}

// storeAll stores the values of the types that have none yet, in one copy of
// the table.
func (c *TypeCache[V]) storeAll(types []reflect.Type, vals []*V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.table.Load()
	used := 0
	if old != nil {
		used = old.used
	}
	size := 64
	for size < 2*(used+len(types)) {
		size *= 2
	}
	next := &typeTable[V]{slots: make([]typeSlot[V], size)}
	if old != nil {
		for _, s := range old.slots {
			if s.id != 0 {
				next.insert(s)
			}
		}
	}
	for i, t := range types {
		if id := typeID(t); next.find(id) == nil {
			next.insert(typeSlot[V]{id: id, t: t, val: vals[i]})
		}
	}
	c.table.Store(next)
}
