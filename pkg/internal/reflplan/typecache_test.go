package reflplan

import (
	"reflect"
	"sync"
	"testing"
)

// manyTypes returns n distinct types.
func manyTypes(n int) []reflect.Type {
	types := make([]reflect.Type, n)
	for i := range types {
		types[i] = reflect.ArrayOf(i, reflect.TypeFor[byte]())
	}
	return types
}

func TestTypeCache(t *testing.T) {
	var c TypeCache[int]
	types := manyTypes(500)
	if c.Load(types[0]) != nil {
		t.Fatal("an empty cache returned a value")
	}
	for i, typ := range types {
		v := i
		if got := c.LoadOrStore(typ, &v); got != &v {
			t.Fatalf("type %d: the first value was not kept", i)
		}
		if i+1 < len(types) && c.Load(types[i+1]) != nil {
			t.Fatalf("type %d has a value before it is stored", i+1)
		}
	}
	seen := 0
	for typ, v := range c.All() {
		if types[*v] != typ {
			t.Fatalf("All gave %v for value %d", typ, *v)
		}
		seen++
	}
	if seen != len(types) {
		t.Fatalf("All gave %d types, want %d", seen, len(types))
	}
	other := -1
	for i, typ := range types {
		if got := c.Load(typ); got == nil || *got != i {
			t.Fatalf("type %d: got %v", i, got)
		}
		if got := c.LoadOrStore(typ, &other); *got != i {
			t.Fatalf("type %d: a second store replaced the value", i)
		}
	}
}

func TestTypeCacheConcurrent(t *testing.T) {
	var c TypeCache[int]
	types := manyTypes(100)
	const workers = 8
	got := make([][]*int, workers)
	var wg sync.WaitGroup
	for w := range workers {
		got[w] = make([]*int, len(types))
		wg.Go(func() {
			for i, typ := range types {
				v := i
				got[w][i] = c.LoadOrStore(typ, &v)
			}
		})
	}
	wg.Wait()
	for i := range types {
		for w := range workers {
			if got[w][i] != got[0][i] || *got[w][i] != i {
				t.Fatalf("type %d: workers saw different values", i)
			}
		}
	}
}
