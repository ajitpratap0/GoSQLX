// Copyright 2026 GoSQLX Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parser

import "strings"

// formCompiler translates the form notation to a program. The forms are
// constants of this package, so a mistake in one panics; TestUtilityFormsCompile
// compiles them all.
type formCompiler struct {
	src  string
	pos  int
	prog []formInstr
}

func compileForm(src string) []formInstr {
	c := &formCompiler{src: src}
	c.alternatives()
	if c.next() != "" {
		panic("parser: unbalanced utility form: " + src)
	}
	c.emit(formInstr{op: formEnd})
	return c.prog
}

func (c *formCompiler) emit(in formInstr) int {
	c.prog = append(c.prog, in)
	return len(c.prog) - 1
}

// insert puts in at index at, moving the instructions after it.
func (c *formCompiler) insert(at int, in formInstr) {
	c.prog = append(c.prog, formInstr{})
	copy(c.prog[at+1:], c.prog[at:])
	c.prog[at] = in
	for i := at + 1; i < len(c.prog); i++ {
		if op := c.prog[i].op; op == formSplit || op == formJump {
			if c.prog[i].x >= at {
				c.prog[i].x++
			}
			if op == formSplit && c.prog[i].y >= at {
				c.prog[i].y++
			}
		}
	}
}

// next returns the next symbol of the notation without consuming it.
func (c *formCompiler) next() string {
	for c.pos < len(c.src) && (c.src[c.pos] == ' ' || c.src[c.pos] == '\n' || c.src[c.pos] == '\t') {
		c.pos++
	}
	rest := c.src[c.pos:]
	switch {
	case rest == "":
		return ""
	case strings.HasPrefix(rest, ",..."):
		return ",..."
	case strings.HasPrefix(rest, "..."):
		return "..."
	case rest[0] == '<':
		return rest[:strings.IndexByte(rest, '>')+1]
	case rest[0] == '\'':
		return rest[:strings.IndexByte(rest[1:], '\'')+2]
	}
	n := 0
	if rest[0] == '$' {
		n = 1
	}
	for n < len(rest) && (rest[n] == '_' || rest[n] >= 'A' && rest[n] <= 'Z' || rest[n] >= '0' && rest[n] <= '9') {
		n++
	}
	return rest[:max(n, 1)]
}

// alternatives compiles a | b | ... up to a closing bracket.
func (c *formCompiler) alternatives() {
	start := len(c.prog)
	var jumps []int
	for {
		c.sequence()
		if c.next() != "|" {
			break
		}
		c.pos++
		c.insert(start, formInstr{op: formSplit, x: start + 1})
		jumps = append(jumps, c.emit(formInstr{op: formJump}))
		c.prog[start].y = len(c.prog)
		start = len(c.prog)
	}
	for _, j := range jumps {
		c.prog[j].x = len(c.prog)
	}
}

func (c *formCompiler) sequence() {
	for {
		sym := c.next()
		switch sym {
		case "", "|", "}", "]":
			return
		}
		c.pos += len(sym)
		c.element(sym)
	}
}

// element compiles one symbol or bracketed group and its repetition.
func (c *formCompiler) element(sym string) {
	start := len(c.prog)
	optional := false
	switch {
	case sym == "{" || sym == "[":
		c.alternatives()
		closing := "}"
		if sym == "[" {
			closing, optional = "]", true
		}
		if c.next() != closing {
			panic("parser: missing " + closing + " in utility form: " + c.src)
		}
		c.pos++
	case sym[0] == '<':
		c.emit(formInstr{op: formClass, class: utilityClassNamed(sym[1 : len(sym)-1])})
	case sym[0] == '$':
		sub := formCompiler{src: utilityFragmentNamed(sym[1:])}
		sub.alternatives()
		if sub.next() != "" {
			panic("parser: unbalanced utility form fragment " + sym)
		}
		base := len(c.prog)
		for _, in := range sub.prog {
			if in.op == formSplit || in.op == formJump {
				in.x += base
				in.y += base
			}
			c.prog = append(c.prog, in)
		}
	case sym[0] == '\'':
		c.emit(formInstr{op: formPunct, text: sym[1 : len(sym)-1]})
	case sym[0] >= 'A' && sym[0] <= 'Z':
		c.emit(formInstr{op: formWord, text: sym})
	case len(sym) > 1 || sym[0]|0x20 >= 'a' && sym[0]|0x20 <= 'z':
		panic("parser: " + sym + " in a utility form is neither upper-case nor quoted")
	default:
		c.emit(formInstr{op: formPunct, text: sym})
	}
	switch c.next() {
	case "...":
		c.pos += len("...")
		c.emit(formInstr{op: formSplit, x: start, y: len(c.prog) + 1})
	case ",...":
		c.pos += len(",...")
		// L: x; split(M, end); M: ','; jump L
		c.emit(formInstr{op: formSplit, x: len(c.prog) + 1, y: len(c.prog) + 3})
		c.emit(formInstr{op: formPunct, text: ","})
		c.emit(formInstr{op: formJump, x: start})
	}
	if optional {
		c.insert(start, formInstr{op: formSplit, x: start + 1})
		c.prog[start].y = len(c.prog)
	}
}

func utilityClassNamed(name string) utilityClass {
	for i, n := range utilityClasses {
		if n == name {
			return utilityClass(i)
		}
	}
	panic("parser: unknown utility form class <" + name + ">")
}

func utilityFragmentNamed(name string) string {
	for i := range utilityFragments {
		if utilityFragments[i].name == name {
			return utilityFragments[i].form
		}
	}
	panic("parser: unknown utility form fragment $" + name)
}
