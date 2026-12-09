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

package pipenet

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestListener_DialAcceptClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ln := Listen()
		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				t.Errorf("Accept: %v", err)
				return
			}
			accepted <- c
		}()

		client, err := ln.Dial()
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		server := <-accepted
		go func() { _, _ = server.Write([]byte("hi")); _ = server.Close() }()
		got, err := io.ReadAll(client)
		if err != nil || string(got) != "hi" {
			t.Fatalf("read %q, %v; want \"hi\"", got, err)
		}

		// Read deadlines work as on TCP connections; the bubble's fake clock
		// makes the wait instant.
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- c
			}
		}()
		idle, err := ln.Dial()
		if err != nil {
			t.Fatalf("second Dial: %v", err)
		}
		idleServer := <-accepted
		_ = idle.SetReadDeadline(time.Now().Add(time.Second))
		var ne net.Error
		if _, err := idle.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Errorf("Read past the deadline: %v, want a timeout", err)
		}
		_ = idle.Close()
		_ = idleServer.Close()

		if err := ln.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := ln.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Accept after Close: %v, want net.ErrClosed", err)
		}
		if _, err := ln.Dial(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Dial after Close: %v, want net.ErrClosed", err)
		}
		if ln.Addr().Network() != "pipe" || ln.Addr().String() != "pipe" {
			t.Errorf("Addr = %v/%v, want pipe/pipe", ln.Addr().Network(), ln.Addr())
		}
	})
}
