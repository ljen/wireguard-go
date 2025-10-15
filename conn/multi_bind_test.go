/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"errors"
	"sync"
	"testing"
)

// mockBind is a mock implementation of the Bind interface for testing.
type mockBind struct {
	mtx           sync.Mutex
	sendErr       error
	closeErr      error
	setMarkErr    error
	sends         [][][]byte
	closes        int
	setMarks      []uint32
	parseEndpoint func(s string) (Endpoint, error)
}

func (m *mockBind) Open(port uint16) ([]ReceiveFunc, uint16, error) {
	return nil, 0, nil
}

func (m *mockBind) Close() error {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.closes++
	return m.closeErr
}

func (m *mockBind) Send(bufs [][]byte, ep Endpoint) error {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	if m.sendErr != nil {
		return m.sendErr
	}
	sends := make([][]byte, len(bufs))
	for i, buf := range bufs {
		sends[i] = make([]byte, len(buf))
		copy(sends[i], buf)
	}
	m.sends = append(m.sends, sends)
	return nil
}

func (m *mockBind) ParseEndpoint(s string) (Endpoint, error) {
	if m.parseEndpoint != nil {
		return m.parseEndpoint(s)
	}
	return nil, errors.New("not implemented")
}

func (m *mockBind) SetMark(mark uint32) error {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	m.setMarks = append(m.setMarks, mark)
	return m.setMarkErr
}

func (m *mockBind) BatchSize() int {
	return IdealBatchSize
}

func TestMultiBindSend(t *testing.T) {
	bind1 := &mockBind{}
	bind2 := &mockBind{sendErr: errors.New("send error")}
	multiBind := &MultiBind{binds: []Bind{bind1, bind2}}

	bufs := [][]byte{[]byte("packet1"), []byte("packet2")}
	err := multiBind.Send(bufs, nil)

	if err == nil {
		t.Fatal("expected an error, but got nil")
	}

	bind1.mtx.Lock()
	if len(bind1.sends) != 1 {
		t.Errorf("expected 1 send on bind1, got %d", len(bind1.sends))
	}
	bind1.mtx.Unlock()

	bind2.mtx.Lock()
	if len(bind2.sends) != 0 {
		t.Errorf("expected 0 sends on bind2, got %d", len(bind2.sends))
	}
	bind2.mtx.Unlock()
}

func TestMultiBindClose(t *testing.T) {
	bind1 := &mockBind{}
	bind2 := &mockBind{closeErr: errors.New("close error")}
	multiBind := &MultiBind{binds: []Bind{bind1, bind2}}

	err := multiBind.Close()

	if err == nil {
		t.Fatal("expected an error, but got nil")
	}

	bind1.mtx.Lock()
	if bind1.closes != 1 {
		t.Errorf("expected 1 close on bind1, got %d", bind1.closes)
	}
	bind1.mtx.Unlock()

	bind2.mtx.Lock()
	if bind2.closes != 1 {
		t.Errorf("expected 1 close on bind2, got %d", bind2.closes)
	}
	bind2.mtx.Unlock()
}

func TestMultiBindSetMark(t *testing.T) {
	bind1 := &mockBind{}
	bind2 := &mockBind{setMarkErr: errors.New("setMark error")}
	multiBind := &MultiBind{binds: []Bind{bind1, bind2}}

	err := multiBind.SetMark(123)

	if err == nil {
		t.Fatal("expected an error, but got nil")
	}

	bind1.mtx.Lock()
	if len(bind1.setMarks) != 1 || bind1.setMarks[0] != 123 {
		t.Errorf("expected 1 setMark on bind1 with mark 123, got %v", bind1.setMarks)
	}
	bind1.mtx.Unlock()

	bind2.mtx.Lock()
	if len(bind2.setMarks) != 1 || bind2.setMarks[0] != 123 {
		t.Errorf("expected 1 setMark on bind2 with mark 123, got %v", bind2.setMarks)
	}
	bind2.mtx.Unlock()
}
