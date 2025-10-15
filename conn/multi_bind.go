/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"errors"
	"sync"
)

type MultiBind struct {
	binds []Bind
}

var (
	_ Bind = (*MultiBind)(nil)
)

func NewMultiBind(endpoints []string) (Bind, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("no endpoints specified")
	}
	binds := make([]Bind, len(endpoints))
	for i, endpoint := range endpoints {
		binds[i] = NewStdNetBindForEndpoint(endpoint)
	}
	return &MultiBind{binds: binds}, nil
}

func (m *MultiBind) Open(uport uint16) ([]ReceiveFunc, uint16, error) {
	var fns []ReceiveFunc
	var port uint16
	for i, bind := range m.binds {
		if i > 0 {
			uport = port
		}
		newFns, newPort, err := bind.Open(uport)
		if err != nil {
			// Close all previous binds
			for j := 0; j < i; j++ {
				m.binds[j].Close()
			}
			return nil, 0, err
		}
		if i == 0 {
			port = newPort
		}
		fns = append(fns, newFns...)
	}
	return fns, port, nil
}

func (m *MultiBind) Close() error {
	var errs []error
	for _, bind := range m.binds {
		if err := bind.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (m *MultiBind) Send(bufs [][]byte, endpoint Endpoint) error {
	var wg sync.WaitGroup
	errs := make(chan error, len(m.binds))
	for _, bind := range m.binds {
		wg.Add(1)
		go func(bind Bind) {
			defer wg.Done()
			newBufs := make([][]byte, len(bufs))
			for i := range bufs {
				newBufs[i] = make([]byte, len(bufs[i]))
				copy(newBufs[i], bufs[i])
			}
			if err := bind.Send(newBufs, endpoint); err != nil {
				errs <- err
			}
		}(bind)
	}
	wg.Wait()
	close(errs)
	var sendErrs []error
	for err := range errs {
		sendErrs = append(sendErrs, err)
	}
	if len(sendErrs) > 0 {
		return errors.Join(sendErrs...)
	}
	return nil
}

func (m *MultiBind) ParseEndpoint(s string) (Endpoint, error) {
	if len(m.binds) == 0 {
		return nil, errors.New("no binds")
	}
	return m.binds[0].ParseEndpoint(s)
}

func (m *MultiBind) SetMark(mark uint32) error {
	var errs []error
	for _, bind := range m.binds {
		if err := bind.SetMark(mark); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func (m *MultiBind) BatchSize() int {
	if len(m.binds) == 0 {
		return 1
	}
	return m.binds[0].BatchSize()
}
