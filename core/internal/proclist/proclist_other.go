//go:build !linux

package proclist

import "errors"

func List() ([]Entry, error) {
	return nil, errors.New("not supported")
}
