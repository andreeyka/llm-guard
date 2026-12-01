//go:build !unix

package rulebundle

import "os"

func openRegular(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	return checkRegular(f)
}
