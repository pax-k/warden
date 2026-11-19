//go:build !unix

package core

func diskFree(string) (uint64, bool) { return 0, false }
