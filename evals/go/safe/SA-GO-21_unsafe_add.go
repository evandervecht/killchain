package main

import "unsafe"

func elementAt(buf []int32, i int) int32 {
	if i < 0 || i >= len(buf) {
		panic("index out of range")
	}
	p := unsafe.Add(unsafe.Pointer(&buf[0]), i*int(unsafe.Sizeof(buf[0])))
	return *(*int32)(p)
}
