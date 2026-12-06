// 密码学安全的随机字节（只用标准库）
package main

import "crypto/rand"

func fillRandom(b []byte) error {
	_, err := rand.Read(b)
	return err
}
