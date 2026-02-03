package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/joho/godotenv"
)

// deriveKey combines key + secret into a 32-byte AES key
func deriveKey(key, secret string) []byte {
	sum := sha256.Sum256([]byte(key + ":" + secret))
	return sum[:]
}

func encrypt(plaintext string, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decrypt(ciphertext string, key []byte) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("ciphertext too short")
	}

	plaintext, err := gcm.Open(nil, data[:nonceSize], data[nonceSize:], nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

func main() {
	err := godotenv.Load()
	if err != nil {
		fmt.Println("❌ error loading .env file:", err)
		os.Exit(1)
	}

	input := flag.String("value", "", "string to encrypt or decrypt")
	decryptMode := flag.Bool("decrypt", false, "decrypt instead of encrypt")
	flag.Parse()

	if *input == "" {
		fmt.Println("❌ missing -value")
		os.Exit(1)
	}

	key := os.Getenv("ENCRYPTION_KEY")
	secret := os.Getenv("ENCRYPTION_SECRET")

	if key == "" || secret == "" {
		fmt.Println("❌ ENCRYPTION_KEY and ENCRYPTION_SECRET must be set")
		os.Exit(1)
	}

	derivedKey := deriveKey(key, secret)

	if *decryptMode {
		plain, err := decrypt(*input, derivedKey)
		if err != nil {
			fmt.Println("❌ decryption failed:", err)
			os.Exit(1)
		}
		fmt.Println(plain)
	} else {
		enc, err := encrypt(*input, derivedKey)
		if err != nil {
			fmt.Println("❌ encryption failed:", err)
			os.Exit(1)
		}
		fmt.Println(enc)
	}
}
