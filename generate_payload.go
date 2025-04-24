// generate_payload.go
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/ioutil"
	"os"
)

func main() {
	// Read the compiled binary
	payload, err := ioutil.ReadFile("payload.bin")
	if err != nil {
		fmt.Println("Error reading payload:", err)
		return
	}

	// Generate a random key (16 bytes for AES-128)
	key := make([]byte, 16)
	rand.Read(key)
	keyHex := hex.EncodeToString(key)
	fmt.Println("Generated packer key (save this!):", keyHex)

	// Save the key to a file for build.sh to use
	if err := ioutil.WriteFile("encrypted_payload.bin.key", []byte(keyHex), 0644); err != nil {
		fmt.Println("Error writing key:", err)
		return
	}

	// Encrypt with AES-CBC
	iv := make([]byte, aes.BlockSize)
	rand.Read(iv)
	block, _ := aes.NewCipher(key)
	padded := pad(payload, aes.BlockSize)
	encrypted := make([]byte, len(padded))
	cbc := cipher.NewCBCEncrypter(block, iv)
	cbc.CryptBlocks(encrypted, padded)

	// Prepend IV to encrypted data
	encrypted = append(iv, encrypted...)

	// Write encrypted payload to the correct file
	if err := ioutil.WriteFile("encrypted_payload.bin", encrypted, 0644); err != nil {
		fmt.Println("Error writing encrypted payload:", err)
		return
	}

	fmt.Println("Payload encrypted successfully.")
	os.Remove("payload.bin") // Clean up
}

func pad(data []byte, blockSize int) []byte {
	padding := blockSize - (len(data) % blockSize)
	padText := make([]byte, len(data)+padding)
	copy(padText, data)
	for i := len(data); i < len(padText); i++ {
		padText[i] = byte(padding)
	}
	return padText
}
