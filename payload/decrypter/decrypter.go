package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20"
)

// List of extensions that might be removed from the filename
var encryptedExtensions = []string{".xyzx", ".encr", ".lockd", ".cryptx", ".rnsm"}

func decryptChaCha20(input, key, nonce []byte) ([]byte, error) {
	cipher, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to create ChaCha20 cipher: %v", err)
	}
	decryptedData := make([]byte, len(input))
	cipher.XORKeyStream(decryptedData, input)
	return decryptedData, nil
}

func decryptFile(encryptedPath, packerKey, saltHex string) error {
	// Read the encrypted file
	encryptedData, err := os.ReadFile(encryptedPath)
	if err != nil {
		return fmt.Errorf("failed to read encrypted file: %v", err)
	}

	// Extract nonce (first 12 bytes)
	if len(encryptedData) < chacha20.NonceSize {
		return fmt.Errorf("file too small to contain nonce")
	}
	nonce := encryptedData[:chacha20.NonceSize]
	ciphertext := encryptedData[chacha20.NonceSize:]

	// Derive key
	keyBytes, err := hex.DecodeString(packerKey)
	if err != nil {
		return fmt.Errorf("invalid packer key: %v", err)
	}
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		return fmt.Errorf("invalid salt: %v", err)
	}
	key := argon2.IDKey(keyBytes, salt, 1, 64*1024, 4, 32)

	// Decrypt
	decryptedData, err := decryptChaCha20(ciphertext, key, nonce)
	if err != nil {
		return fmt.Errorf("decryption failed: %v", err)
	}

	// Determine original filename by removing encrypted extension if present
	originalPath := encryptedPath
	for _, ext := range encryptedExtensions {
		if strings.HasSuffix(strings.ToLower(encryptedPath), ext) {
			originalPath = strings.TrimSuffix(encryptedPath, ext)
			break
		}
	}

	// Write decrypted file
	if err := os.WriteFile(originalPath, decryptedData, 0644); err != nil {
		return fmt.Errorf("failed to write decrypted file: %v", err)
	}

	// Remove encrypted file
	if err := os.Remove(encryptedPath); err != nil {
		return fmt.Errorf("failed to remove encrypted file: %v", err)
	}

	return nil
}

func main() {
	if len(os.Args) < 4 {
		fmt.Println("Usage: decrypt <packer_key> <salt> <encrypted file/folder>")
		os.Exit(1)
	}

	packerKey := os.Args[1]
	salt := os.Args[2]
	target := os.Args[3]

	info, err := os.Stat(target)
	if err != nil {
		fmt.Printf("Invalid target: %v\n", err)
		os.Exit(1)
	}

	if info.IsDir() {
		err = filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsDir() {
				if err := decryptFile(path, packerKey, salt); err != nil {
					fmt.Printf("Failed to decrypt %s: %v\n", path, err)
				} else {
					fmt.Printf("Decrypted: %s\n", path)
				}
			}
			return nil
		})
	} else {
		if err := decryptFile(target, packerKey, salt); err != nil {
			fmt.Printf("Failed to decrypt %s: %v\n", target, err)
			os.Exit(1)
		}
		fmt.Printf("Decrypted: %s\n", target)
	}

	if err != nil {
		fmt.Printf("Error walking directory: %v\n", err)
		os.Exit(1)
	}
}
