package app

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const tagBytes = 16

func masterKeyBytes() ([]byte, error) {
	key, err := ReadMasterKey()
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(key)
}

func masterKeyForWrite() ([]byte, error) {
	info := InspectMasterKey()
	if info.Exists && info.Valid && info.Key != "" {
		return base64.StdEncoding.DecodeString(info.Key)
	}
	if info.Exists {
		return nil, MasterKeyInvalid(MasterKeyPath, info.Detail)
	}
	created, err := EnsureMasterKey()
	if err != nil {
		return nil, err
	}
	if created {
		fmt.Println("[crypto] 加密密钥缺失，已生成新的 master.key；此前保存的凭据需要重新提交")
	}
	return masterKeyBytes()
}

// EncryptSecret mirrors crypto.encrypt_secret ("v1.<iv>.<ciphertext+tag>").
func EncryptSecret(plain string) (string, error) {
	key, err := masterKeyForWrite()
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
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(plain), nil)
	return "v1." + base64.StdEncoding.EncodeToString(iv) + "." + base64.StdEncoding.EncodeToString(sealed), nil
}

func lenientB64(text string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			return r
		}
		return -1
	}, text)
	out, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, errors.New("Incorrect padding")
	}
	return out, nil
}

// DecryptSecret mirrors crypto.decrypt_secret.
func DecryptSecret(payload string) (string, error) {
	parts := strings.Split(payload, ".")
	if len(parts) != 3 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return "", SecretDecrypt("密文格式不正确（期望 v1.iv.data）", nil)
	}
	raw, err := lenientB64(parts[2])
	if err != nil {
		return "", err
	}
	if len(raw) <= tagBytes {
		return "", SecretDecrypt("密文长度异常，数据可能已损坏", nil)
	}
	key, err := masterKeyBytes()
	if err != nil {
		return "", err
	}
	nonce, err := lenientB64(parts[1])
	if err != nil {
		return "", err
	}
	if len(nonce) == 0 {
		return "", errors.New("Nonce cannot be empty")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(nonce))
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, nonce, raw, nil)
	if err != nil {
		return "", SecretDecrypt("", errors.New("MAC check failed"))
	}
	return string(plain), nil
}
