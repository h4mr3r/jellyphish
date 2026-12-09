// Package evilginx generates and parses the encrypted lure parameters used by an
// AiTM (Evilginx) campaign. The recipient parameters (the rid) are RC4-encrypted
// with a per-lure random key that is embedded in the value, then — when a shared
// campaign key is set — AES-CBC-encrypted with SHA256(key). Evilginx, holding the
// same shared key, reverses this to recover the rid and report back.
//
// The wire format is kept byte-compatible with the reference Evilginx/gophish
// integration so a real Evilginx server can decode JellyPhish-generated lures.
package evilginx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

const lowerAlpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
const alphaNum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randString(alphabet string, n int) string {
	b := make([]byte, n)
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	for i := range b {
		b[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(b)
}

func randInt(n int) int {
	if n <= 0 {
		return 0
	}
	b := make([]byte, 1)
	_, _ = rand.Read(b)
	return int(b[0]) % n
}

// GenRandomString returns a random string of lowercase and uppercase letters.
func GenRandomString(n int) string { return randString(lowerAlpha, n) }

// GenRandomAlphanumString returns a random alphanumeric string.
func GenRandomAlphanumString(n int) string { return randString(alphaNum, n) }

// AddPhishUrlParams encrypts params and adds them to base_url under a short,
// randomly-named query key. When base_key is set, an additional AES-CBC layer
// keyed on SHA256(base_key) is applied.
func AddPhishUrlParams(base_url *url.URL, params url.Values, base_key string) {
	if len(params) == 0 {
		return
	}
	// Pick a 1-3 char query-key name not already present.
	var key_arg string
	for {
		key_arg = strings.ToLower(GenRandomString(randInt(3) + 1))
		if _, dup := base_url.Query()[key_arg]; !dup {
			break
		}
	}

	enc_key := GenRandomAlphanumString(8)
	dec_params := params.Encode()

	var crc byte
	for _, c := range []byte(dec_params) {
		crc += c
	}

	c, err := rc4.NewCipher([]byte(enc_key))
	if err != nil {
		return
	}
	enc_params := make([]byte, len(dec_params)+1)
	c.XORKeyStream(enc_params[1:], []byte(dec_params))
	enc_params[0] = crc

	key_val := enc_key + base64.RawURLEncoding.EncodeToString(enc_params)

	if base_key != "" {
		hash := sha256.Sum256([]byte(base_key))
		key := hash[:]
		block, err := aes.NewCipher(key)
		if err != nil {
			return
		}
		plainBytes := pad([]byte(key_val), aes.BlockSize)
		ciphertext := make([]byte, len(plainBytes))
		iv := key[:aes.BlockSize] // static IV derived from the key
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plainBytes)
		key_val = base64.RawURLEncoding.EncodeToString(ciphertext)
	}

	query := base_url.Query()
	query.Add(key_arg, key_val)
	base_url.RawQuery = query.Encode()
}

// ExtractPhishUrlParams reverses AddPhishUrlParams for a single encoded value.
func ExtractPhishUrlParams(data string, base_key string) (map[string]string, bool, error) {
	ret := make(map[string]string)

	if base_key != "" {
		enc_data, err := base64.RawURLEncoding.DecodeString(data)
		if err != nil {
			return ret, false, err
		}
		hash := sha256.Sum256([]byte(base_key))
		key := hash[:]
		block, err := aes.NewCipher(key)
		if err != nil {
			return ret, false, err
		}
		if len(enc_data)%aes.BlockSize != 0 {
			return ret, false, fmt.Errorf("ciphertext is not a multiple of the block size")
		}
		iv := key[:aes.BlockSize]
		dec := make([]byte, len(enc_data))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(dec, enc_data)
		dec, err = unpad(dec)
		if err != nil {
			return ret, false, err
		}
		data = string(dec)
	}

	if len(data) <= 8 {
		return ret, false, nil
	}
	enc_key := data[:8]
	enc_vals, err := base64.RawURLEncoding.DecodeString(data[8:])
	if err != nil {
		return ret, false, err
	}
	dec_params := make([]byte, len(enc_vals)-1)
	crc := enc_vals[0]
	c, err := rc4.NewCipher([]byte(enc_key))
	if err != nil {
		return ret, false, err
	}
	c.XORKeyStream(dec_params, enc_vals[1:])

	var crc_chk byte
	for _, b := range dec_params {
		crc_chk += b
	}
	if crc != crc_chk {
		return ret, false, fmt.Errorf("lure parameter checksum doesn't match; the phishing url may be corrupted")
	}
	params, err := url.ParseQuery(string(dec_params))
	if err != nil {
		return ret, false, err
	}
	for k, v := range params {
		ret[k] = v[0]
	}
	return ret, true, nil
}

// pad applies PKCS#7 padding.
func pad(src []byte, blockSize int) []byte {
	padding := blockSize - len(src)%blockSize
	padtext := make([]byte, padding)
	for i := range padtext {
		padtext[i] = byte(padding)
	}
	return append(src, padtext...)
}

// unpad removes PKCS#7 padding.
func unpad(src []byte) ([]byte, error) {
	length := len(src)
	if length == 0 {
		return nil, fmt.Errorf("invalid padding size")
	}
	padding := int(src[length-1])
	if padding == 0 || padding > length {
		return nil, fmt.Errorf("invalid padding")
	}
	return src[:length-padding], nil
}
