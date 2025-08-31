package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWTAuth struct{}

type AuthService interface {
	GenerateJWT(header, payload any, privateKeyPEM string) (string, error)
	VerifyJWT(tokenStr string, publicKeyPEM string) (*jwt.Token, error)
}

func LoadRSAPrivateKeyFromEnv(keyPEM string) (*rsa.PrivateKey, error) {
	keyPEM = strings.TrimSpace(keyPEM)
	if keyPEM == "" {
		return nil, fmt.Errorf("environment variable is empty")
	}

	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM")
	}

	// Try PKCS1
	if pkcs1, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return pkcs1, nil
	}

	// Try PKCS8
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := parsed.(*rsa.PrivateKey); ok {
			return key, nil
		}
		return nil, fmt.Errorf("parsed key is not RSA")
	}

	return nil, fmt.Errorf("failed to parse private key from environment PEM")
}

func LoadRSAPublicKeyFromEnv(keyPEM string) (*rsa.PublicKey, error) {
	keyPEM = strings.TrimSpace(keyPEM)
	if keyPEM == "" {
		return nil, fmt.Errorf("environment variable is empty")
	}

	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM")
	}

	// Try PKCS1 public key
	if pkcs1, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return pkcs1, nil
	}

	// Try PKIX (SubjectPublicKeyInfo)
	if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if key, ok := parsed.(*rsa.PublicKey); ok {
			return key, nil
		}
		return nil, fmt.Errorf("parsed public key is not an RSA key")
	}

	return nil, fmt.Errorf("failed to parse public key from environment PEM")
}

func base64UrlEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

var CryptoHash = func() crypto.Hash {
	return crypto.SHA256
}

// SignFunc is the function used to sign the hashed input. Exported so tests can override it.
var SignFunc = rsa.SignPKCS1v15

func encodeMap(m any) (string, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return base64UrlEncode(b), nil
}

func (JWTAuth) GenerateJWT(header, payload any, privateKeyPEM string) (string, error) {
	privateKey, err := LoadRSAPrivateKeyFromEnv(privateKeyPEM)
	if err != nil {
		return "", err
	}

	// Encode header
	headerEncoded, err := encodeMap(header)
	if err != nil {
		return "", err
	}

	// Encode payload
	payloadEncoded, err := encodeMap(payload)
	if err != nil {
		return "", err
	}

	// Create signing input
	signingInput := headerEncoded + "." + payloadEncoded

	// Hash signing input
	hashed := sha256.Sum256([]byte(signingInput))

	// Sign with RSA private key
	signature, err := SignFunc(rand.Reader, privateKey, CryptoHash(), hashed[:])
	if err != nil {
		return "", err
	}

	// Encode signature
	signatureEncoded := base64UrlEncode(signature)

	// Final JWT
	token := signingInput + "." + signatureEncoded
	return token, nil
}

// VerifyJWT verifies a token signed with RS256 using the provided public key PEM.
// It returns the decoded payload as a map on success.
func (JWTAuth) VerifyJWT(tokenStr string, publicKeyPEM string) (*jwt.Token, error) {
	publicKey, err := LoadRSAPublicKeyFromEnv(publicKeyPEM)
	if err != nil {
		return nil, err
	}

	t, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return publicKey, nil
	})
	if err != nil {
		return nil, err
	}

	return t, nil
}

func validateExp(exp *jwt.NumericDate) error {
	if exp == nil || exp.Before(time.Now()) {
		return fmt.Errorf("token is expired")
	}
	return nil
}

func base64UrlDecode(data string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(data)
}
func DecodeJWT(token string) (map[string]any, map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, nil, errors.New("invalid token format")
	}

	// decode header
	headerBytes, err := base64UrlDecode(parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("decode header: %w", err)
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, nil, fmt.Errorf("unmarshal header: %w", err)
	}

	// decode payload
	payloadBytes, err := base64UrlDecode(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("decode payload: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, nil, fmt.Errorf("unmarshal payload: %w", err)
	}

	return header, payload, nil
}
