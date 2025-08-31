package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rsaPrivateKeyType = "RSA PRIVATE KEY"
	privateKeyType    = "PRIVATE KEY"
	publicKeyType     = "PUBLIC KEY"
)

func writePEMFile(t *testing.T, dir, name string, block *pem.Block) string {
	t.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	err = pem.Encode(f, block)
	require.NoError(t, err)
	return path
}

func TestLoadRSAPrivateKeyFromEnvFile(t *testing.T) {
	dir := t.TempDir()

	// generate RSA key (PKCS1)
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pk1 := x509.MarshalPKCS1PrivateKey(pk)
	block := &pem.Block{Type: rsaPrivateKeyType, Bytes: pk1}
	p := writePEMFile(t, dir, "rsa_pkcs1.pem", block)

	// Load using env loader by reading the PEM file content
	data, err := os.ReadFile(p)
	require.NoError(t, err)
	k, err := LoadRSAPrivateKeyFromEnv(string(data))
	require.NoError(t, err)
	require.NotNil(t, k)
}

func TestLoadRSAPublicKeyFromEnvFile(t *testing.T) {
	dir := t.TempDir()

	// generate RSA key and write public key (PKIX)
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkix, err := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	require.NoError(t, err)
	block := &pem.Block{Type: publicKeyType, Bytes: pkix}
	p := writePEMFile(t, dir, "rsa_pub.pem", block)

	// Load from env string (read file contents)
	data, err := os.ReadFile(p)
	require.NoError(t, err)
	pub, err := LoadRSAPublicKeyFromEnv(string(data))
	require.NoError(t, err)
	require.NotNil(t, pub)
}

func TestGenerateAndVerifyJWTHappyPath(t *testing.T) {
	// generate RSA key
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	priv := &pem.Block{Type: rsaPrivateKeyType, Bytes: x509.MarshalPKCS1PrivateKey(pk)}
	pubBytes, err := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	require.NoError(t, err)
	pub := &pem.Block{Type: publicKeyType, Bytes: pubBytes}

	privPEM := string(pem.EncodeToMemory(priv))
	pubPEM := string(pem.EncodeToMemory(pub))

	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	payload := map[string]any{"sub": "123", "name": "tester", "exp": time.Now().Add(time.Minute).Unix() + 5}

	auth := JWTAuth{}

	token, err := auth.GenerateJWT(header, payload, privPEM)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	got, err := auth.VerifyJWT(token, pubPEM)
	require.NoError(t, err)

	claims := got.Claims.(jwt.MapClaims)

	exp, err := claims.GetExpirationTime()
	assert.NoError(t, err)
	require.NoError(t, validateExp(exp))
	require.Equal(t, "123", claims["sub"])
	require.Equal(t, "tester", claims["name"])
}

func TestGenerateJWTErrors(t *testing.T) {
	auth := JWTAuth{}

	// empty key
	_, err := auth.GenerateJWT(map[string]any{"alg": "RS256"}, map[string]any{"a": 1}, "")
	require.Error(t, err)

	// non-RSA key (ECDSA) should fail to parse as RSA
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	b, err := x509.MarshalECPrivateKey(ec)
	require.NoError(t, err)
	block := &pem.Block{Type: "EC PRIVATE KEY", Bytes: b}
	_, err = auth.GenerateJWT(map[string]any{"alg": "RS256"}, map[string]any{"a": 1}, string(pem.EncodeToMemory(block)))
	require.Error(t, err)
}

func TestVerifyJWTTamperedToken(t *testing.T) {
	auth := JWTAuth{}
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	priv := &pem.Block{Type: rsaPrivateKeyType, Bytes: x509.MarshalPKCS1PrivateKey(pk)}
	pubBytes, err := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	require.NoError(t, err)
	pub := &pem.Block{Type: publicKeyType, Bytes: pubBytes}

	privPEM := string(pem.EncodeToMemory(priv))
	pubPEM := string(pem.EncodeToMemory(pub))

	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	payload := map[string]any{"sub": "x"}

	token, err := auth.GenerateJWT(header, payload, privPEM)
	require.NoError(t, err)

	// tamper: change one character in payload segment
	parts := []rune(token)
	// find '.' separators
	s := token
	firstDot := -1
	secondDot := -1
	for i, ch := range s {
		if ch == '.' {
			if firstDot == -1 {
				firstDot = i
			} else if secondDot == -1 {
				secondDot = i
				break
			}
		}
	}
	require.Greater(t, firstDot, 0)
	require.Greater(t, secondDot, firstDot)
	// flip one char in payload segment
	idx := firstDot + 1
	if s[idx] == 'A' {
		parts[idx] = 'B'
	} else {
		parts[idx] = 'A'
	}
	tampered := string(parts)

	_, err = auth.VerifyJWT(tampered, pubPEM)
	require.Error(t, err)
}

func TestLoadKeyErrors(t *testing.T) {
	// invalid PEM
	_, err := LoadRSAPrivateKeyFromEnv("not a pem")
	require.Error(t, err)

	_, err = LoadRSAPublicKeyFromEnv("not a pem")
	require.Error(t, err)

	// no file-loader functions in this package; ensure env loaders error as expected
}

func TestSignFuncInjection(t *testing.T) {
	// generate RSA key
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	priv := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(pk)}
	privPEM := string(pem.EncodeToMemory(priv))

	// inject failing SignFunc
	old := SignFunc
	defer func() { SignFunc = old }()
	SignFunc = func(rand io.Reader, priv *rsa.PrivateKey, hash crypto.Hash, hashed []byte) ([]byte, error) {
		return nil, fmt.Errorf("sign fail")
	}

	auth := JWTAuth{}
	_, err = auth.GenerateJWT(map[string]any{"alg": "RS256"}, map[string]any{"a": 1}, privPEM)
	require.Error(t, err)
}

func TestEncodeMapError(t *testing.T) {
	auth := JWTAuth{}
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	priv := &pem.Block{Type: rsaPrivateKeyType, Bytes: x509.MarshalPKCS1PrivateKey(pk)}
	require.NoError(t, err)

	privPEM := string(pem.EncodeToMemory(priv))

	bad := map[string]any{
		"f": func() {},
	}

	t.Run("bad_header", func(t *testing.T) {

		got, err := auth.GenerateJWT(bad, map[string]any{"a": 1}, privPEM)

		require.Error(t, err)
		require.Empty(t, got)
	})

	t.Run("bad_payload", func(t *testing.T) {
		got, err := auth.GenerateJWT(map[string]any{"alg": "RS256"}, bad, privPEM)

		require.Error(t, err)
		require.Empty(t, got)
	})

}
