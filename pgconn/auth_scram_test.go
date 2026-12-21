package pgconn

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hanzoai/pgx/v5/pgproto3"
	"github.com/stretchr/testify/require"
)

func generateSelfSignedCert(t *testing.T, sigAlg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()

	var (
		priv crypto.Signer
		err  error
	)
	switch sigAlg {
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case x509.ECDSAWithSHA384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case x509.ECDSAWithSHA512:
		priv, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case x509.PureEd25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case x509.MLDSA44:
		priv, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case x509.MLDSA65:
		priv, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case x509.MLDSA87:
		priv, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("unsupported signature algorithm: %v", sigAlg)
	}
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "test"},
		NotBefore:          time.Now().Add(-time.Minute),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: sigAlg,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
		Leaf:        cert,
	}
}

// tlsConnWithCert performs a TLS handshake over a net.Pipe using the given
// certificate and returns the client-side *tls.Conn with peer certificates
// populated.
func tlsConnWithCert(t *testing.T, cert tls.Certificate) *tls.Conn {
	t.Helper()

	clientConn, serverConn := net.Pipe()

	t.Cleanup(func() {
		clientConn.Close()
		serverConn.Close()
	})

	tlsServer := tls.Server(serverConn, &tls.Config{
		Certificates: []tls.Certificate{cert},
	})

	tlsClient := tls.Client(clientConn, &tls.Config{
		InsecureSkipVerify: true,
	})

	errChan := make(chan error, 1)
	go func() { errChan <- tlsServer.Handshake() }()

	require.NoError(t, tlsClient.Handshake())
	require.NoError(t, <-errChan)

	return tlsClient
}

func TestGetTLSCertificateHash(t *testing.T) {
	t.Parallel()

	t.Run("SHA1", func(t *testing.T) {
		t.Parallel()

		// Per RFC 5929 section 4.1: SHA-1 signed certs use SHA-256 for the hash.
		cert := generateSelfSignedCert(t, x509.ECDSAWithSHA1)
		tlsConn := tlsConnWithCert(t, cert)

		hash, err := getTLSCertificateHash(tlsConn)
		require.NoError(t, err)
		want := sha256.Sum256(cert.Leaf.Raw)
		require.Equal(t, want[:], hash)
	})

	t.Run("SHA256", func(t *testing.T) {
		t.Parallel()

		cert := generateSelfSignedCert(t, x509.ECDSAWithSHA256)
		tlsConn := tlsConnWithCert(t, cert)

		hash, err := getTLSCertificateHash(tlsConn)
		require.NoError(t, err)
		want := sha256.Sum256(cert.Leaf.Raw)
		require.Equal(t, want[:], hash)
	})

	t.Run("SHA384", func(t *testing.T) {
		t.Parallel()

		cert := generateSelfSignedCert(t, x509.ECDSAWithSHA384)
		tlsConn := tlsConnWithCert(t, cert)

		hash, err := getTLSCertificateHash(tlsConn)
		require.NoError(t, err)
		want := sha512.Sum384(cert.Leaf.Raw)
		require.Equal(t, want[:], hash)
	})

	t.Run("SHA512", func(t *testing.T) {
		t.Parallel()

		cert := generateSelfSignedCert(t, x509.ECDSAWithSHA512)
		tlsConn := tlsConnWithCert(t, cert)

		hash, err := getTLSCertificateHash(tlsConn)
		require.NoError(t, err)
		want := sha512.Sum512(cert.Leaf.Raw)
		require.Equal(t, want[:], hash)
	})

	t.Run("RSA_SHA256", func(t *testing.T) {
		t.Parallel()

		cert := generateSelfSignedCert(t, x509.SHA256WithRSA)
		tlsConn := tlsConnWithCert(t, cert)

		hash, err := getTLSCertificateHash(tlsConn)
		require.NoError(t, err)
		want := sha256.Sum256(cert.Leaf.Raw)
		require.Equal(t, want[:], hash)
	})

	for _, tc := range []struct {
		name   string
		sigAlg x509.SignatureAlgorithm
	}{
		{"PureEd25519", x509.PureEd25519},
		{"MLDSA44", x509.MLDSA44},
		{"MLDSA65", x509.MLDSA65},
		{"MLDSA87", x509.MLDSA87},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cert := generateSelfSignedCert(t, tc.sigAlg)
			require.Equal(t, tc.sigAlg, cert.Leaf.SignatureAlgorithm)
			tlsConn := tlsConnWithCert(t, cert)

			hash, err := getTLSCertificateHash(tlsConn)
			require.NoError(t, err)
			want := sha256.Sum256(cert.Leaf.Raw)
			require.Equal(t, want[:], hash)
		})
	}
}

func TestScramClientFirstMessage(t *testing.T) {
	t.Parallel()

	t.Run("ChannelBindingNotSupported", func(t *testing.T) {
		t.Parallel()

		client, err := newScramClient([]string{scramSHA256Name}, "secret")
		require.NoError(t, err)

		firstMessage := client.clientFirstMessage()

		require.True(t, bytes.HasPrefix(firstMessage, []byte("n,,")))
		require.True(t, bytes.HasSuffix(firstMessage, client.clientNonce))
	})

	t.Run("ChannelBindingClientSupported", func(t *testing.T) {
		t.Parallel()

		client, err := newScramClient([]string{scramSHA256Name}, "secret")
		require.NoError(t, err)

		client.authMechanism = scramSHA256Name
		client.hasTLS = true
		client.channelBindingData = []byte{1, 2, 3}

		firstMessage := client.clientFirstMessage()
		require.True(t, bytes.HasPrefix(firstMessage, []byte("y,,")))
	})

	t.Run("ChannelBindingTLSWithoutCertHash", func(t *testing.T) {
		t.Parallel()

		// When cert hash is unavailable (certHash == nil), the client does not
		// have channel binding capability for this TLS connection and MUST send
		// "n,," (never "y,,") to avoid false RFC 5802 downgrade rejections.
		client, err := newScramClient([]string{scramSHA256Name}, "secret")
		require.NoError(t, err)

		client.authMechanism = scramSHA256Name
		client.hasTLS = true
		client.channelBindingData = nil

		firstMessage := client.clientFirstMessage()
		require.True(t, bytes.HasPrefix(firstMessage, []byte("n,,")))
	})

	t.Run("ChannelBindingActive", func(t *testing.T) {
		t.Parallel()

		client, err := newScramClient([]string{scramSHA256Name, scramSHA256PlusName}, "secret")
		require.NoError(t, err)

		client.authMechanism = scramSHA256PlusName
		client.channelBindingData = []byte{1, 2, 3}

		firstMessage := client.clientFirstMessage()
		require.True(t, bytes.HasPrefix(firstMessage, []byte("p=tls-server-end-point,,")))
	})
}

func TestScramClientFinalMessage(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) *scramClient {
		t.Helper()

		return &scramClient{
			clientNonce:   []byte("testnonce"),
			password:      "secret",
			authMechanism: scramSHA256Name,
		}
	}

	// withServerChallenge advances the scramClient through the client-first
	// and server-first (challenge) messages, leaving it ready to produce the
	// client-final-message.
	withServerChallenge := func(t *testing.T, sc *scramClient) {
		t.Helper()

		sc.clientFirstMessage()

		serverNonce := string(sc.clientNonce) + "servernonce"
		salt := base64.StdEncoding.EncodeToString([]byte("testsalt"))
		serverFirstMsg := fmt.Sprintf("r=%s,s=%s,i=4096", serverNonce, salt)
		require.NoError(t, sc.recvServerFirstMessage([]byte(serverFirstMsg)))
	}

	t.Run("ChannelBindingNone", func(t *testing.T) {
		t.Parallel()

		sc := setup(t)
		withServerChallenge(t, sc)

		msg := sc.clientFinalMessage()

		expected := base64.StdEncoding.EncodeToString([]byte("n,,"))
		require.Contains(t, msg, "c="+expected)
	})

	t.Run("ChannelBindingClientSupports", func(t *testing.T) {
		t.Parallel()

		sc := setup(t)
		sc.hasTLS = true
		sc.channelBindingData = []byte{1, 2, 3}

		withServerChallenge(t, sc)

		msg := sc.clientFinalMessage()

		expected := base64.StdEncoding.EncodeToString([]byte("y,,"))
		require.Contains(t, msg, "c="+expected)
	})

	t.Run("ChannelBindingTLSWithoutCertHash", func(t *testing.T) {
		t.Parallel()

		sc := setup(t)
		sc.hasTLS = true
		sc.channelBindingData = nil

		withServerChallenge(t, sc)

		msg := sc.clientFinalMessage()

		expected := base64.StdEncoding.EncodeToString([]byte("n,,"))
		require.Contains(t, msg, "c="+expected)
	})

	t.Run("ChannelBindingActive", func(t *testing.T) {
		t.Parallel()

		sc := setup(t)
		sc.authMechanism = scramSHA256PlusName
		sc.hasTLS = true
		sc.channelBindingData = []byte{1, 2, 3}

		withServerChallenge(t, sc)

		msg := sc.clientFinalMessage()

		expected := base64.StdEncoding.EncodeToString(append([]byte("p=tls-server-end-point,,"), 0x01, 0x02, 0x03))
		require.Contains(t, msg, "c="+expected)
	})
}

// scramPasswordPreparationTests are the expected results of PostgreSQL's
// pg_saslprep. A failed preparation leaves the password unchanged.
var scramPasswordPreparationTests = []struct {
	name     string
	password string
	want     string
}{
	{"ASCII", "secret", "secret"},
	{"ASCII control character", "a\u0007b", "a\u0007b"},
	{"normalization", "A\u030a", "\u00c5"},
	{"compatibility normalization", "pass-\uff26", "pass-F"},
	{"Hangul syllables", "\ube44\ubc00\ubc88\ud638", "\ube44\ubc00\ubc88\ud638"},
	{"Hangul compatibility jamo", "pass-\u314b", "pass-\u110f"},
	{"space mapping", "a\u00a0b", "a b"},
	{"zero width space mapping", "a\u200bb", "a b"},
	{"mapped to nothing", "soft\u00adhyphen", "softhyphen"},
	{"only mapped to nothing", "\u00ad\u200c", "\u00ad\u200c"},
	{"assigned supplementary character", "A\u030a\U00010400", "\u00c5\U00010400"},
	{"prohibited character", "A\u030a\u0007", "A\u030a\u0007"},
	{"prohibited non-ASCII character", "\uff26\ue000", "\uff26\ue000"},
	{"unassigned BMP character", "A\u030a\u0221", "A\u030a\u0221"},
	{"unassigned with compatibility decomposition", "pass\u2c7c", "pass\u2c7c"},
	{"Unicode 16 character", "A\u030a\U0001fae9", "A\u030a\U0001fae9"},
	{"Unicode 17 character", "A\u030a\U0001faea", "A\u030a\U0001faea"},
	{"unassigned preserves space mapping", "a\u00a0\U0001faea", "a\u00a0\U0001faea"},
	{"right-to-left", "\u05d0\uff11\u05d1", "\u05d01\u05d1"},
	{"right-to-left with left-to-right character", "\u05d0\uff26\u05d1", "\u05d0\uff26\u05d1"},
	{"right-to-left not last", "\u05d0\uff11", "\u05d0\uff11"},
	// x/text would insert U+034F after 30 non-starters; PostgreSQL does not.
	{"long run of combining marks", "x" + strings.Repeat("\u0301", 31), "x" + strings.Repeat("\u0301", 31)},
	{"mapped long run of combining marks", "\u00a0x" + strings.Repeat("\u0301", 31), " x" + strings.Repeat("\u0301", 31)},
	{"composed long run of combining marks", "a" + strings.Repeat("\u0301", 35), "\u00e1" + strings.Repeat("\u0301", 34)},
}

func TestScramClientPasswordPreparation(t *testing.T) {
	t.Parallel()

	for _, tt := range scramPasswordPreparationTests {
		t.Run(tt.name, func(t *testing.T) {
			sc, err := newScramClient([]string{scramSHA256Name}, tt.password)
			require.NoError(t, err)
			require.Equal(t, tt.want, sc.password)
		})
	}

	// The server cannot store a password that is not valid UTF-8, so this case
	// is not in scramPasswordPreparationTests.
	require.Equal(t, "\uff26\xff", normalizeScramPassword("\uff26\xff"))
}

// TestScramPasswordPreparationMatchesServer checks that pgx prepares each
// password as the server does when it computes the SCRAM secret.
func TestScramPasswordPreparationMatchesServer(t *testing.T) {
	t.Parallel()

	connString := os.Getenv("PGX_TEST_DATABASE")
	if connString == "" {
		t.Skip("Skipping due to missing environment variable PGX_TEST_DATABASE")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := Connect(ctx, connString)
	require.NoError(t, err)
	defer conn.Close(ctx)

	if conn.ParameterStatus("crdb_version") != "" {
		t.Skip("CockroachDB does not prepare passwords with SASLprep")
	}
	if conn.ParameterStatus("server_encoding") != "UTF8" {
		t.Skip("Storing non-ASCII passwords unchanged requires a UTF8 database")
	}
	if conn.ParameterStatus("is_superuser") != "on" {
		t.Skip("Reading SCRAM secrets from pg_authid requires a superuser")
	}
	_, err = conn.Exec(ctx, "set client_encoding = 'UTF8'").ReadAll()
	require.NoError(t, err)

	for _, tt := range scramPasswordPreparationTests {
		t.Run(tt.name, func(t *testing.T) {
			literal, err := conn.EscapeString(tt.password)
			require.NoError(t, err)

			// The role is rolled back, so it is never visible to other sessions. Roll
			// back in a cleanup so that a failed case does not leave the shared
			// connection in an aborted transaction for the cases after it.
			t.Cleanup(func() { conn.Exec(ctx, "rollback").ReadAll() })
			results, err := conn.Exec(ctx, `begin;
set local password_encryption = 'scram-sha-256';
create role pgx_scram_preparation_test password '`+literal+`';
select rolpassword from pg_authid where rolname = 'pgx_scram_preparation_test'`).ReadAll()
			require.NoError(t, err)
			require.Len(t, results, 4)
			require.Len(t, results[3].Rows, 1)
			secret := string(results[3].Rows[0][0])

			// SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>
			mechanism, rest, _ := strings.Cut(secret, "$")
			require.Equal(t, "SCRAM-SHA-256", mechanism)
			params, keys, _ := strings.Cut(rest, "$")
			iterationsText, saltText, _ := strings.Cut(params, ":")
			iterations, err := strconv.Atoi(iterationsText)
			require.NoError(t, err)
			salt, err := base64.StdEncoding.DecodeString(saltText)
			require.NoError(t, err)

			saltedPassword, err := pbkdf2.Key(sha256.New, normalizeScramPassword(tt.password), salt, iterations, 32)
			require.NoError(t, err)
			storedKey := sha256.Sum256(computeHMAC(saltedPassword, []byte("Client Key")))
			serverKey := computeHMAC(saltedPassword, []byte("Server Key"))
			want := base64.StdEncoding.EncodeToString(storedKey[:]) + ":" + base64.StdEncoding.EncodeToString(serverKey)
			require.Equal(t, want, keys)
		})
	}
}

func TestScramClientMechanismValidation(t *testing.T) {
	t.Parallel()

	// Server does not support SSL.
	_, err := newScramClient([]string{scramSHA256Name}, "password")
	require.NoError(t, err)

	// Server supports SSL.
	_, err = newScramClient([]string{scramSHA256PlusName, scramSHA256Name}, "password")
	require.NoError(t, err)

	// Invalid.
	_, err = newScramClient([]string{"MD5"}, "password")
	require.Error(t, err)
}

func TestScramClientRecvServerFirstMessage(t *testing.T) {
	t.Parallel()

	clientNonce := "testnonce"
	serverNonce := clientNonce + "servernonce"
	salt := "testsalt"
	saltEncoded := base64.StdEncoding.EncodeToString([]byte(salt))

	t.Run("Valid", func(t *testing.T) {
		t.Parallel()

		// SCRAM server-first-message has the form: r=<client+server nonce>,s=<base64 salt>,i=<iterations>
		validMsg := fmt.Sprintf("r=%s,s=%s,i=%d", serverNonce, saltEncoded, 4096)

		sc := &scramClient{clientNonce: []byte(clientNonce)}
		err := sc.recvServerFirstMessage([]byte(validMsg))
		require.NoError(t, err)

		require.Equal(t, []byte(serverNonce), sc.clientAndServerNonce)
		require.Equal(t, []byte(salt), sc.salt)
		require.Equal(t, 4096, sc.iterations)
	})

	t.Run("Invalid", func(t *testing.T) {
		t.Parallel()
		sc := &scramClient{clientNonce: []byte(clientNonce)}

		// Missing nonce.
		{
			err := sc.recvServerFirstMessage([]byte("s=" + saltEncoded + ",i=4096"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "did not include r=")
		}

		// Missing salt.
		{
			err := sc.recvServerFirstMessage([]byte("r=" + serverNonce + ",i=4096"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "did not include s=")
		}

		// Missing iterations.
		{
			err := sc.recvServerFirstMessage([]byte("r=" + serverNonce + ",s=" + saltEncoded))
			require.Error(t, err)
			require.Contains(t, err.Error(), "did not include i=")
		}

		// Invalid salt encoding.
		{
			err := sc.recvServerFirstMessage([]byte("r=" + serverNonce + ",s=%%%invalid,i=4096"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid SCRAM salt")
		}

		// Non-numeric iteration count.
		{
			err := sc.recvServerFirstMessage([]byte("r=" + serverNonce + ",s=" + saltEncoded + ",i=notanumber"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid SCRAM iteration count")
		}

		// Zero iteration count.
		{
			err := sc.recvServerFirstMessage([]byte("r=" + serverNonce + ",s=" + saltEncoded + ",i=0"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid SCRAM iteration count")
		}

		// Nonce missing client prefix.
		{
			err := sc.recvServerFirstMessage([]byte("r=wrongnonce,s=" + saltEncoded + ",i=4096"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "did not start with client nonce")
		}

		// Nonce without server contribution.
		{
			err := sc.recvServerFirstMessage([]byte("r=" + clientNonce + ",s=" + saltEncoded + ",i=4096"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "did not include server nonce")
		}
	})
}

func TestScramClientRecvServerFinalMessage(t *testing.T) {
	t.Parallel()

	setup := func(t *testing.T) *scramClient {
		t.Helper()

		// Build a scramClient that has completed the full message exchange up
		// through clientFinalMessage, ready to receive server-final-message.
		sc := &scramClient{
			clientNonce:   []byte("testnonce"),
			authMechanism: scramSHA256Name,
			password:      "secret",
		}
		sc.clientFirstMessage()

		serverNonce := string(sc.clientNonce) + "servernonce"
		salt := base64.StdEncoding.EncodeToString([]byte("testsalt"))
		serverFirstMsg := fmt.Sprintf("r=%s,s=%s,i=4096", serverNonce, salt)
		require.NoError(t, sc.recvServerFirstMessage([]byte(serverFirstMsg)))

		sc.clientFinalMessage()

		return sc
	}

	t.Run("Valid", func(t *testing.T) {
		t.Parallel()

		sc := setup(t)

		validSignature := computeServerSignature(sc.saltedPassword, sc.authMessage)
		err := sc.recvServerFinalMessage(append([]byte("v="), validSignature...))
		require.NoError(t, err)
	})

	t.Run("Invalid", func(t *testing.T) {
		t.Parallel()

		sc := setup(t)

		// Missing server signature attribute.
		{
			err := sc.recvServerFinalMessage([]byte("e=some-error"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid SCRAM server-final-message")
		}

		// Invalid server signature.
		{
			wrongSig := base64.StdEncoding.EncodeToString([]byte("wrong"))
			err := sc.recvServerFinalMessage([]byte("v=" + wrongSig))
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid SCRAM ServerSignature")
		}
	})
}

func TestConnectChannelBindingPurePQAndEd25519(t *testing.T) {
	t.Parallel()

	algs := []struct {
		name   string
		sigAlg x509.SignatureAlgorithm
	}{
		{"MLDSA44", x509.MLDSA44},
		{"MLDSA65", x509.MLDSA65},
		{"MLDSA87", x509.MLDSA87},
		{"PureEd25519", x509.PureEd25519},
		{"RSA_SHA256", x509.SHA256WithRSA},
		{"ECDSA_SHA256", x509.ECDSAWithSHA256},
	}

	for _, alg := range algs {
		for _, mode := range []string{"prefer", "require"} {
			t.Run(alg.name+"/"+mode, func(t *testing.T) {
				t.Parallel()

				cert := generateSelfSignedCert(t, alg.sigAlg)
				wantHash := sha256.Sum256(cert.Leaf.Raw)

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()

				clientPipe, serverPipe := net.Pipe()
				defer clientPipe.Close()
				defer serverPipe.Close()
				require.NoError(t, serverPipe.SetDeadline(time.Now().Add(5*time.Second)))

				done := make(chan error, 1)
				go func() {
					defer serverPipe.Close()

					// Handle PostgreSQL SSLRequest upgrade.
					rawBackend := pgproto3.NewBackend(serverPipe, serverPipe)
					msg, err := rawBackend.ReceiveStartupMessage()
					if _, ok := msg.(*pgproto3.SSLRequest); !ok {
						done <- fmt.Errorf("expected SSLRequest, got %T: %v", msg, err)
						return
					}
					if _, err := serverPipe.Write([]byte{'S'}); err != nil {
						done <- err
						return
					}

					tlsServer := tls.Server(serverPipe, &tls.Config{
						MinVersion:   tls.VersionTLS13,
						Certificates: []tls.Certificate{cert},
					})
					if err := tlsServer.Handshake(); err != nil {
						done <- err
						return
					}

					b := pgproto3.NewBackend(tlsServer, tlsServer)
					if _, err := b.ReceiveStartupMessage(); err != nil {
						done <- err
						return
					}

					b.Send(&pgproto3.AuthenticationSASL{AuthMechanisms: []string{scramSHA256PlusName, scramSHA256Name}})
					if err := b.Flush(); err != nil {
						done <- err
						return
					}

					b.SetAuthType(pgproto3.AuthTypeSASL)
					msg, err = b.Receive()
					if err != nil {
						done <- err
						return
					}
					first, ok := msg.(*pgproto3.SASLInitialResponse)
					if !ok {
						done <- fmt.Errorf("expected SASLInitialResponse, got %T", msg)
						return
					}
					const header = "p=tls-server-end-point,,"
					if first.AuthMechanism != scramSHA256PlusName {
						done <- fmt.Errorf("expected %s, got %s", scramSHA256PlusName, first.AuthMechanism)
						return
					}
					if !bytes.HasPrefix(first.Data, []byte(header)) {
						done <- fmt.Errorf("expected GS2 header %q, got %q", header, string(first.Data))
						return
					}

					bare := strings.TrimPrefix(string(first.Data), header)
					_, nonce, ok := strings.Cut(bare, ",r=")
					if !ok {
						done <- fmt.Errorf("missing client nonce in %q", bare)
						return
					}
					serverFirst := "r=" + nonce + "servernonce,s=c2FsdA==,i=4096"
					b.Send(&pgproto3.AuthenticationSASLContinue{Data: []byte(serverFirst)})
					if err := b.Flush(); err != nil {
						done <- err
						return
					}

					b.SetAuthType(pgproto3.AuthTypeSASLContinue)
					msg, err = b.Receive()
					if err != nil {
						done <- err
						return
					}
					final, ok := msg.(*pgproto3.SASLResponse)
					if !ok {
						done <- fmt.Errorf("expected SASLResponse, got %T", msg)
						return
					}
					withoutProof, _, ok := strings.Cut(string(final.Data), ",p=")
					if !ok {
						done <- fmt.Errorf("missing proof in %q", string(final.Data))
						return
					}
					bindingB64, _, _ := strings.Cut(strings.TrimPrefix(withoutProof, "c="), ",")
					bindingData, err := base64.StdEncoding.DecodeString(bindingB64)
					if err != nil {
						done <- err
						return
					}
					wantBinding := append([]byte(header), wantHash[:]...)
					if !bytes.Equal(bindingData, wantBinding) {
						done <- fmt.Errorf("channel binding mismatch: got %x, want %x", bindingData, wantBinding)
						return
					}

					salted, err := pbkdf2.Key(sha256.New, "secret", []byte("salt"), 4096, 32)
					if err != nil {
						done <- err
						return
					}
					sig := computeServerSignature(salted, []byte(bare+","+serverFirst+","+withoutProof))
					b.Send(&pgproto3.AuthenticationSASLFinal{Data: append([]byte("v="), sig...)})
					b.Send(&pgproto3.AuthenticationOk{})
					b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
					if err := b.Flush(); err != nil {
						done <- err
						return
					}

					msg, err = b.Receive()
					if err != nil {
						done <- err
						return
					}
					if _, ok := msg.(*pgproto3.Terminate); !ok {
						done <- fmt.Errorf("expected Terminate, got %T", msg)
						return
					}
					done <- nil
				}()

				cfg, err := ParseConfig("host=127.0.0.1 user=test password=secret sslmode=require channel_binding=" + mode)
				require.NoError(t, err)
				cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) { return clientPipe, nil }

				conn, err := ConnectConfig(ctx, cfg)
				require.NoError(t, err)
				// The scripted server closes after Terminate without a TLS close_notify.
				_ = conn.Close(ctx)
				require.NoError(t, <-done)
			})
		}
	}
}
