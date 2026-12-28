package messaging

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var errSNS = errors.New("invalid SNS notification")
var topicPattern = regexp.MustCompile(`^arn:aws:sns:([a-z]{2}(?:-gov)?-[a-z]+-[0-9]+):([0-9]{12}):[A-Za-z0-9_-]{1,256}$`)
var certPathPattern = regexp.MustCompile(`^/SimpleNotificationService-[a-fA-F0-9]{32}\.pem$`)

type snsEnvelope struct {
	Type             string
	Message          string
	MessageId        string
	Subject          *string
	Timestamp        string
	TopicArn         string
	SignatureVersion string
	Signature        string
	SigningCertURL   string
	SubscribeURL     string
	Token            string
}

// Only notifications signed with SNS signature version 2 are accepted. Never
// follow redirects or fetch URLs supplied by a subscription confirmation.
func snsCanonical(n snsEnvelope) string {
	fields := [][2]string{{"Message", n.Message}, {"MessageId", n.MessageId}}
	if n.Type == "SubscriptionConfirmation" || n.Type == "UnsubscribeConfirmation" {
		fields = append(fields, [2]string{"SubscribeURL", n.SubscribeURL}, [2]string{"Timestamp", n.Timestamp}, [2]string{"Token", n.Token})
	} else {
		if n.Subject != nil {
			fields = append(fields, [2]string{"Subject", *n.Subject})
		}
		fields = append(fields, [2]string{"Timestamp", n.Timestamp})
	}
	fields = append(fields, [2]string{"TopicArn", n.TopicArn}, [2]string{"Type", n.Type})
	var b strings.Builder
	for _, f := range fields {
		fmt.Fprintf(&b, "%s\n%s\n", f[0], f[1])
	}
	return b.String()
}
func snsCertURL(n snsEnvelope) (string, error) {
	m := topicPattern.FindStringSubmatch(n.TopicArn)
	u, e := url.Parse(n.SigningCertURL)
	if e != nil || len(m) != 3 || u.Scheme != "https" || u.Host != "sns."+m[1]+".amazonaws.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !certPathPattern.MatchString(u.EscapedPath()) {
		return "", errSNS
	}
	return u.String(), nil
}
func verifySNS(n snsEnvelope, cert []byte) error {
	if (n.Type != "Notification" && n.Type != "SubscriptionConfirmation") || n.SignatureVersion != "2" || n.MessageId == "" || len(n.MessageId) > 200 {
		return errSNS
	}
	if _, err := time.Parse(time.RFC3339, n.Timestamp); err != nil {
		return errSNS
	}
	block, _ := pem.Decode(cert)
	if block == nil {
		return errSNS
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errSNS
	}
	key, ok := parsed.PublicKey.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || time.Now().Before(parsed.NotBefore) || time.Now().After(parsed.NotAfter) {
		return errSNS
	}
	sig, err := base64.StdEncoding.DecodeString(n.Signature)
	if err != nil {
		return errSNS
	}
	hash := sha256.Sum256([]byte(snsCanonical(n)))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sig) != nil {
		return errSNS
	}
	return nil
}

var certSlots = make(chan struct{}, 16)
var certCache = struct {
	sync.Mutex
	entries map[string]cachedCert
}{entries: map[string]cachedCert{}}

type cachedCert struct {
	data  []byte
	until time.Time
}

func rememberCert(n snsEnvelope, b []byte) {
	certCache.Lock()
	defer certCache.Unlock()
	if len(certCache.entries) >= 64 {
		certCache.entries = map[string]cachedCert{}
	}
	certCache.entries[n.SigningCertURL] = cachedCert{append([]byte(nil), b...), time.Now().Add(time.Hour)}
}

func fetchSNSCert(ctx context.Context, n snsEnvelope) ([]byte, error) {
	target, err := snsCertURL(n)
	if err != nil || (n.Type != "Notification" && n.Type != "SubscriptionConfirmation") || n.SignatureVersion != "2" {
		return nil, errSNS
	}
	certCache.Lock()
	cached, ok := certCache.entries[target]
	certCache.Unlock()
	if ok && time.Now().Before(cached.until) {
		return cached.data, nil
	}
	select {
	case certSlots <- struct{}{}:
		defer func() { <-certSlots }()
	default:
		return nil, errSNS
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", target, nil)
	if err != nil {
		return nil, errSNS
	}
	client := &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil, errSNS
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errSNS
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 32769))
	if err != nil || len(b) > 32768 {
		return nil, errSNS
	}
	return b, nil
}
func parseSNS(raw []byte) (snsEnvelope, error) {
	var n snsEnvelope
	if json.Unmarshal(raw, &n) != nil {
		return n, errSNS
	}
	if _, e := snsCertURL(n); e != nil {
		return n, e
	}
	return n, nil
}

// Confirm only a previously configured topic; construct the AWS endpoint
// locally instead of following the notification's SubscribeURL.
func confirmSNS(ctx context.Context, n snsEnvelope) error {
	m := topicPattern.FindStringSubmatch(n.TopicArn)
	if len(m) != 3 || n.Type != "SubscriptionConfirmation" || n.Token == "" || len(n.Token) > 2048 {
		return errSNS
	}
	q := url.Values{"Action": {"ConfirmSubscription"}, "TopicArn": {n.TopicArn}, "Token": {n.Token}, "Version": {"2010-03-31"}}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://sns."+m[1]+".amazonaws.com/?"+q.Encode(), nil)
	if e != nil {
		return errSNS
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return errSNS
	}
	return nil
}
