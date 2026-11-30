package detect

import (
	"encoding/base64"
	"github.com/andreeyka/llm-guard/engine/internal/domain"
	"net/url"
	"strings"
	"time"
)

const (
	maxAzureStorageToken = 8192
	azureAccountKeyBytes = 64
	azureAccountSASBytes = 32
)

// A per-rule, per-detection memo belongs to the scan, not the Engine.
// Reverse-ordered candidates within one token share its original bounds and
// structural result. A rejected substring's geometry/value never poisons the
// whole structure: parsed is set only after a confirmed complete field value.
// No secret bytes or decoded fields are retained here.
type azureStorageScan struct {
	token     domain.Span
	structure domain.Span
	parsed    bool
	valid     bool
}

func (s *azureStorageScan) prepareToken(text string, match domain.Span) bool {
	if s.token.End != 0 && match.Start >= s.token.Start && match.End <= s.token.End {
		return false
	}
	token, bounded := azureStorageToken(text, match)
	*s = azureStorageScan{token: token}
	if bounded {
		s.structure = token
	}
	return true
}

// Supported embeddings have ASCII whitespace or quote/bracket boundaries.
// In particular ; & % = , . and ? are NOT fences: cutting there could accept
// a suffix of a malformed or duplicate structure. Locate each original token
// once, including oversize tokens; only <=8192 bytes can enter structural parsing.
func azureStorageToken(text string, match domain.Span) (domain.Span, bool) {
	start, end := int(match.Start), int(match.End)
	if start < 0 || end <= start || end > len(text) {
		return domain.Span{}, false
	}
	for start > 0 && !azureStorageDelimiter(text[start-1]) {
		start--
	}
	for end < len(text) && !azureStorageDelimiter(text[end]) {
		end++
	}
	return domain.Span{Start: domain.ByteOffset(start), End: domain.ByteOffset(end)}, end-start <= maxAzureStorageToken
}

func azureStorageDelimiter(b byte) bool {
	return strings.ContainsRune(" \t\r\n\"'`()[]{}<>", rune(b))
}

// Geometry is checked against the original bytes before any value decoding,
// including when the structure's rejection is already memoized. This only
// validates the existing value span; it never produces a replacement span.
func azureStorageFieldGeometry(text string, value, match, structure domain.Span, label string, separator byte) bool {
	return match.Start >= structure.Start && match.End <= structure.End &&
		value.Start == match.Start+domain.ByteOffset(len(label)) && value.End == match.End &&
		text[int(match.Start):int(value.Start)] == label &&
		(match.Start == structure.Start || text[int(match.Start)-1] == separator) &&
		(match.End == structure.End || text[int(match.End)] == separator)
}

func canonicalAzureBase64(value string, width int) bool {
	if len(value) != base64.StdEncoding.EncodedLen(width) {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == width && base64.StdEncoding.EncodeToString(decoded) == value
}

type azureConnectionField string

const (
	azureAccountName     azureConnectionField = "AccountName"
	azureAccountKey      azureConnectionField = "AccountKey"
	azureDefaultProtocol azureConnectionField = "DefaultEndpointsProtocol"
	azureEndpointSuffix  azureConnectionField = "EndpointSuffix"
	azureBlobEndpoint    azureConnectionField = "BlobEndpoint"
	azureQueueEndpoint   azureConnectionField = "QueueEndpoint"
	azureTableEndpoint   azureConnectionField = "TableEndpoint"
	azureFileEndpoint    azureConnectionField = "FileEndpoint"
)

func (s *azureStorageScan) accountKeyValid(text string, value, match domain.Span) bool {
	if value.End-value.Start != domain.ByteOffset(base64.StdEncoding.EncodedLen(azureAccountKeyBytes)) {
		return false
	}
	s.prepareToken(text, match)
	if !azureStorageFieldGeometry(text, value, match, s.structure, "AccountKey=", ';') {
		return false
	}
	if !s.parsed && canonicalAzureBase64(text[int(value.Start):int(value.End)], azureAccountKeyBytes) {
		s.parsed = true
		s.valid = azureStorageConnectionValid(text[int(s.structure.Start):int(s.structure.End)])
	}
	return s.parsed && s.valid
}

func azureStorageConnectionValid(connection string) bool {
	connection = strings.TrimSuffix(connection, ";")
	seen := make(map[azureConnectionField]struct{})
	var hasAccount, hasContext bool
	for _, field := range strings.Split(connection, ";") {
		name, v, found := strings.Cut(field, "=")
		id := azureConnectionField(name)
		if _, duplicate := seen[id]; duplicate || !found || v == "" {
			return false
		}
		seen[id] = struct{}{}
		switch id {
		case azureAccountName:
			if len(v) < 3 || len(v) > 24 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
				return false
			}
			hasAccount = true
		case azureAccountKey:
			// Its exact capture/geometry/canonical value was validated before
			// parsing. Duplicate fields are rejected independently above.
		case azureDefaultProtocol:
			if v != "http" && v != "https" {
				return false
			}
			hasContext = true
		case azureEndpointSuffix:
			if !strings.Contains(v, ".") || strings.Trim(v, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "" {
				return false
			}
		case azureBlobEndpoint, azureQueueEndpoint, azureTableEndpoint, azureFileEndpoint:
			endpoint, err := url.Parse(v)
			if err != nil || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Hostname() == "" ||
				endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
				return false
			}
			hasContext = true
		default:
			return false
		}
	}
	return hasAccount && hasContext
}

type azureSASField string

const (
	azureSASVersion     azureSASField = "sv"
	azureSASServices    azureSASField = "ss"
	azureSASResources   azureSASField = "srt"
	azureSASPermissions azureSASField = "sp"
	azureSASExpiry      azureSASField = "se"
	azureSASSignature   azureSASField = "sig"

	azureSASSignedResource             azureSASField = "sr"
	azureSASSignedObjectID             azureSASField = "skoid"
	azureSASSignedTenantID             azureSASField = "sktid"
	azureSASSignedKeyStart             azureSASField = "skt"
	azureSASSignedKeyExpiry            azureSASField = "ske"
	azureSASSignedKeyService           azureSASField = "sks"
	azureSASSignedKeyVersion           azureSASField = "skv"
	azureSASSignedAuthorizedObjectID   azureSASField = "saoid"
	azureSASSignedUnauthorizedObjectID azureSASField = "suoid"
	azureSASSignedCorrelationID        azureSASField = "scid"
)

func (s *azureStorageScan) accountSASValid(text string, value, match domain.Span) bool {
	// A 32-byte canonical Base64 representation is exactly 44 bytes. Percent
	// encoding can expand each original byte at most threefold; reject other
	// widths before token traversal, QueryUnescape, ParseQuery or Base64 decode.
	width := domain.ByteOffset(base64.StdEncoding.EncodedLen(azureAccountSASBytes))
	if rawWidth := value.End - value.Start; rawWidth < width || rawWidth > 3*width {
		return false
	}
	if s.prepareToken(text, match) && s.structure.End != 0 {
		s.structure = azureStorageSASStructure(text, s.token)
	}
	if !azureStorageFieldGeometry(text, value, match, s.structure, "sig=", '&') {
		return false
	}
	if !s.parsed {
		decoded, err := url.QueryUnescape(text[int(value.Start):int(value.End)])
		if err != nil || !canonicalAzureBase64(decoded, azureAccountSASBytes) {
			return false
		}
		s.parsed = true
		s.valid = azureStorageSASFieldsValid(text[int(s.structure.Start):int(s.structure.End)])
	}
	return s.valid
}

func azureStorageSASStructure(text string, token domain.Span) domain.Span {
	query := text[int(token.Start):int(token.End)]
	queryStart := int(token.Start)
	if strings.HasPrefix(query, "sas_token=") {
		queryStart += len("sas_token=")
		query = strings.TrimPrefix(query, "sas_token=")
	} else if strings.HasPrefix(query, "https://") || strings.HasPrefix(query, "http://") {
		resource, err := url.Parse(query)
		if err != nil || resource.Hostname() == "" || resource.User != nil {
			return domain.Span{}
		}
		question := strings.IndexByte(query, '?')
		if question < 0 {
			return domain.Span{}
		}
		queryStart += question + 1
		query = resource.RawQuery
	} else if strings.HasPrefix(query, "?") {
		queryStart++
		query = strings.TrimPrefix(query, "?")
	}
	return domain.Span{Start: domain.ByteOffset(queryStart), End: domain.ByteOffset(queryStart + len(query))}
}

// Only account SAS is claimed. Query field order is independent; keys must be
// literal, case-sensitive ASCII. Nonsecret query metadata is retained. Every
// parameter must have one nonempty value and valid percent encoding. The exact
// sig capture was validated before parsing. Encoded plus (%2B) is supported;
// a raw plus has form semantics and is not Base64 '+'.
func azureStorageSASFieldsValid(query string) bool {
	fields, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	for _, pair := range strings.Split(query, "&") {
		name, _, found := strings.Cut(pair, "=")
		if !found || name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return false
		}
		// Exact documented service/delegation indicators, never a metadata
		// prefix: unrelated fields such as skip and sku remain nonsecret data.
		switch azureSASField(name) {
		case azureSASSignedResource, azureSASSignedObjectID, azureSASSignedTenantID,
			azureSASSignedKeyStart, azureSASSignedKeyExpiry, azureSASSignedKeyService, azureSASSignedKeyVersion,
			azureSASSignedAuthorizedObjectID, azureSASSignedUnauthorizedObjectID, azureSASSignedCorrelationID:
			return false
		}
	}
	for _, values := range fields {
		if len(values) != 1 || values[0] == "" {
			return false
		}
	}
	get := func(field azureSASField) string { return fields.Get(string(field)) }
	if _, err := time.Parse(time.DateOnly, get(azureSASVersion)); err != nil {
		return false
	}
	return azureSASSubset(get(azureSASServices), "bqtf") && azureSASSubset(get(azureSASResources), "sco") &&
		azureSASSubset(get(azureSASPermissions), "rwdxylacuptfi") && azureSASDate(get(azureSASExpiry)) && get(azureSASSignature) != ""
}

func azureSASSubset(value, alphabet string) bool {
	if value == "" {
		return false
	}
	var seen uint32
	for _, r := range value {
		index := strings.IndexRune(alphabet, r)
		if index < 0 || seen&(1<<index) != 0 {
			return false
		}
		seen |= 1 << index
	}
	return true
}

// Expiry is a calendar date or UTC RFC3339 timestamp (including fractional
// seconds). No clock, expiry policy, signing/key access or crypto validation.
func azureSASDate(value string) bool {
	if _, err := time.Parse(time.DateOnly, value); err == nil {
		return true
	}
	if !strings.HasSuffix(value, "Z") {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}
