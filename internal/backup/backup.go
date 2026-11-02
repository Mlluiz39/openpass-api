package backup

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/openpass/api/internal/admin"
	"github.com/openpass/api/internal/httpjson"
	"github.com/openpass/api/internal/secure"
)

const (
	FormatVersion    = "openpass.backup.v1"
	MIMEType         = "application/vnd.openpass.backup+json"
	BackupKDF        = "pbkdf2-sha256"
	BackupIterations = 600000
	backupSaltBytes  = 16
	backupKeyBytes   = 32
)

// Restore failures are classified so the panel can tell the user what to fix
// instead of showing one generic error for every case.
var (
	ErrInvalidBackup    = errors.New("invalid backup")
	ErrUnsupportedKDF   = errors.New("unsupported backup kdf")
	ErrPasswordRequired = errors.New("backup password required")
	ErrWrongPassword    = errors.New("wrong backup password")
	ErrKeyMismatch      = errors.New("backup key mismatch")
	ErrRestoreFailed    = errors.New("backup restore failed")
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// backupTables are exported in this order. Queries are owner-scoped;
// entries are scoped through their vault (they have no owner_id of their own).
var backupTables = []struct {
	name  string
	query string
}{
	{"api_keys", `SELECT * FROM api_keys WHERE owner_id = $1`},
	{"vaults", `SELECT * FROM vaults WHERE owner_id = $1`},
	{"entries", `SELECT e.* FROM entries e JOIN vaults v ON v.id = e.vault_id WHERE v.owner_id = $1`},
	{"backups", `SELECT * FROM backups WHERE owner_id = $1`},
	{"api_audit_logs", `SELECT * FROM api_audit_logs WHERE owner_id = $1`},
}

// restoreDeleteOrder clears only the restoring user's rows, in FK-safe order.
var restoreDeleteOrder = []struct {
	query string
}{
	{`DELETE FROM api_audit_logs WHERE owner_id = $1`},
	{`DELETE FROM backups WHERE owner_id = $1`},
	{`DELETE FROM entries WHERE vault_id IN (SELECT id FROM vaults WHERE owner_id = $1)`},
	{`DELETE FROM vaults WHERE owner_id = $1`},
	{`DELETE FROM api_keys WHERE owner_id = $1`},
}

var restoreInsertOrder = []string{
	"api_keys",
	"vaults",
	"entries",
	"backups",
	"api_audit_logs",
}

type Service struct {
	db        *sql.DB
	appSecret string
}

type File struct {
	Filename string
	Content  []byte
}

type document struct {
	Format    string                      `json:"format"`
	CreatedAt string                      `json:"created_at"`
	Tables    map[string][]map[string]any `json:"tables"`
	Counts    map[string]int              `json:"counts"`
	Meta      map[string]string           `json:"meta"`
}

type encryptedDocument struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	CreatedAt  string `json:"created_at"`
	KDF        string `json:"kdf,omitempty"`
	Salt       string `json:"salt,omitempty"`
	Iterations int    `json:"iterations,omitempty"`
	Ciphertext string `json:"ciphertext"`
	// Protected records whether the exporter used a user-chosen password.
	// It is only a hint for error messages: the AES-GCM tag still decides
	// whether a key is right, so tampering with this flag cannot open a
	// backup without the correct password.
	Protected bool `json:"protected,omitempty"`
}

func New(database *sql.DB, appSecret string) *Service {
	return &Service{db: database, appSecret: appSecret}
}

// Export produces an encrypted .opbackup snapshot of one user's data only:
// their API keys, vaults, entries, backup history and audit rows.
func (s *Service) Export(ctx context.Context, ownerID, password string) (File, error) {
	doc, err := s.collect(ctx, ownerID)
	if err != nil {
		return File{}, err
	}
	plaintext, err := json.Marshal(doc)
	if err != nil {
		return File{}, err
	}
	salt := make([]byte, backupSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return File{}, err
	}
	key := pbkdf2Key([]byte(s.passphrase(password)), salt, BackupIterations, backupKeyBytes, sha256.New)
	ciphertext, err := encryptWithKey(key, string(plaintext))
	if err != nil {
		return File{}, err
	}
	envelope := encryptedDocument{
		Format:     FormatVersion,
		Version:    1,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		KDF:        BackupKDF,
		Salt:       base64.RawURLEncoding.EncodeToString(salt),
		Iterations: BackupIterations,
		Ciphertext: ciphertext,
		Protected:  strings.TrimSpace(password) != "",
	}
	content, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return File{}, err
	}
	filename := "openpass-backup-" + time.Now().UTC().Format("20060102-150405") + ".opbackup"
	_ = s.record(ctx, ownerID, filename, len(content), "exported")
	return File{Filename: filename, Content: content}, nil
}

// Restore replaces the restoring user's data with the snapshot contents.
// Rows carrying another owner are re-owned: every inserted owner_id is
// forced to ownerID, so a crafted backup can never inject rows into a
// different account. Entries and audit rows are also checked against the
// vaults and API keys contained in the same snapshot.
func (s *Service) Restore(ctx context.Context, ownerID string, content []byte, password string) error {
	raw := bytes.TrimPrefix(bytes.TrimSpace(content), utf8BOM)
	var envelope encryptedDocument
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBackup, err)
	}
	if envelope.Format != FormatVersion || envelope.Ciphertext == "" {
		return ErrInvalidBackup
	}
	// A protected backup cannot be opened with the app secret. Tell the
	// panel it needs a password before spending a PBKDF2 round. The flag is
	// only a hint: the AES-GCM tag below still decides whether a key is
	// right, so a tampered flag cannot bypass the password.
	if envelope.Protected && strings.TrimSpace(password) == "" {
		return ErrPasswordRequired
	}
	plaintext, err := s.decryptEnvelope(envelope, password)
	if err != nil {
		if errors.Is(err, ErrUnsupportedKDF) || errors.Is(err, ErrInvalidBackup) {
			return err
		}
		// A non-empty password may be a browser autofill (or a typo). When
		// the file is not marked as password-protected, the exporter used
		// the app secret; retrying with it is safe because the app secret
		// cannot open a file that really has a password.
		if strings.TrimSpace(password) != "" && !envelope.Protected {
			if fallback, fallbackErr := s.decryptEnvelope(envelope, ""); fallbackErr == nil {
				plaintext, err = fallback, nil
			}
		}
		if err != nil {
			if strings.TrimSpace(password) == "" {
				return fmt.Errorf("%w: %v", ErrKeyMismatch, err)
			}
			return fmt.Errorf("%w: %v", ErrWrongPassword, err)
		}
	}
	var doc document
	decoder := json.NewDecoder(strings.NewReader(plaintext))
	// Keep numbers as json.Number so coerceValue can preserve integer
	// columns exactly instead of going through float64.
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBackup, err)
	}
	if doc.Format != FormatVersion {
		return ErrInvalidBackup
	}
	vaultIDs := rowIDs(doc.Tables["vaults"])
	keyIDs := rowIDs(doc.Tables["api_keys"])

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreFailed, err)
	}
	defer tx.Rollback()

	for _, table := range restoreDeleteOrder {
		if _, err := tx.ExecContext(ctx, table.query, ownerID); err != nil {
			return fmt.Errorf("%w: %v", ErrRestoreFailed, err)
		}
	}
	for _, table := range restoreInsertOrder {
		rows := doc.Tables[table]
		if len(rows) == 0 {
			continue
		}
		columns, err := tableColumns(ctx, tx, table)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRestoreFailed, err)
		}
		reown := table != "entries"
		for _, row := range rows {
			if reown {
				row["owner_id"] = ownerID
			}
			switch table {
			case "entries":
				vaultID, _ := row["vault_id"].(string)
				if !vaultIDs[vaultID] {
					return fmt.Errorf("%w: entry references a vault outside the snapshot", ErrInvalidBackup)
				}
			case "api_audit_logs":
				if keyID, ok := row["api_key_id"].(string); ok && keyID != "" && !keyIDs[keyID] {
					return fmt.Errorf("%w: audit row references an API key outside the snapshot", ErrInvalidBackup)
				}
			}
			if err := insertRow(ctx, tx, table, columns, row); err != nil {
				return fmt.Errorf("%w: %v", ErrRestoreFailed, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreFailed, err)
	}
	// The data is already committed at this point: a history-row failure
	// must not turn a successful restore into an error for the user.
	if err := s.record(ctx, ownerID, "restore-"+time.Now().UTC().Format("20060102-150405"), len(content), "restored"); err != nil {
		log.Printf("backup restore history for user %s: %v", ownerID, err)
	}
	return nil
}

// rowIDs collects the primary keys a snapshot carries, so rows from related
// tables can be checked against the same snapshot.
func rowIDs(rows []map[string]any) map[string]bool {
	ids := make(map[string]bool, len(rows))
	for _, row := range rows {
		if id, ok := row["id"].(string); ok && id != "" {
			ids[id] = true
		}
	}
	return ids
}

func (s *Service) RegisterAdminRoutes(mux *http.ServeMux, require func(http.Handler) http.Handler) {
	mux.Handle("GET /api/admin/backups", require(http.HandlerFunc(s.ListHandler)))
	mux.Handle("DELETE /api/admin/backups", require(http.HandlerFunc(s.ClearHistoryHandler)))
	mux.Handle("POST /api/admin/backup/export", require(http.HandlerFunc(s.ExportHandler)))
	mux.Handle("POST /api/admin/backup/restore", require(http.HandlerFunc(s.RestoreHandler)))
}

// requestUser returns the session user injected by admin.Require.
func requestUser(r *http.Request) (*admin.CurrentUser, bool) {
	return admin.FromContext(r.Context())
}

func (s *Service) ExportHandler(w http.ResponseWriter, r *http.Request) {
	user, ok := requestUser(r)
	if !ok {
		httpjson.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if r.Body != nil {
		_ = httpjson.Decode(r, &body)
	}
	file, err := s.Export(r.Context(), user.ID, body.Password)
	if err != nil {
		httpjson.Error(w, http.StatusInternalServerError, "backup_export_failed")
		return
	}
	w.Header().Set("Content-Type", MIMEType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, file.Filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(file.Content)
}

func (s *Service) RestoreHandler(w http.ResponseWriter, r *http.Request) {
	user, ok := requestUser(r)
	if !ok {
		httpjson.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var body struct {
		Password string `json:"password"`
		Backup   string `json:"backup"`
	}
	if err := httpjson.Decode(r, &body); err != nil {
		httpjson.Error(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if strings.TrimSpace(body.Backup) == "" {
		httpjson.Error(w, http.StatusBadRequest, "backup_required")
		return
	}
	if err := s.Restore(r.Context(), user.ID, []byte(body.Backup), body.Password); err != nil {
		code, status := ErrorCode(err)
		log.Printf("backup restore failed for user %s: %v", user.ID, err)
		httpjson.Error(w, status, code)
		return
	}
	httpjson.Write(w, http.StatusOK, map[string]any{"restored": true})
}

// ErrorCode maps a Restore error to the public code and HTTP status. Internal
// failures stay generic so database details never reach the client.
func ErrorCode(err error) (string, int) {
	switch {
	case errors.Is(err, ErrPasswordRequired):
		return "backup_password_required", http.StatusBadRequest
	case errors.Is(err, ErrWrongPassword):
		return "backup_wrong_password", http.StatusBadRequest
	case errors.Is(err, ErrKeyMismatch):
		return "backup_key_mismatch", http.StatusBadRequest
	case errors.Is(err, ErrUnsupportedKDF):
		return "backup_unsupported", http.StatusBadRequest
	case errors.Is(err, ErrInvalidBackup):
		return "backup_invalid", http.StatusBadRequest
	default:
		return "backup_restore_failed", http.StatusInternalServerError
	}
}

func (s *Service) ListHandler(w http.ResponseWriter, r *http.Request) {
	user, ok := requestUser(r)
	if !ok {
		httpjson.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, filename, size_bytes, format, status, created_at FROM backups WHERE owner_id = $1 ORDER BY created_at DESC LIMIT 50`, user.ID)
	if err != nil {
		httpjson.Error(w, http.StatusInternalServerError, "list_backups_failed")
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, filename, format, status, createdAt string
		var size sql.NullInt64
		if err := rows.Scan(&id, &filename, &size, &format, &status, &createdAt); err != nil {
			httpjson.Error(w, http.StatusInternalServerError, "list_backups_failed")
			return
		}
		out = append(out, map[string]any{
			"id":         id,
			"filename":   filename,
			"size_bytes": size.Int64,
			"format":     format,
			"status":     status,
			"created_at": createdAt,
		})
	}
	httpjson.Write(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Service) ClearHistoryHandler(w http.ResponseWriter, r *http.Request) {
	user, ok := requestUser(r)
	if !ok {
		httpjson.Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if err := s.ClearHistory(r.Context(), user.ID); err != nil {
		httpjson.Error(w, http.StatusInternalServerError, "clear_backup_history_failed")
		return
	}
	httpjson.Write(w, http.StatusOK, map[string]any{"cleared": true})
}

func (s *Service) ClearHistory(ctx context.Context, ownerID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM backups WHERE owner_id = $1`, ownerID)
	return err
}

func (s *Service) collect(ctx context.Context, ownerID string) (document, error) {
	doc := document{
		Format:    FormatVersion,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Tables:    map[string][]map[string]any{},
		Counts:    map[string]int{},
		Meta:      map[string]string{"source": "openpass"},
	}
	// One repeatable-read snapshot for every table: otherwise a vault or API
	// key created between two queries can leave entries/audit rows pointing
	// at a parent that never made it into the file, and the restore would
	// fail on a foreign key.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return document{}, err
	}
	defer tx.Rollback()

	for _, table := range backupTables {
		rows, err := tx.QueryContext(ctx, table.query, ownerID)
		if err != nil {
			return document{}, err
		}
		tableRows, err := scanRows(rows)
		if err != nil {
			return document{}, err
		}
		doc.Tables[table.name] = tableRows
		doc.Counts[table.name] = len(tableRows)
	}
	return doc, nil
}

func scanRows(rows *sql.Rows) ([]map[string]any, error) {
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for rows.Next() {
		values := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		row := map[string]any{}
		for i, column := range columns {
			row[column] = normalizeValue(values[i])
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func normalizeValue(value any) any {
	switch v := value.(type) {
	case []byte:
		return string(v)
	default:
		return v
	}
}

// tableColumn is the name plus the PostgreSQL type of a column. The type is
// needed because encoding/json decodes every number into float64; coercing
// integral values to int64 keeps integer columns exact.
type tableColumn struct {
	name     string
	dataType string
}

func tableColumns(ctx context.Context, tx *sql.Tx, table string) ([]tableColumn, error) {
	// current_schema() instead of a hard-coded "public": tests run with a
	// per-test search_path so tables live in a scratch schema.
	rows, err := tx.QueryContext(ctx,
		`SELECT column_name, data_type FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = $1
		 ORDER BY ordinal_position`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var columns []tableColumn
	for rows.Next() {
		var column tableColumn
		if err := rows.Scan(&column.name, &column.dataType); err != nil {
			return nil, err
		}
		columns = append(columns, column)
	}
	return columns, rows.Err()
}

func insertRow(ctx context.Context, tx *sql.Tx, table string, columns []tableColumn, row map[string]any) error {
	var names []string
	var placeholders []string
	var args []any
	for _, column := range columns {
		value, ok := row[column.name]
		if !ok {
			continue
		}
		names = append(names, column.name)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)+1))
		args = append(args, coerceValue(value, column.dataType))
	}
	if len(names) == 0 {
		return nil
	}
	query := "INSERT INTO " + table + "(" + strings.Join(names, ",") + ") VALUES(" + strings.Join(placeholders, ",") + ")"
	_, err := tx.ExecContext(ctx, query, args...)
	return err
}

// coerceValue adapts a JSON-decoded value to the PostgreSQL column type.
// encoding/json decodes every number as float64, and pgx would encode that
// into an integer column by truncating, silently losing precision above 2^53
// and accepting fractional values. Integral JSON numbers become int64 so
// integer columns round-trip exactly. Floating-point columns stay float64.
func coerceValue(value any, dataType string) any {
	switch dataType {
	case "smallint", "integer", "bigint":
		switch v := value.(type) {
		case json.Number:
			if integer, err := v.Int64(); err == nil {
				return integer
			}
			if number, err := v.Float64(); err == nil && number == math.Trunc(number) &&
				number >= float64(-1<<63) && number < float64(1<<63) {
				return int64(number)
			}
		case float64:
			if v == math.Trunc(v) && v >= float64(-1<<63) && v < float64(1<<63) {
				return int64(v)
			}
		}
	case "real", "double precision", "numeric":
		if number, ok := value.(json.Number); ok {
			if parsed, err := number.Float64(); err == nil {
				return parsed
			}
		}
	}
	return value
}

func (s *Service) record(ctx context.Context, ownerID, filename string, size int, status string) error {
	id, err := randomID()
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO backups(id, owner_id, filename, size_bytes, format, status, created_at) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		id, ownerID, filename, size, "opbackup", status, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *Service) passphrase(password string) string {
	if strings.TrimSpace(password) != "" {
		return password
	}
	return s.appSecret
}

func (s *Service) decryptEnvelope(envelope encryptedDocument, password string) (string, error) {
	if envelope.KDF == "" {
		box := secure.NewBox(s.passphrase(password))
		return box.DecryptString(envelope.Ciphertext)
	}
	if envelope.KDF != BackupKDF {
		return "", fmt.Errorf("%w: %s", ErrUnsupportedKDF, envelope.KDF)
	}
	if envelope.Iterations <= 0 || envelope.Salt == "" {
		return "", fmt.Errorf("%w: invalid kdf parameters", ErrInvalidBackup)
	}
	salt, err := base64.RawURLEncoding.DecodeString(envelope.Salt)
	if err != nil {
		return "", fmt.Errorf("%w: invalid salt: %v", ErrInvalidBackup, err)
	}
	key := pbkdf2Key([]byte(s.passphrase(password)), salt, envelope.Iterations, backupKeyBytes, sha256.New)
	return decryptWithKey(key, envelope.Ciphertext)
}

func encryptWithKey(key []byte, plaintext string) (string, error) {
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
	return "v2:" + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

func decryptWithKey(key []byte, ciphertext string) (string, error) {
	encoded := strings.TrimPrefix(ciphertext, "v2:")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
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
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce := raw[:gcm.NonceSize()]
	data := raw[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, data, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func pbkdf2Key(password, salt []byte, iterations, keyLen int, h func() hash.Hash) []byte {
	hashLen := h().Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var output []byte
	for block := 1; block <= numBlocks; block++ {
		u := pbkdf2F(password, salt, iterations, block, h)
		output = append(output, u...)
	}
	return output[:keyLen]
}

func pbkdf2F(password, salt []byte, iterations, blockIndex int, h func() hash.Hash) []byte {
	mac := hmac.New(h, password)
	_, _ = mac.Write(salt)
	_, _ = mac.Write([]byte{
		byte(blockIndex >> 24),
		byte(blockIndex >> 16),
		byte(blockIndex >> 8),
		byte(blockIndex),
	})
	u := mac.Sum(nil)
	out := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		mac = hmac.New(h, password)
		_, _ = mac.Write(u)
		u = mac.Sum(nil)
		for j := range out {
			out[j] ^= u[j]
		}
	}
	return out
}

func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
