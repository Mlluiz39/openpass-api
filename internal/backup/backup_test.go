package backup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	opdb "github.com/openpass/api/internal/db"
	"github.com/openpass/api/internal/secure"
)

const testOwnerID = "owner-1"

func TestExportIsEncryptedAndRestoreRecoversData(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	service := New(source, "app-secret")
	file, err := service.Export(context.Background(), testOwnerID, "backup-pass")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	if file.Filename == "" || !strings.HasSuffix(file.Filename, ".opbackup") {
		t.Fatalf("Filename = %q, want .opbackup", file.Filename)
	}
	if strings.Contains(string(file.Content), "Production") || strings.Contains(string(file.Content), "database/password") {
		t.Fatalf("backup content leaked plaintext data: %s", string(file.Content))
	}
	var envelope encryptedDocument
	if err := json.Unmarshal(file.Content, &envelope); err != nil {
		t.Fatalf("backup envelope json error = %v", err)
	}
	if envelope.KDF != "pbkdf2-sha256" {
		t.Fatalf("KDF = %q, want pbkdf2-sha256", envelope.KDF)
	}
	if envelope.Salt == "" {
		t.Fatalf("Salt is empty")
	}
	if envelope.Iterations < 200000 {
		t.Fatalf("Iterations = %d, want at least 200000", envelope.Iterations)
	}

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	restoreService := New(target, "app-secret")
	if err := restoreService.Restore(context.Background(), testOwnerID, file.Content, "backup-pass"); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}

	var vaultName string
	if err := target.QueryRow(`SELECT name FROM vaults WHERE id = 'vault-1'`).Scan(&vaultName); err != nil {
		t.Fatalf("restored vault missing: %v", err)
	}
	if vaultName != "Production" {
		t.Fatalf("restored vault name = %q", vaultName)
	}
	var entryPath string
	if err := target.QueryRow(`SELECT path FROM entries WHERE id = 'entry-1'`).Scan(&entryPath); err != nil {
		t.Fatalf("restored entry missing: %v", err)
	}
	if entryPath != "database/password" {
		t.Fatalf("restored entry path = %q", entryPath)
	}
	// The restored rows belong to the restoring user, whatever the snapshot said.
	var owner string
	if err := target.QueryRow(`SELECT owner_id FROM vaults WHERE id = 'vault-1'`).Scan(&owner); err != nil {
		t.Fatalf("restored vault owner: %v", err)
	}
	if owner != testOwnerID {
		t.Fatalf("restored vault owner = %q, want %q", owner, testOwnerID)
	}

	// Integer columns must survive the JSON round-trip. Before coerceValue,
	// encoding/json turned these numbers into float64 and pgx failed to
	// encode them into PostgreSQL INTEGER columns.
	var rateLimit, active, statusCode, duration int64
	if err := target.QueryRow(`SELECT rate_limit_rpm, is_active FROM api_keys WHERE id = 'key-1'`).Scan(&rateLimit, &active); err != nil {
		t.Fatalf("restored api key integers: %v", err)
	}
	if rateLimit != 60 || active != 1 {
		t.Fatalf("restored api key integers = (%d, %d), want (60, 1)", rateLimit, active)
	}
	if err := target.QueryRow(`SELECT status_code, duration_ms FROM api_audit_logs WHERE id = 'log-1'`).Scan(&statusCode, &duration); err != nil {
		t.Fatalf("restored audit integers: %v", err)
	}
	if statusCode != 200 || duration != 3 {
		t.Fatalf("restored audit integers = (%d, %d), want (200, 3)", statusCode, duration)
	}
}

// A snapshot imported by user A must never land in user B's account: Restore
// forces owner_id to the restoring user and only clears that user's rows.
func TestRestoreIsScopedToTheRestoringUser(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)
	service := New(source, "app-secret")
	file, err := service.Export(context.Background(), testOwnerID, "backup-pass")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	// A second account with its own data on the target.
	testOwner(t, target, "other-user")
	if _, err := target.Exec(`INSERT INTO vaults(id, owner_id, name, description, created_at, updated_at)
		VALUES('other-vault', 'other-user', 'Other data', '', '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z')`); err != nil {
		t.Fatalf("insert other user's vault: %v", err)
	}

	restoreService := New(target, "app-secret")
	if err := restoreService.Restore(context.Background(), testOwnerID, file.Content, "backup-pass"); err != nil {
		t.Fatalf("Restore() error = %v", err)
	}

	var otherVaults int
	if err := target.QueryRow(`SELECT COUNT(*) FROM vaults WHERE owner_id = 'other-user'`).Scan(&otherVaults); err != nil {
		t.Fatalf("count other vaults: %v", err)
	}
	if otherVaults != 1 {
		t.Fatalf("other user's vaults after restore = %d, want 1 (their data must survive)", otherVaults)
	}
}

func TestRestoreRejectsWrongPassword(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	service := New(source, "app-secret")
	file, err := service.Export(context.Background(), testOwnerID, "right-pass")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}

	target := testDB(t)
	restoreService := New(target, "app-secret")
	err = restoreService.Restore(context.Background(), testOwnerID, file.Content, "wrong-pass")
	if !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("Restore() error = %v, want ErrWrongPassword", err)
	}
}

func TestRestoreWithoutPasswordOnProtectedBackupAsksForOne(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	service := New(source, "app-secret")
	file, err := service.Export(context.Background(), testOwnerID, "backup-pass")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}

	target := testDB(t)
	restoreService := New(target, "app-secret")
	err = restoreService.Restore(context.Background(), testOwnerID, file.Content, "")
	if !errors.Is(err, ErrPasswordRequired) {
		t.Fatalf("Restore() error = %v, want ErrPasswordRequired", err)
	}
}

func TestRestoreReportsAppSecretMismatch(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	file, err := New(source, "app-secret-a").Export(context.Background(), testOwnerID, "")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}

	target := testDB(t)
	restoreService := New(target, "app-secret-b")
	err = restoreService.Restore(context.Background(), testOwnerID, file.Content, "")
	if !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Restore() error = %v, want ErrKeyMismatch", err)
	}
}

func TestRestoreFallsBackToAppSecretWhenPasswordIsNotTheKey(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	file, err := New(source, "app-secret").Export(context.Background(), testOwnerID, "")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	// Simulates a password manager autofilling the account password into the
	// "backup password" field. The file was exported with the app secret, so
	// restore must still open it.
	err = New(target, "app-secret").Restore(context.Background(), testOwnerID, file.Content, "autofilled-login-password")
	if err != nil {
		t.Fatalf("Restore() with autofilled password error = %v", err)
	}
	var count int
	if err := target.QueryRow(`SELECT COUNT(*) FROM vaults WHERE owner_id = $1`, testOwnerID).Scan(&count); err != nil {
		t.Fatalf("count restored vaults: %v", err)
	}
	if count != 1 {
		t.Fatalf("restored vaults = %d, want 1", count)
	}
}

func TestRestoreAcceptsUTF8BOM(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	file, err := New(source, "app-secret").Export(context.Background(), testOwnerID, "")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	withBOM := append(append([]byte{}, utf8BOM...), file.Content...)

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	if err := New(target, "app-secret").Restore(context.Background(), testOwnerID, withBOM, ""); err != nil {
		t.Fatalf("Restore() with BOM error = %v", err)
	}
}

func TestExportMarksPasswordProtectedBackups(t *testing.T) {
	database := testDB(t)
	insertSampleData(t, database)
	service := New(database, "app-secret")

	protected, err := service.Export(context.Background(), testOwnerID, "backup-pass")
	if err != nil {
		t.Fatalf("Export(protected) error = %v", err)
	}
	var envelope encryptedDocument
	if err := json.Unmarshal(protected.Content, &envelope); err != nil {
		t.Fatalf("unmarshal protected envelope: %v", err)
	}
	if !envelope.Protected {
		t.Fatalf("Protected = false for a password-protected backup")
	}

	open, err := service.Export(context.Background(), testOwnerID, "")
	if err != nil {
		t.Fatalf("Export(open) error = %v", err)
	}
	var openEnvelope encryptedDocument
	if err := json.Unmarshal(open.Content, &openEnvelope); err != nil {
		t.Fatalf("unmarshal open envelope: %v", err)
	}
	if openEnvelope.Protected {
		t.Fatalf("Protected = true for an app-secret backup")
	}
}

// TestCoerceValue pins JSON number coercion for PostgreSQL integer columns.
func TestCoerceValue(t *testing.T) {
	cases := []struct {
		name     string
		value    any
		dataType string
		want     any
	}{
		{"integer", json.Number("60"), "integer", int64(60)},
		{"bigint", json.Number("3"), "bigint", int64(3)},
		{"smallint", json.Number("1"), "smallint", int64(1)},
		{"integral decimal", json.Number("60.0"), "integer", int64(60)},
		{"exponent", json.Number("6e1"), "integer", int64(60)},
		{"float column keeps float", json.Number("60.5"), "double precision", 60.5},
		{"text unchanged", "Production", "text", "Production"},
		{"defensive float64", float64(60), "integer", int64(60)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := coerceValue(tc.value, tc.dataType); got != tc.want {
				t.Fatalf("coerceValue(%v, %q) = %#v, want %#v", tc.value, tc.dataType, got, tc.want)
			}
		})
	}
}

func TestErrorCode(t *testing.T) {
	cases := []struct {
		err    error
		code   string
		status int
	}{
		{ErrPasswordRequired, "backup_password_required", http.StatusBadRequest},
		{fmt.Errorf("%w: detail", ErrWrongPassword), "backup_wrong_password", http.StatusBadRequest},
		{fmt.Errorf("%w: detail", ErrKeyMismatch), "backup_key_mismatch", http.StatusBadRequest},
		{fmt.Errorf("%w: detail", ErrUnsupportedKDF), "backup_unsupported", http.StatusBadRequest},
		{fmt.Errorf("%w: detail", ErrInvalidBackup), "backup_invalid", http.StatusBadRequest},
		{fmt.Errorf("%w: detail", ErrRestoreFailed), "backup_restore_failed", http.StatusInternalServerError},
		{errors.New("other"), "backup_restore_failed", http.StatusInternalServerError},
	}
	for _, tc := range cases {
		code, status := ErrorCode(tc.err)
		if code != tc.code || status != tc.status {
			t.Fatalf("ErrorCode(%v) = (%q, %d), want (%q, %d)", tc.err, code, status, tc.code, tc.status)
		}
	}
}

func TestRestoreSupportsLegacySHA256Envelope(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	service := New(source, "app-secret")
	doc, err := service.collect(context.Background(), testOwnerID)
	if err != nil {
		t.Fatalf("collect() error = %v", err)
	}
	plaintext, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	ciphertext, err := legacyEncryptForTest("legacy-pass", string(plaintext))
	if err != nil {
		t.Fatalf("legacyEncryptForTest() error = %v", err)
	}
	legacy, err := json.Marshal(encryptedDocument{
		Format:     FormatVersion,
		Version:    1,
		CreatedAt:  "2026-06-07T00:00:00Z",
		Ciphertext: ciphertext,
	})
	if err != nil {
		t.Fatalf("Marshal legacy envelope error = %v", err)
	}

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	restoreService := New(target, "app-secret")
	if err := restoreService.Restore(context.Background(), testOwnerID, legacy, "legacy-pass"); err != nil {
		t.Fatalf("Restore() legacy error = %v", err)
	}
}

func TestExportUsesAppSecretWhenPasswordIsEmpty(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)

	service := New(source, "app-secret")
	file, err := service.Export(context.Background(), testOwnerID, "")
	if err != nil {
		t.Fatalf("Export() error = %v", err)
	}

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	restoreService := New(target, "app-secret")
	if err := restoreService.Restore(context.Background(), testOwnerID, file.Content, ""); err != nil {
		t.Fatalf("Restore() with app secret error = %v", err)
	}
}

func TestClearHistoryRemovesBackupRecordsOnly(t *testing.T) {
	database := testDB(t)
	insertSampleData(t, database)

	service := New(database, "app-secret")
	if _, err := service.Export(context.Background(), testOwnerID, "backup-pass"); err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	if err := service.ClearHistory(context.Background(), testOwnerID); err != nil {
		t.Fatalf("ClearHistory() error = %v", err)
	}

	var backupCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM backups`).Scan(&backupCount); err != nil {
		t.Fatalf("backup count query: %v", err)
	}
	if backupCount != 0 {
		t.Fatalf("backup count = %d, want 0", backupCount)
	}
	var vaultCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM vaults`).Scan(&vaultCount); err != nil {
		t.Fatalf("vault count query: %v", err)
	}
	if vaultCount != 1 {
		t.Fatalf("vault count = %d, want 1", vaultCount)
	}
}

// A crafted snapshot must not be able to attach entries to another account's
// vault: the entry's vault_id has to be one of the vaults in the same file.
func TestRestoreRejectsEntryForForeignVault(t *testing.T) {
	source := testDB(t)
	insertSampleData(t, source)
	service := New(source, "app-secret")
	doc, err := service.collect(context.Background(), testOwnerID)
	if err != nil {
		t.Fatalf("collect() error = %v", err)
	}
	if len(doc.Tables["entries"]) == 0 {
		t.Fatalf("sample data has no entries")
	}
	doc.Tables["entries"][0]["vault_id"] = "other-vault"
	content := encryptDocumentForTest(t, doc, "backup-pass")

	target := testDB(t)
	testOwner(t, target, testOwnerID)
	testOwner(t, target, "other-user")
	if _, err := target.Exec(`INSERT INTO vaults(id, owner_id, name, description, created_at, updated_at)
		VALUES('other-vault', 'other-user', 'Other data', '', '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z')`); err != nil {
		t.Fatalf("insert other user's vault: %v", err)
	}

	err = New(target, "app-secret").Restore(context.Background(), testOwnerID, content, "backup-pass")
	if !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("Restore() error = %v, want ErrInvalidBackup", err)
	}
	var foreignEntries int
	if err := target.QueryRow(`SELECT COUNT(*) FROM entries WHERE vault_id = 'other-vault'`).Scan(&foreignEntries); err != nil {
		t.Fatalf("count foreign entries: %v", err)
	}
	if foreignEntries != 0 {
		t.Fatalf("entries injected into another user's vault = %d, want 0", foreignEntries)
	}
}

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	return opdb.OpenTest(t)
}

// testOwner inserts the account the sample rows belong to.
func testOwner(t *testing.T, database *sql.DB, id string) string {
	t.Helper()
	_, err := database.Exec(`INSERT INTO users(id, email, password_hash, role, status, must_change_password, created_at, updated_at)
		VALUES($1, $2, 'argon2id$test', 'user', 'active', 0, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		id, id+"@test.local",
	)
	if err != nil {
		t.Fatalf("insert test owner: %v", err)
	}
	return id
}

func insertSampleData(t *testing.T, database *sql.DB) {
	t.Helper()
	testOwner(t, database, testOwnerID)
	_, err := database.Exec(`
INSERT INTO api_keys(id, owner_id, name, key_prefix, key_hash, key_suffix, encrypted_token, permissions, rate_limit_rpm, is_active, created_at, updated_at)
VALUES('key-1', 'owner-1', 'Agent', 'op_live_abcd1234', 'hash', '1234', 'cipher-token', '{"vaults:read":true}', 60, 1, '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z');
INSERT INTO vaults(id, owner_id, name, description, created_at, updated_at) VALUES('vault-1', 'owner-1', 'Production', 'Prod secrets', '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z');
INSERT INTO entries(id, vault_id, path, type, encrypted_value, tags, created_at, updated_at) VALUES('entry-1', 'vault-1', 'database/password', 'password', 'cipher-value', '["database"]', '2026-01-02T03:04:05Z', '2026-01-02T03:04:05Z');
INSERT INTO api_audit_logs(id, api_key_id, owner_id, key_prefix, method, endpoint, request_id, status_code, duration_ms, result, created_at)
VALUES('log-1', 'key-1', 'owner-1', 'op_live_abcd1234', 'GET', '/api/v1/vaults', 'request-1', 200, 3, 'success', '2026-01-02T03:04:05Z');
`)
	if err != nil {
		t.Fatalf("insert sample data: %v", err)
	}
}

func legacyEncryptForTest(password, plaintext string) (string, error) {
	box := secure.NewBox(password)
	return box.EncryptString(plaintext)
}

// encryptDocumentForTest builds a password-protected envelope with a low
// iteration count so tampering tests stay fast.
func encryptDocumentForTest(t *testing.T, doc document, password string) []byte {
	t.Helper()
	plaintext, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	salt := make([]byte, backupSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("salt: %v", err)
	}
	const iterations = 1000
	key := pbkdf2Key([]byte(password), salt, iterations, backupKeyBytes, sha256.New)
	ciphertext, err := encryptWithKey(key, string(plaintext))
	if err != nil {
		t.Fatalf("encrypt document: %v", err)
	}
	envelope := encryptedDocument{
		Format:     FormatVersion,
		Version:    1,
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		KDF:        BackupKDF,
		Salt:       base64.RawURLEncoding.EncodeToString(salt),
		Iterations: iterations,
		Ciphertext: ciphertext,
		Protected:  true,
	}
	content, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return content
}
