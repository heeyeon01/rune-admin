package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CryptoLabInc/rune-admin/vault/internal/crypto"
)

type fixtureBundle struct {
	Config    fixtureConfig
	Envelope  []string
	Expected  []any // any: JSON object/array/string per envelope
	ScoresB64 string
	ScoreExp  fixtureScoreExpected
	KeysDir   string
}

type fixtureConfig struct {
	TeamSecret string `json:"team_secret"`
	AgentID    string `json:"agent_id"`
	Token      string `json:"token"`
	Dim        int    `json:"dim"`
}

type fixtureScoreExpected struct {
	Score    [][]float64 `json:"score"`
	ShardIdx []int32     `json:"shard_idx"`
}

func loadFixtures(t *testing.T) *fixtureBundle {
	t.Helper()
	if !FixturesAvailable() {
		t.Skip(SkipReason)
	}
	dir := FixturesDir()

	var fb fixtureBundle
	mustJSON(t, filepath.Join(dir, "config.json"), &fb.Config)
	scoresExp := mustReadFile(t, filepath.Join(dir, "expected_scores.json"))
	if err := json.Unmarshal(scoresExp, &fb.ScoreExp); err != nil {
		t.Fatal(err)
	}
	fb.ScoresB64 = strings.TrimSpace(string(mustReadFile(t, filepath.Join(dir, "ciphertext_score.b64"))))
	mustJSON(t, filepath.Join(dir, "metadata_envelopes.json"), &fb.Envelope)
	mustJSON(t, filepath.Join(dir, "expected_metadata.json"), &fb.Expected)
	fb.KeysDir = filepath.Join(dir, "keys")
	return &fb
}

func mustJSON(t *testing.T, path string, dst any) {
	t.Helper()
	body := mustReadFile(t, path)
	if err := json.Unmarshal(body, dst); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

// ── decrypt_scores (retired vault surface) ────────────────────────
//
// These tests drove the DecryptScores RPC: a base64 envector
// CiphertextScore blob, decrypted with the vault's SecKey into per-shard
// score vectors, flattened and ranked. That surface was removed when the
// vault became the full-key runespace client (b3c95f5): score decryption
// now happens inside runespace-go-sdk's client.Search, which returns
// ranked hits directly (see crypto.Engine.Search), and the envector-format
// fixture blob has no in-repo decoder anymore. The tests are kept as named
// skips so the retirement is visible instead of silently deleted;
// ranked-search coverage lives in TestEngineSmoke / TestVaultServiceL2
// (RUNESPACE_ADDR-gated) against a live engine.

const scoresRetiredReason = "DecryptScores RPC retired: score-blob decryption moved into runespace-go-sdk client.Search (vault is a full-key runespace client since b3c95f5); the envector CiphertextScore fixture has no in-repo decoder"

func TestDecryptScoresAgainstFixture(t *testing.T) {
	t.Skip(scoresRetiredReason)
}

func TestDecryptScoresTopKAgainstFixture(t *testing.T) {
	t.Skip(scoresRetiredReason)
}

// ── decrypt_metadata pipeline (sealed {a,c} envelope → plaintext) ──
//
// The DecryptMetadata RPC is gone too — Search opens each hit's sealed
// envelope internally (server.openMeta) — but the pipeline is unchanged:
// {"a": agent_id, "c": ciphertext} envelope, HKDF per-agent DEK from the
// team secret, AES-256-CTR. The fixture coverage therefore moves down to
// the public crypto layer that openMeta is built on.

// openFixtureEnvelope opens one sealed {a,c} envelope exactly as the vault
// does on Search hits: derive the per-agent DEK, decrypt, then JSON-parse
// (falling back to the raw string, mirroring the handler's tolerance).
func openFixtureEnvelope(t *testing.T, teamSecret, raw string) any {
	t.Helper()
	var env struct {
		AgentID string `json:"a"`
		Cipher  string `json:"c"`
	}
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	dek, err := crypto.DeriveAgentKey(teamSecret, env.AgentID)
	if err != nil {
		t.Fatalf("derive agent DEK: %v", err)
	}
	pt, err := crypto.DecryptMetadata(env.Cipher, dek)
	if err != nil {
		t.Fatalf("decrypt metadata: %v", err)
	}
	return decodeAny(t, string(pt))
}

func TestDecryptMetadataSingleAgainstFixture(t *testing.T) {
	fb := loadFixtures(t)
	if len(fb.Envelope) == 0 {
		t.Skip("no envelopes in fixture")
	}
	got := openFixtureEnvelope(t, fb.Config.TeamSecret, fb.Envelope[0])
	want := fb.Expected[0]
	if !jsonEq(got, want) {
		t.Errorf("metadata mismatch\n got %#v\nwant %#v", got, want)
	}
}

func TestDecryptMetadataMultipleAgainstFixture(t *testing.T) {
	fb := loadFixtures(t)
	if len(fb.Envelope) != len(fb.Expected) {
		t.Fatalf("fixture shape: %d envelopes vs %d expected values", len(fb.Envelope), len(fb.Expected))
	}
	for i, raw := range fb.Envelope {
		got := openFixtureEnvelope(t, fb.Config.TeamSecret, raw)
		if !jsonEq(got, fb.Expected[i]) {
			t.Errorf("[%d] mismatch\n got %#v\nwant %#v", i, got, fb.Expected[i])
		}
	}
}

// decodeAny tries to JSON-parse a string; returns the raw string on failure.
func decodeAny(_ *testing.T, raw string) any {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err == nil {
		return v
	}
	return raw
}

// jsonEq compares two values by re-serialising to JSON. Handles float vs
// int promotion that comes out of encoding/json's default decoding.
func jsonEq(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}
