package analyzer

import "testing"

func TestSourceKindBasesMatchJavaTaxonomy(t *testing.T) {
	cases := []struct {
		kind string
		base int
	}{
		{sourceKindWebRequest, 50},
		{sourceKindFileUpload, 45},
		{sourceKindRpc, 35},
		{sourceKindMq, 35},
		{sourceKindScheduled, 35},
		{sourceKindDeserialization, 35},
		{sourceKindAssumedAllParam, 30},
		{sourceKindEnvConfig, 20},
		{sourceKindUnknown, 20},
		{"not-a-kind", 20},
	}
	for _, tc := range cases {
		if got := sourceKindBase(tc.kind); got != tc.base {
			t.Fatalf("sourceKindBase(%s)=%d want %d", tc.kind, got, tc.base)
		}
	}
}

func TestEnvConfigSnippetBasesUnknown20NotWeb50(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2env\n\ngo 1.22\n",
		"main.go": `package v2env

import (
	"database/sql"
	"os"
)

func Run(db *sql.DB) {
	q := os.Getenv("QUERY")
	_, _ = db.Exec(q)
}
`,
	}, nil)
	if len(result.Findings) == 0 {
		t.Fatalf("expected a finding from env→sink")
	}
	finding := result.Findings[0]
	base, _ := finding.ScoreBreakdown["basePercent"].(int)
	if base == 50 {
		t.Fatalf("env/config must not be scored as Web 50: %#v", finding.ScoreBreakdown)
	}
	if sourceKindBase(sourceKindEnvConfig) != 20 {
		t.Fatalf("ENV_CONFIG base must stay 20")
	}
	if finding.ProofStatus == "CANDIDATE" && finding.ConfidenceScore > 0.9 {
		t.Fatalf("CANDIDATE scored above 0.9: %v", finding.ConfidenceScore)
	}
}

func TestCandidateChainConfidenceNeverExceedsCap(t *testing.T) {
	got := chainConfidence(taintChain{verdict: verdictCandidate})
	if got > 0.9 {
		t.Fatalf("CANDIDATE chain confidence %v exceeds 0.9", got)
	}
	score, breakdown := aggregateConfidence([]taintChain{{
		verdict: verdictCandidate,
		origin:  sourceOrigin{sourceKind: sourceKindWebRequest},
	}}, verdictCandidate, true, nil)
	if score > 0.9 {
		t.Fatalf("aggregate CANDIDATE %v exceeds 0.9: %#v", score, breakdown)
	}
}

func TestWebEntryStillBases50(t *testing.T) {
	if sourceKindBase(sourceKindWebRequest) != 50 {
		t.Fatal("WEB_REQUEST base must remain 50")
	}
}
