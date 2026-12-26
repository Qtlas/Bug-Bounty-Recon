// Package cloudenum implémente M14 (cloud_bucket_enum), une étape ajoutée hors
// du RECON.md d'origine (voir STATE.md 2026-12-26). Il cherche des buckets de
// stockage cloud publics (S3, Azure Blob, GCP Storage) rattachés à la cible, à
// partir de mots-clés dérivés du domaine et de l'org :
//   - cloud_enum : balaie AWS/Azure/GCP pour une liste de mots-clés ;
//   - s3scanner  : teste une liste de noms de buckets candidats (keyword × affixes).
//
// Indépendant du reste du DAG (DependsOn -> nil) : il ne lui faut que le scope,
// donc il démarre tout de suite, comme githubintel. warn-and-continue si un
// outil manque.
package cloudenum

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/runner"
)

const Name = "cloudenum"

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : indépendant, démarre dès le début du scan (seul le scope est
// nécessaire), comme githubintel.
func (m *Module) DependsOn() []string { return nil }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	kws := keywords(in.Domain, in.OrgName)
	if len(kws) == 0 {
		return modules.Output{}, modules.NoInput("cloudenum: no scope.domain nor scope.org_name to derive keywords from")
	}
	candidates := bucketCandidates(kws)

	var cloudLines, s3Lines []string
	var g errgroup.Group
	g.Go(func() error {
		cloudLines = m.runCloudEnum(ctx, kws, in.OutputDir)
		return nil
	})
	g.Go(func() error {
		s3Lines = m.runS3Scanner(ctx, candidates, in.OutputDir)
		return nil
	})
	g.Wait()

	outPath := filepath.Join(in.OutputDir, "cloud_assets.txt")
	all := dedup(append(append([]string{}, cloudLines...), s3Lines...))
	sort.Strings(all)
	if err := writeLines(outPath, all); err != nil {
		return modules.Output{}, fmt.Errorf("cloudenum: writing cloud_assets.txt: %w", err)
	}

	return modules.Output{
		Files:   map[string]string{"cloud_assets": outPath},
		Summary: fmt.Sprintf("%d cloud assets (cloud_enum=%d, s3scanner=%d) from %d keywords", len(all), len(cloudLines), len(s3Lines), len(kws)),
		Count:   len(all),
	}, nil
}

// runCloudEnum lance cloud_enum pour les mots-clés donnés (option -k répétée),
// log dans cloud_enum.txt, et renvoie les lignes signalant une ressource
// trouvée (préfixe `[+]`, la convention de cloud_enum pour un hit).
//
// -qs (quickscan) désactive déjà le brute-force de mutations et borne le scan ;
// on ne passe PAS `--disable-brute` qui n'existe pas dans cloud_enum (il ferait
// échouer l'outil avec "unrecognized arguments").
func (m *Module) runCloudEnum(ctx context.Context, kws []string, outputDir string) []string {
	logPath := filepath.Join(outputDir, "cloud_enum.txt")
	args := []string{"-l", logPath, "-qs"}
	for _, k := range kws {
		args = append(args, "-k", k)
	}
	if _, err := m.run.Run(ctx, "cloud_enum", args, nil); err != nil {
		warn("cloud_enum failed (continuing): %v", err)
	}
	var hits []string
	for _, l := range readLines(logPath) {
		if strings.Contains(l, "[+]") {
			hits = append(hits, strings.TrimSpace(l))
		}
	}
	return hits
}

// runS3Scanner teste les noms de buckets candidats via s3scanner. On écrit les
// candidats dans un fichier et on lance `s3scanner -bucket-file <file>` : la CLI
// de s3scanner n'a PAS de sous-commande `scan` et exige exactement un parmi
// -bucket / -bucket-file / -mq (sinon "exactly one of: ... required"). On garde
// les lignes signalant un bucket existant (exists/open), best-effort.
func (m *Module) runS3Scanner(ctx context.Context, candidates []string, outputDir string) []string {
	if len(candidates) == 0 {
		return nil
	}
	listPath := filepath.Join(outputDir, "cloud_bucket_candidates.txt")
	if err := writeLines(listPath, candidates); err != nil {
		warn("writing bucket candidates (continuing): %v", err)
		return nil
	}
	result, err := m.run.Run(ctx, "s3scanner", []string{"-bucket-file", listPath, "-threads", "8"}, nil)
	if err != nil {
		warn("s3scanner failed (continuing): %v", err)
		if result == nil {
			return nil
		}
	}
	var hits []string
	for _, l := range splitNonEmpty(result.Stdout) {
		low := strings.ToLower(l)
		// s3scanner marque les buckets inexistants `not_exist`/`not exist` : on
		// ne garde que ceux qui existent (exists/open/public/vulnerable).
		if strings.Contains(low, "not_exist") || strings.Contains(low, "not exist") {
			continue
		}
		if strings.Contains(low, "exist") || strings.Contains(low, "open") || strings.Contains(low, "public") || strings.Contains(low, "vulnerable") {
			hits = append(hits, strings.TrimSpace(l))
		}
	}
	return hits
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// keywords dérive les mots-clés de recherche du domaine (label sans TLD) et de
// l'org (normalisée). Ex. domain=example.com, org="Example Inc" ->
// ["example", "exampleinc", "example-inc"].
func keywords(domain, org string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	if domain != "" {
		label := domain
		if i := strings.IndexByte(label, '.'); i > 0 {
			label = label[:i]
		}
		add(label)
	}
	if org != "" {
		add(nonAlnum.ReplaceAllString(strings.ToLower(org), ""))  // "exampleinc"
		add(nonAlnum.ReplaceAllString(strings.ToLower(org), "-")) // "example-inc"
	}
	return out
}

// bucketAffixes : préfixes/suffixes courants ajoutés aux mots-clés pour former
// des noms de buckets plausibles. "" = le mot-clé nu.
var bucketAffixes = []string{
	"", "-dev", "-prod", "-staging", "-test", "-backup", "-backups",
	"-assets", "-static", "-media", "-uploads", "-files", "-data",
	"-public", "-private", "-s3", "-cdn", "-web", "-app", "-api",
	"-logs", "-archive", "-images", "-downloads",
}
var bucketPrefixes = []string{"dev-", "prod-", "static-", "assets-", "backup-"}

// bucketCandidates combine chaque mot-clé avec les affixes connus, dédupliqué.
func bucketCandidates(kws []string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		if _, ok := seen[s]; ok || s == "" {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, k := range kws {
		for _, suf := range bucketAffixes {
			add(k + suf)
		}
		for _, pre := range bucketPrefixes {
			add(pre + k)
		}
	}
	sort.Strings(out)
	return out
}

func dedup(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, v := range in {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return splitNonEmpty(string(data))
}

func writeLines(path string, lines []string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			return err
		}
	}
	return nil
}

func warn(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "cloudenum: "+format+"\n", args...)
}
