// Package target sérialise le contenu d'une recon (par opposition à son
// exécution, couverte par internal/state) vers les trois fichiers de
// targets/<nom>/ annoncés dans RECON.md : recon.json (snapshot machine),
// functionality_map.json (carte fonctionnelle dérivée de M5/M7) et
// findings.md (résumé humain).
//
// Décision actée (résout la "décision ouverte" de RECON.md sur le schéma
// JSON) : plutôt que d'exiger de chaque module une struct typée riche
// (modules.Output est volontairement mince : Files/Summary/Count), target
// se construit à partir de trois sources déjà disponibles — le scope de
// config.Config, les entrées de state.State (statut + résumé + map Files
// logique de chaque module) et les fichiers de sortie référencés par cette
// map, lus génériquement (comptage de lignes, échantillon, pass-through du
// tech_stack). Aucun nom de fichier n'est codé en dur ici : target ne
// connaît que des clés logiques stables (all_subs, alive_subs, js_urls...),
// celles que les modules posent déjà dans Output.Files. Un module qui
// renomme son fichier de sortie n'impacte pas target tant que la clé
// logique ne change pas.
//
// Warn-and-continue : un fichier référencé mais absent/illisible n'est pas
// une erreur (Lines = -1, échantillon vide), cohérent avec le reste du
// pipeline où une target partiellement scannée est l'état normal.
package target

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"reconmcp/internal/config"
	"reconmcp/internal/state"
)

// Noms des fichiers produits dans output_dir (= targets/<nom>/).
const (
	ReconFile            = "recon.json"
	FunctionalityMapFile = "functionality_map.json"
	FindingsFile         = "findings.md"
)

// sampleSize borne le nombre de lignes d'exemple conservées par fichier
// dans functionality_map.json : assez pour juger du contenu, pas de quoi
// recopier des milliers d'URLs (même principe que les résumés MCP).
const sampleSize = 10

// Clés logiques (Output.Files) utilisées pour dériver les compteurs d'actifs
// de recon.json. Documentées ici en un seul endroit : si un module ajoute
// une sortie pertinente, l'étendre ici.
var assetKeys = struct {
	subdomains, aliveHosts, urls, vhosts, originIPs, takeover string
}{
	subdomains: "all_subs",
	aliveHosts: "alive_subs",
	urls:       "all_urls",
	vhosts:     "vhosts_found",
	originIPs:  "origin_ip_candidates",
	takeover:   "takeover_candidates",
}

// urlCategoryKeys sont les clés logiques des fichiers d'URLs catégorisées
// posés par M7 (urldiscovery), reprises telles quelles dans
// functionality_map.json. Ordre fixé pour une sortie déterministe.
var urlCategoryKeys = []string{
	"js_urls", "api_urls", "admin_urls", "auth_urls", "upload_urls",
	"sensitive_urls", "idor_candidates", "redirect_urls", "cloud_creds_urls",
}

// FileData est la vue en mémoire d'un fichier de sortie référencé par un
// module. Produite par un reader (injecté, pour que les builders restent
// testables sans disque).
type FileData struct {
	Lines  int      // nombre de lignes non vides ; -1 si absent/illisible
	Sample []string // jusqu'à sampleSize premières lignes non vides
	Raw    []byte   // contenu brut (utilisé pour le pass-through tech_stack)
	Err    error    // non nil si le fichier n'a pas pu être lu
}

// Reader lit un fichier de sortie. diskReader est l'implémentation réelle ;
// les tests en injectent une fausse.
type Reader func(path string) FileData

// diskReader lit un fichier sur disque. Un fichier absent n'est pas une
// erreur fatale : Lines = -1, le reste vide.
func diskReader(path string) FileData {
	f, err := os.Open(path)
	if err != nil {
		return FileData{Lines: -1, Err: err}
	}
	defer f.Close()

	raw, _ := os.ReadFile(path)
	fd := FileData{Lines: 0, Raw: raw}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fd.Lines++
		if len(fd.Sample) < sampleSize {
			fd.Sample = append(fd.Sample, line)
		}
	}
	if err := sc.Err(); err != nil {
		return FileData{Lines: -1, Err: err}
	}
	return fd
}

// --- recon.json -------------------------------------------------------------

type ReconReport struct {
	Target      string         `json:"target"`
	OrgName     string         `json:"org_name,omitempty"`
	GeneratedAt time.Time      `json:"generated_at"`
	Modules     []ModuleReport `json:"modules"`
	Assets      Assets         `json:"assets"`
}

type ModuleReport struct {
	ID         string       `json:"id"`     // "M1", "M3", "MB"...
	Module     string       `json:"module"` // nom technique (passive, infra...)
	Status     string       `json:"status"` // done|failed|running|interrupted|pending
	Summary    string       `json:"summary,omitempty"`
	Error      string       `json:"error,omitempty"`
	StartedAt  *time.Time   `json:"started_at,omitempty"`
	FinishedAt *time.Time   `json:"finished_at,omitempty"`
	Files      []FileReport `json:"files,omitempty"`
}

type FileReport struct {
	Name  string `json:"name"` // clé logique
	Path  string `json:"path"`
	Lines int    `json:"lines"` // -1 si absent/illisible
}

// Assets agrège les compteurs d'actifs transverses, dérivés des clés
// logiques d'assetKeys. Un compteur reste à 0 si le module correspondant
// n'a pas (encore) tourné.
type Assets struct {
	Subdomains         int `json:"subdomains"`
	AliveHosts         int `json:"alive_hosts"`
	URLs               int `json:"urls"`
	Vhosts             int `json:"vhosts"`
	OriginIPCandidates int `json:"origin_ip_candidates"`
	TakeoverCandidates int `json:"takeover_candidates"`
}

// statusPending est le statut synthétique d'un module de la Roadmap qui n'a
// aucune entrée dans state.json (jamais lancé pour cette target).
const statusPending = "pending"

// BuildReport construit le snapshot recon.json. Déterministe pour un state
// et un reader donnés (modules dans l'ordre de state.Roadmap), donc testable
// sans disque.
func BuildReport(cfg *config.Config, st *state.State, read Reader) ReconReport {
	rep := ReconReport{
		Target:      cfg.Scope.Domain,
		OrgName:     cfg.Scope.OrgName,
		GeneratedAt: time.Now().UTC(),
	}

	// lines cache les comptages pour ne lire chaque fichier qu'une fois,
	// qu'il serve à un ModuleReport ou à un compteur d'Assets.
	lineCache := map[string]int{}
	countOf := func(path string) int {
		if n, ok := lineCache[path]; ok {
			return n
		}
		n := read(path).Lines
		lineCache[path] = n
		return n
	}

	// assetPaths collecte, par clé logique d'asset, le chemin vu dans l'état.
	assetPaths := map[string]string{}

	for _, rm := range state.Roadmap {
		mr := ModuleReport{ID: rm.ID, Module: rm.Module, Status: statusPending}
		if e, ok := st.Entries[rm.Module]; ok {
			mr.Status = string(e.Status)
			mr.Summary = e.Summary
			mr.Error = e.Error
			if !e.StartedAt.IsZero() {
				t := e.StartedAt
				mr.StartedAt = &t
			}
			if !e.FinishedAt.IsZero() {
				t := e.FinishedAt
				mr.FinishedAt = &t
			}
			for _, name := range sortedKeys(e.Files) {
				path := e.Files[name]
				mr.Files = append(mr.Files, FileReport{Name: name, Path: path, Lines: countOf(path)})
				assetPaths[name] = path
			}
		}
		rep.Modules = append(rep.Modules, mr)
	}

	asset := func(key string) int {
		if p, ok := assetPaths[key]; ok {
			if n := countOf(p); n > 0 {
				return n
			}
		}
		return 0
	}
	rep.Assets = Assets{
		Subdomains:         asset(assetKeys.subdomains),
		AliveHosts:         asset(assetKeys.aliveHosts),
		URLs:               asset(assetKeys.urls),
		Vhosts:             asset(assetKeys.vhosts),
		OriginIPCandidates: asset(assetKeys.originIPs),
		TakeoverCandidates: asset(assetKeys.takeover),
	}
	return rep
}

// --- functionality_map.json -------------------------------------------------

type FunctionalityMap struct {
	Target        string                 `json:"target"`
	GeneratedAt   time.Time              `json:"generated_at"`
	AliveHosts    int                    `json:"alive_hosts"`
	TechStack     json.RawMessage        `json:"tech_stack,omitempty"`
	URLCategories map[string]URLCategory `json:"url_categories,omitempty"`
}

type URLCategory struct {
	Count  int      `json:"count"`
	Sample []string `json:"sample,omitempty"`
}

// BuildFunctionalityMap dérive la carte fonctionnelle de M5 (tech_stack,
// alive_subs) et M7 (URLs catégorisées). Les clés logiques absentes de
// l'état (modules pas lancés) sont simplement omises.
func BuildFunctionalityMap(cfg *config.Config, st *state.State, read Reader) FunctionalityMap {
	fm := FunctionalityMap{
		Target:      cfg.Scope.Domain,
		GeneratedAt: time.Now().UTC(),
	}

	// Chemins par clé logique, tous modules confondus.
	paths := map[string]string{}
	for _, e := range st.Entries {
		for name, p := range e.Files {
			paths[name] = p
		}
	}

	if p, ok := paths[assetKeys.aliveHosts]; ok {
		if n := read(p).Lines; n > 0 {
			fm.AliveHosts = n
		}
	}
	if p, ok := paths["tech_stack"]; ok {
		if fd := read(p); fd.Err == nil && json.Valid(fd.Raw) {
			fm.TechStack = json.RawMessage(fd.Raw)
		}
	}
	for _, key := range urlCategoryKeys {
		p, ok := paths[key]
		if !ok {
			continue
		}
		fd := read(p)
		if fd.Lines < 0 {
			continue
		}
		fm.URLCategories = ensureMap(fm.URLCategories)
		fm.URLCategories[key] = URLCategory{Count: fd.Lines, Sample: fd.Sample}
	}
	return fm
}

// --- findings.md ------------------------------------------------------------

// RenderFindings produit le résumé humain. Pur (ne lit rien) : il ne fait
// que mettre en forme un ReconReport et une FunctionalityMap déjà construits.
func RenderFindings(rep ReconReport, fm FunctionalityMap) string {
	var b strings.Builder
	title := rep.Target
	if title == "" {
		title = "(domaine non défini)"
	}
	fmt.Fprintf(&b, "# Findings — %s\n\n", title)
	if rep.OrgName != "" {
		fmt.Fprintf(&b, "**Organisation :** %s\n\n", rep.OrgName)
	}
	fmt.Fprintf(&b, "_Généré le %s (UTC)._\n\n", rep.GeneratedAt.Format("2006-01-02 15:04"))

	b.WriteString("## Actifs\n\n")
	fmt.Fprintf(&b, "- Sous-domaines : **%d**\n", rep.Assets.Subdomains)
	fmt.Fprintf(&b, "- Hosts vivants : **%d**\n", rep.Assets.AliveHosts)
	fmt.Fprintf(&b, "- URLs découvertes : **%d**\n", rep.Assets.URLs)
	fmt.Fprintf(&b, "- Vhosts : **%d**\n", rep.Assets.Vhosts)
	fmt.Fprintf(&b, "- Candidats origin IP : **%d**\n", rep.Assets.OriginIPCandidates)
	fmt.Fprintf(&b, "- Candidats takeover : **%d**\n\n", rep.Assets.TakeoverCandidates)

	b.WriteString("## Modules\n\n")
	b.WriteString("| Module | Statut | Résumé |\n|---|---|---|\n")
	for _, m := range rep.Modules {
		summary := m.Summary
		if m.Status == "failed" && m.Error != "" {
			summary = m.Error
		}
		fmt.Fprintf(&b, "| %s %s | %s | %s |\n", m.ID, m.Module, m.Status, mdCell(summary))
	}
	b.WriteString("\n")

	// Signaux à revoir en priorité : les catégories d'URLs sensibles.
	highlights := []string{"sensitive_urls", "cloud_creds_urls", "admin_urls", "idor_candidates"}
	var shown bool
	for _, key := range highlights {
		cat, ok := fm.URLCategories[key]
		if !ok || cat.Count == 0 {
			continue
		}
		if !shown {
			b.WriteString("## À revoir en priorité (URLs)\n\n")
			shown = true
		}
		fmt.Fprintf(&b, "### %s (%d)\n\n", key, cat.Count)
		for _, s := range cat.Sample {
			fmt.Fprintf(&b, "- `%s`\n", s)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Artifacts liste les chemins des fichiers écrits par Write.
type Artifacts struct {
	Recon            string
	FunctionalityMap string
	Findings         string
}

// Build construit le rapport et la carte fonctionnelle depuis le disque
// (reader réel), sans rien écrire. Utile pour exposer les compteurs/statuts
// (ex. handlers MCP recon_status / recon_report) sans relire les fichiers
// soi-même ni dupliquer la logique d'agrégation.
func Build(cfg *config.Config, st *state.State) (ReconReport, FunctionalityMap) {
	return BuildReport(cfg, st, diskReader), BuildFunctionalityMap(cfg, st, diskReader)
}

// Write construit les trois artefacts et les écrit dans cfg.OutputDir.
// Utilise le reader disque réel. À appeler une fois la recon (ou une partie)
// terminée ; se contente de ce que state.json contient à cet instant.
func Write(cfg *config.Config, st *state.State) (Artifacts, error) {
	return write(cfg, st, diskReader)
}

// write isole l'injection du reader pour les tests.
func write(cfg *config.Config, st *state.State, read Reader) (Artifacts, error) {
	dir := cfg.OutputDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Artifacts{}, err
	}

	rep := BuildReport(cfg, st, read)
	fm := BuildFunctionalityMap(cfg, st, read)
	findings := RenderFindings(rep, fm)

	art := Artifacts{
		Recon:            filepath.Join(dir, ReconFile),
		FunctionalityMap: filepath.Join(dir, FunctionalityMapFile),
		Findings:         filepath.Join(dir, FindingsFile),
	}
	if err := writeJSON(art.Recon, rep); err != nil {
		return art, err
	}
	if err := writeJSON(art.FunctionalityMap, fm); err != nil {
		return art, err
	}
	if err := os.WriteFile(art.Findings, []byte(findings), 0o644); err != nil {
		return art, err
	}
	return art, nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// --- helpers ----------------------------------------------------------------

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func ensureMap(m map[string]URLCategory) map[string]URLCategory {
	if m == nil {
		return map[string]URLCategory{}
	}
	return m
}

// mdCell neutralise les pipes et retours à la ligne pour ne pas casser une
// cellule de tableau Markdown.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
