// Package mcp expose les modules de recon comme tools MCP (transport stdio),
// conformément à RECON.md. C'est une couche de transport fine : aucun handler
// ne contient de logique métier, chacun recharge la config et réutilise
// exactement le même chemin d'exécution que recon-cli (pipeline.RunOne /
// pipeline.Run, internal/state, internal/target). Décision actée dans
// RECON.md : "CLI et MCP server partagent 100% du code".
//
// Chaque handler renvoie un résumé structuré (statut, compteur, échantillon
// via les fichiers, chemins) et jamais l'output brut complet — un module
// comme M7 peut produire des milliers de lignes qui satureraient le contexte.
package mcp

import (
	"context"
	"fmt"
	"path/filepath"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/pipeline"
	"reconmcp/internal/state"
	"reconmcp/internal/target"
)

const serverName = "recon-mcp"

// ModuleParams est l'entrée commune aux tools "un par module". Comme pour le
// CLI, la config est un fichier YAML édité une fois par target, avec override
// ponctuel du domaine/subs-file au moment de l'appel.
type ModuleParams struct {
	Config   string `json:"config,omitempty" jsonschema:"chemin vers recon.config.yaml (défaut: recon.config.yaml)"`
	Domain   string `json:"domain,omitempty" jsonschema:"override de scope.domain lu dans la config"`
	SubsFile string `json:"subs_file,omitempty" jsonschema:"chemin d'un fichier de sous-domaines (défaut: <output_dir>/subs_passive.txt)"`
	RPS      *int   `json:"rps,omitempty" jsonschema:"plafond global de requêtes/seconde transmis à chaque outil (override de default_rps; 0 = illimité)"`
}

// ModuleResult est le résumé renvoyé par un tool de module : jamais le
// contenu brut, seulement statut + compteur + chemins des fichiers produits.
type ModuleResult struct {
	Module  string            `json:"module"`
	Status  string            `json:"status"` // done | failed
	Summary string            `json:"summary"`
	Count   int               `json:"count"`
	Files   map[string]string `json:"files,omitempty"`
}

// ConfigParams est l'entrée des tools qui ne ciblent pas un module précis
// (status, report, scan sans sélection).
type ConfigParams struct {
	Config string `json:"config,omitempty" jsonschema:"chemin vers recon.config.yaml (défaut: recon.config.yaml)"`
	Domain string `json:"domain,omitempty" jsonschema:"override de scope.domain lu dans la config"`
}

// ScanParams ajoute la sélection de modules à ConfigParams.
type ScanParams struct {
	Config   string   `json:"config,omitempty" jsonschema:"chemin vers recon.config.yaml (défaut: recon.config.yaml)"`
	Domain   string   `json:"domain,omitempty" jsonschema:"override de scope.domain lu dans la config"`
	Modules  []string `json:"modules,omitempty" jsonschema:"sous-ensemble de modules à lancer (défaut: tous les modules câblés)"`
	RPS      *int     `json:"rps,omitempty" jsonschema:"plafond global de requêtes/seconde transmis à chaque outil (override de default_rps; 0 = illimité)"`
	NoCanary bool     `json:"no_canary,omitempty" jsonschema:"désactive le canari 429 qui sonde l'apex pendant le scan"`
}

// ModuleStatus est l'état d'un module dans un rapport/statut.
type ModuleStatus struct {
	ID      string `json:"id"`     // M1, M3, MB...
	Module  string `json:"module"` // nom technique
	Status  string `json:"status"` // done | failed | running | interrupted | pending
	Summary string `json:"summary,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Assets reprend les compteurs transverses de target.Assets (type plat pour
// un schéma de sortie MCP propre, sans dépendre des types internes).
type Assets struct {
	Subdomains         int `json:"subdomains"`
	AliveHosts         int `json:"alive_hosts"`
	URLs               int `json:"urls"`
	Vhosts             int `json:"vhosts"`
	OriginIPCandidates int `json:"origin_ip_candidates"`
	TakeoverCandidates int `json:"takeover_candidates"`
}

type StatusResult struct {
	Target      string         `json:"target"`
	ScanRunning bool           `json:"scan_running"`
	Modules     []ModuleStatus `json:"modules"`
	Assets      Assets         `json:"assets"`
}

type ReportResult struct {
	Target               string `json:"target"`
	ReconJSON            string `json:"recon_json"`
	FunctionalityMapJSON string `json:"functionality_map_json"`
	FindingsMD           string `json:"findings_md"`
	Assets               Assets `json:"assets"`
}

type ScanResult struct {
	Target      string         `json:"target"`
	Interrupted bool           `json:"interrupted"`
	Modules     []ModuleStatus `json:"modules"`
	Report      ReportResult   `json:"report"`
}

// NewServer construit le serveur recon-mcp : un tool `recon_<module>` par
// module câblé, plus `recon_scan`, `recon_status` et `recon_report`.
func NewServer(version string) *sdk.Server {
	s := sdk.NewServer(&sdk.Implementation{Name: serverName, Version: version}, nil)

	for _, name := range pipeline.Names() {
		name := name
		sdk.AddTool(s, &sdk.Tool{
			Name:        "recon_" + name,
			Description: fmt.Sprintf("Lance le module de recon %q sur la target de la config et renvoie un résumé (statut, compteur, fichiers produits), pas le contenu brut.", name),
		}, moduleHandler(name))
	}

	sdk.AddTool(s, &sdk.Tool{
		Name:        "recon_scan",
		Description: "Lance le pipeline de recon complet (ou le sous-ensemble `modules`) en respectant les dépendances, puis écrit le rapport. Appel bloquant jusqu'à la fin du scan.",
	}, scanHandler)
	sdk.AddTool(s, &sdk.Tool{
		Name:        "recon_status",
		Description: "État de la recon pour la target de la config : scan en cours ou non, statut de chaque module, compteurs d'actifs. Ne lance rien.",
	}, statusHandler)
	sdk.AddTool(s, &sdk.Tool{
		Name:        "recon_report",
		Description: "(Re)génère recon.json / functionality_map.json / findings.md depuis l'état courant, sans relancer de module, et renvoie leurs chemins + compteurs.",
	}, reportHandler)

	return s
}

// loadConfig recharge la config et applique l'override de domaine, comme le
// CLI. Renvoie aussi l'output_dir nettoyé.
func loadConfig(path, domainOverride string) (*config.Config, string, error) {
	if path == "" {
		path = "recon.config.yaml"
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, "", err
	}
	if domainOverride != "" {
		cfg.Scope.Domain = domainOverride
	}
	return cfg, filepath.Clean(cfg.OutputDir), nil
}

func moduleHandler(name string) sdk.ToolHandlerFor[ModuleParams, ModuleResult] {
	return func(ctx context.Context, _ *sdk.CallToolRequest, p ModuleParams) (*sdk.CallToolResult, ModuleResult, error) {
		cfg, outputDir, err := loadConfig(p.Config, p.Domain)
		if err != nil {
			return nil, ModuleResult{}, err
		}
		applyRPS(cfg, p.RPS)
		subs := p.SubsFile
		if subs == "" {
			subs = filepath.Join(outputDir, "subs_passive.txt")
		}
		in := modules.Input{
			Domain:    cfg.Scope.Domain,
			OrgName:   cfg.Scope.OrgName,
			SubsFile:  subs,
			OutputDir: outputDir,
		}

		st, err := state.Load(outputDir)
		if err != nil {
			return nil, ModuleResult{}, err
		}
		out, runErr := pipeline.RunOne(ctx, cfg, name, in, st)
		if err := st.Save(); err != nil {
			return nil, ModuleResult{}, fmt.Errorf("module ran but state could not be saved: %w", err)
		}

		res := ModuleResult{Module: name, Status: "done", Summary: out.Summary, Count: out.Count, Files: out.Files}
		if runErr != nil {
			// Échec de module = résultat valide (warn-and-continue), pas une
			// erreur de protocole : le client reçoit le statut et la raison.
			res.Status = "failed"
			res.Summary = runErr.Error()
		}
		return nil, res, nil
	}
}

func scanHandler(ctx context.Context, _ *sdk.CallToolRequest, p ScanParams) (*sdk.CallToolResult, ScanResult, error) {
	cfg, outputDir, err := loadConfig(p.Config, p.Domain)
	if err != nil {
		return nil, ScanResult{}, err
	}
	applyRPS(cfg, p.RPS)
	if p.NoCanary {
		disabled := false
		cfg.BlockingDetection.CanaryEnabled = &disabled
	}
	selected := p.Modules
	if len(selected) == 0 {
		selected = pipeline.DefaultScanModules(cfg)
	}

	release, err := pipeline.AcquireLock(outputDir, selected)
	if err != nil {
		return nil, ScanResult{}, err
	}
	defer release()

	st, err := state.Load(outputDir)
	if err != nil {
		return nil, ScanResult{}, err
	}
	in := modules.Input{
		Domain:    cfg.Scope.Domain,
		OrgName:   cfg.Scope.OrgName,
		SubsFile:  filepath.Join(outputDir, "subs_passive.txt"),
		OutputDir: outputDir,
	}

	// Contexte annulable propre au scan : le canari (onAbort = cancelScan)
	// peut l'arrêter sur 429 persistants, exactement comme le CLI. Même
	// helper partagé pipeline.StartCanary (parité CLI/MCP).
	scanCtx, cancelScan := context.WithCancel(ctx)
	defer cancelScan()
	cancelCanary := pipeline.StartCanary(scanCtx, cfg, cancelScan)
	defer cancelCanary()

	pipeline.Run(scanCtx, cfg, in, selected, st)
	cancelCanary()

	report := writeReport(cfg, st)
	return nil, ScanResult{
		Target:      cfg.Scope.Domain,
		Interrupted: scanCtx.Err() != nil,
		Modules:     moduleStatuses(cfg, st),
		Report:      report,
	}, nil
}

// applyRPS écrase default_rps avec la valeur fournie par l'appel MCP, si
// présente (pointeur non nil). Nil = paramètre absent, la config n'est pas
// touchée. Symétrique du flag CLI `-r`/`--rps` (voir cmd/recon-cli).
func applyRPS(cfg *config.Config, rps *int) {
	if rps != nil && *rps >= 0 {
		cfg.SetDefaultRPS(*rps)
	}
}

func statusHandler(_ context.Context, _ *sdk.CallToolRequest, p ConfigParams) (*sdk.CallToolResult, StatusResult, error) {
	cfg, outputDir, err := loadConfig(p.Config, p.Domain)
	if err != nil {
		return nil, StatusResult{}, err
	}
	st, err := state.Load(outputDir)
	if err != nil {
		return nil, StatusResult{}, err
	}
	_, running := pipeline.Status(outputDir)
	rep, _ := target.Build(cfg, st)
	return nil, StatusResult{
		Target:      cfg.Scope.Domain,
		ScanRunning: running,
		Modules:     moduleStatuses(cfg, st),
		Assets:      toAssets(rep.Assets),
	}, nil
}

func reportHandler(_ context.Context, _ *sdk.CallToolRequest, p ConfigParams) (*sdk.CallToolResult, ReportResult, error) {
	cfg, outputDir, err := loadConfig(p.Config, p.Domain)
	if err != nil {
		return nil, ReportResult{}, err
	}
	st, err := state.Load(outputDir)
	if err != nil {
		return nil, ReportResult{}, err
	}
	return nil, writeReport(cfg, st), nil
}

// writeReport sérialise les 3 fichiers et renvoie le ReportResult MCP. En cas
// d'échec d'écriture, renvoie quand même les compteurs (warn-and-continue) :
// les chemins restent remplis, l'état est dans state.json de toute façon.
func writeReport(cfg *config.Config, st *state.State) ReportResult {
	rep, _ := target.Build(cfg, st)
	res := ReportResult{Target: cfg.Scope.Domain, Assets: toAssets(rep.Assets)}
	if art, err := target.Write(cfg, st); err == nil {
		res.ReconJSON = art.Recon
		res.FunctionalityMapJSON = art.FunctionalityMap
		res.FindingsMD = art.Findings
	}
	return res
}

// moduleStatuses projette le ReconReport de target en liste de ModuleStatus
// (ordre de la Roadmap, modules non lancés inclus en "pending").
func moduleStatuses(cfg *config.Config, st *state.State) []ModuleStatus {
	rep, _ := target.Build(cfg, st)
	out := make([]ModuleStatus, 0, len(rep.Modules))
	for _, m := range rep.Modules {
		out = append(out, ModuleStatus{
			ID:      m.ID,
			Module:  m.Module,
			Status:  m.Status,
			Summary: m.Summary,
			Error:   m.Error,
		})
	}
	return out
}

func toAssets(a target.Assets) Assets {
	return Assets{
		Subdomains:         a.Subdomains,
		AliveHosts:         a.AliveHosts,
		URLs:               a.URLs,
		Vhosts:             a.Vhosts,
		OriginIPCandidates: a.OriginIPCandidates,
		TakeoverCandidates: a.TakeoverCandidates,
	}
}
