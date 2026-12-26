// Package portscan implémente M11 (port_scan_fingerprint), voir RECON.md.
// naabu (découverte de ports ouverts) puis nmap -sV -sC par IP en parallèle
// (borné par ThreadsFor) sur les ports que naabu a trouvés pour cette IP.
//
// Déviation actée par rapport à la commande littérale de RECON.md
// (`nmap -iL open_ports.txt`) : la sortie naabu `-o` est au format
// "ip:port", que `nmap -iL` ne sait pas interpréter (il attend une liste
// d'hosts, pas "host:port"). On parse donc open_ports.txt en
// map[ip][]port pour lancer un nmap ciblé par IP avec les bons `-p`.
package portscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sync/errgroup"

	"reconmcp/internal/config"
	"reconmcp/internal/modules"
	"reconmcp/internal/runner"
)

const Name = "portscan"

// nmapHostTimeout borne la durée d'un `nmap -sV -sC` PAR IP. `-sC` (scripts par
// défaut) peut traîner indéfiniment sur un hôte filtré/lent et manger le budget
// global. `--host-timeout` est la protection idiomatique de nmap : il abandonne
// l'hôte proprement et imprime quand même ce qu'il a déjà, qu'on capture via
// stdout (contrairement à un kill par ctx qui ne laisse rien flusher).
const nmapHostTimeout = "5m"

type Module struct {
	cfg *config.Config
	run *runner.Runner
}

func New(cfg *config.Config, r *runner.Runner) *Module {
	return &Module{cfg: cfg, run: r}
}

func (m *Module) Name() string { return Name }

// DependsOn : consomme ips_asn.txt, la sortie de M3. RECON.md liste M11
// comme "quasi-indépendant" en prose mais son Input déclaré est
// explicitement ips_asn.txt : sans lui, rien à scanner.
func (m *Module) DependsOn() []string { return []string{"infra"} }

func (m *Module) Run(ctx context.Context, in modules.Input) (modules.Output, error) {
	ips := dedupSorted(readLines(filepath.Join(in.OutputDir, "ips_asn.txt")))
	if len(ips) == 0 {
		return modules.Output{}, modules.NoInput("portscan: no IPs found in ips_asn.txt (run infra first)")
	}

	uniqueIPsPath := filepath.Join(in.OutputDir, "unique_ips.txt")
	if err := writeLines(uniqueIPsPath, ips); err != nil {
		return modules.Output{}, fmt.Errorf("portscan: writing unique_ips.txt: %w", err)
	}

	// Débit naabu (paquets/s) : plafond global `-r`/`default_rps` s'il est
	// posé pour ce module, sinon le défaut historique de 2000.
	naabuRate := "2000"
	if r := m.cfg.RPSFor(Name); r > 0 {
		naabuRate = strconv.Itoa(r)
	}

	openPortsPath := filepath.Join(in.OutputDir, "open_ports.txt")
	openPorts := m.runNaabu(ctx, uniqueIPsPath, openPortsPath, []string{"-exclude-ports", "80,443", "-rate", naabuRate})

	var fullScanCount int
	if m.cfg.Modules.FullPorts {
		fullPath := filepath.Join(in.OutputDir, "ports_fullscan.txt")
		full := m.runNaabu(ctx, uniqueIPsPath, fullPath, []string{"-p", "-", "-exclude-ports", "80,443,8080,8000,8888", "-rate", naabuRate})
		fullScanCount = len(full)
	}

	byIP := groupByIP(openPorts)
	nmapPath := filepath.Join(in.OutputDir, "nmap_versions.txt")
	m.runNmap(ctx, byIP, nmapPath)

	files := map[string]string{
		"unique_ips":    uniqueIPsPath,
		"open_ports":    openPortsPath,
		"nmap_versions": nmapPath,
	}
	summary := fmt.Sprintf("%d open ports across %d IPs", len(openPorts), len(byIP))
	if m.cfg.Modules.FullPorts {
		files["ports_fullscan"] = filepath.Join(in.OutputDir, "ports_fullscan.txt")
		summary += fmt.Sprintf(", %d ports found in full scan", fullScanCount)
	}

	return modules.Output{Files: files, Summary: summary, Count: len(openPorts)}, nil
}

// runNaabu écrit sa sortie via -o (RECON.md), puis on la relit pour la
// retourner sous forme de lignes "ip:port" exploitables par le reste du
// module.
func (m *Module) runNaabu(ctx context.Context, ipsPath, outPath string, extraArgs []string) []string {
	args := append([]string{"-l", ipsPath, "-o", outPath}, extraArgs...)
	if _, err := m.run.Run(ctx, "naabu", args, nil); err != nil {
		warn("naabu failed (continuing): %v", err)
	}
	return readLines(outPath)
}

func groupByIP(openPorts []string) map[string][]string {
	byIP := make(map[string][]string)
	for _, line := range openPorts {
		ip, port, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if _, err := strconv.Atoi(port); err != nil {
			continue
		}
		byIP[ip] = append(byIP[ip], port)
	}
	return byIP
}

// runNmap lance un `nmap -sV -sC -p {ports} {ip}` par IP, en parallèle
// (borné par ThreadsFor), et concatène les sorties dans un seul fichier.
func (m *Module) runNmap(ctx context.Context, byIP map[string][]string, outPath string) {
	if len(byIP) == 0 {
		writeLines(outPath, nil)
		return
	}
	threads := m.cfg.ThreadsFor(Name)
	if threads <= 0 {
		threads = 10
	}
	sem := make(chan struct{}, threads)

	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	outputs := make([]string, len(ips))
	var g errgroup.Group
	for i, ip := range ips {
		i, ip := i, ip
		g.Go(func() error {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
			defer func() { <-sem }()

			ports := strings.Join(byIP[ip], ",")
			args := []string{"-sV", "-sC", "--host-timeout", nmapHostTimeout, "-p", ports, ip}
			result, err := m.run.Run(ctx, "nmap", args, nil)
			// Garde le partiel : `--host-timeout` peut faire sortir nmap en code
			// non nul tout en ayant imprimé des résultats utiles ; on ne jette pas
			// ce stdout. On ne journalise l'échec que s'il n'a vraiment rien produit.
			if result != nil {
				outputs[i] = result.Stdout
			}
			if err != nil && (result == nil || strings.TrimSpace(result.Stdout) == "") {
				warn("nmap on %s failed (continuing): %v", ip, err)
			}
			return nil
		})
	}
	g.Wait()

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		warn("creating output dir (continuing): %v", err)
		return
	}
	f, err := os.Create(outPath)
	if err != nil {
		warn("writing nmap_versions.txt (continuing): %v", err)
		return
	}
	defer f.Close()
	for _, out := range outputs {
		f.WriteString(out)
		f.WriteString("\n")
	}
}

func dedupSorted(lines []string) []string {
	set := make(map[string]struct{}, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			set[l] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func readLines(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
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
	fmt.Fprintf(os.Stderr, "portscan: "+format+"\n", args...)
}
