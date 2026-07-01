#!/usr/bin/env python3
"""
fix_tag_filtering.py — Patch nuclei-go tag filtering bug

Fixes 3 files:
  1. pkg/template/template.go  — RawInfo YAML unmarshaling + decodeTagNode + StreamTemplates stats
  2. pkg/repo/repo.go          — templateMeta tags decoding
  3. cmd/nuclei-go/main.go     — diagnostic filter logging

Usage:
  cd ~/nuclei-go
  python3 /path/to/fix_tag_filtering.py

Or copy this script into ~/nuclei-go/ and run:
  python3 fix_tag_filtering.py
"""

import os
import sys


def read_file(path):
    with open(path, "r") as f:
        return f.read()


def write_file(path, content):
    with open(path, "w") as f:
        f.write(content)


def patch_template_go(path):
    """Fix pkg/template/template.go"""
    print(f"[*] Patching {path} ...")
    content = read_file(path)
    original = content

    # ── Patch 1a: RawInfo struct ──────────────────────────────────
    old_rawinfo = '''// RawInfo contains template metadata.
type RawInfo struct {
\tName        string   `yaml:"name"`
\tAuthor      string   `yaml:"author"`
\tSeverity    string   `yaml:"severity"`
\tDescription string   `yaml:"description"`
\tTags        []string `yaml:"tags"`
\tReference   []string `yaml:"reference"`
\tMetadata    map[string]interface{} `yaml:"metadata"`
}'''

    new_rawinfo = '''// RawInfo contains template metadata.
// It implements UnmarshalYAML to handle both formats of the "tags" field
// found in nuclei-templates:
//   - comma-separated string:  tags: cve,rce
//   - YAML sequence:           tags: [cve, rce]
type RawInfo struct {
\tName        string   `yaml:"name"`
\tAuthor      string   `yaml:"author"`
\tSeverity    string   `yaml:"severity"`
\tDescription string   `yaml:"description"`
\tTags        []string `yaml:"-"` // decoded manually via UnmarshalYAML
\tReference   []string `yaml:"reference"`
\tMetadata    map[string]interface{} `yaml:"metadata"`

\t// internal: raw YAML node for tags (used for dual-format decoding)
\ttagsNode yaml.Node `yaml:"tags"`
}

// UnmarshalYAML decodes RawInfo with special handling for the "tags" field,
// which can be either a comma-separated string or a YAML list.
func (ri *RawInfo) UnmarshalYAML(value *yaml.Node) error {
\t// Use an alias type to avoid infinite recursion.
\ttype Alias RawInfo
\taux := &struct {
\t\tTags yaml.Node `yaml:"tags"`
\t\t*Alias
\t}{
\t\tAlias: (*Alias)(ri),
\t}
\tif err := value.Decode(aux); err != nil {
\t\treturn err
\t}
\tri.Tags = decodeTagNode(&aux.Tags)
\treturn nil
}

// decodeTagNode decodes a YAML node into a []string tag list.
// Handles both scalar ("cve,rce") and sequence (["cve", "rce"]) formats.
func decodeTagNode(node *yaml.Node) []string {
\tswitch node.Kind {
\tcase yaml.ScalarNode:
\t\tvar tags []string
\t\tfor _, t := range strings.Split(node.Value, ",") {
\t\t\tt = strings.TrimSpace(t)
\t\t\tif t != "" {
\t\t\t\ttags = append(tags, t)
\t\t\t}
\t\t}
\t\treturn tags
\tcase yaml.SequenceNode:
\t\tvar tags []string
\t\tfor _, child := range node.Content {
\t\t\tt := strings.TrimSpace(child.Value)
\t\t\tif t != "" {
\t\t\t\ttags = append(tags, t)
\t\t\t}
\t\t}
\t\treturn tags
\t}
\treturn nil
}'''

    if old_rawinfo in content:
        content = content.replace(old_rawinfo, new_rawinfo)
        print("    [+] Patched RawInfo struct + UnmarshalYAML + decodeTagNode")
    else:
        print("    [!] RawInfo block not found (already patched or different formatting)")

    # ── Patch 1b: StreamTemplates — add stats logging ──────────────
    old_stream = '''func StreamTemplates(root string, filter Filter) <-chan *ExecutionGraph {
\tch := make(chan *ExecutionGraph, 32)
\tgo func() {
\t\tdefer close(ch)
\t\t_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
\t\t\tif err != nil {
\t\t\t\treturn nil // skip unreadable entries
\t\t\t}
\t\t\tif d.IsDir() {
\t\t\t\treturn nil
\t\t\t}
\t\t\tif !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
\t\t\t\treturn nil
\t\t\t}
\t\t\ttpl, err := LoadAndCompile(path)
\t\t\tif err != nil {
\t\t\t\treturn nil // skip invalid templates
\t\t\t}
\t\t\tif filter.Matches(tpl) {
\t\t\t\tch <- tpl
\t\t\t}
\t\t\treturn nil
\t\t})
\t}()
\treturn ch
}'''

    new_stream = '''func StreamTemplates(root string, filter Filter) <-chan *ExecutionGraph {
\tch := make(chan *ExecutionGraph, 32)
\tgo func() {
\t\tdefer close(ch)
\t\tvar totalYAML, loadErrors, filterSkips, emitted int
\t\t_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
\t\t\tif err != nil {
\t\t\t\treturn nil // skip unreadable entries
\t\t\t}
\t\t\tif d.IsDir() {
\t\t\t\treturn nil
\t\t\t}
\t\t\tif !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
\t\t\t\treturn nil
\t\t\t}
\t\t\ttotalYAML++
\t\t\ttpl, err := LoadAndCompile(path)
\t\t\tif err != nil {
\t\t\t\tloadErrors++
\t\t\t\treturn nil // skip invalid templates
\t\t\t}
\t\t\tif filter.Matches(tpl) {
\t\t\t\temitted++
\t\t\t\tch <- tpl
\t\t\t} else {
\t\t\t\tfilterSkips++
\t\t\t}
\t\t\treturn nil
\t\t})
\t\tif totalYAML > 0 {
\t\t\tfmt.Fprintf(os.Stderr, "[*] Template stats for %s: %d YAML files, %d loaded, %d filter-skipped, %d emitted, %d errors\\n",
\t\t\t\troot, totalYAML, totalYAML-loadErrors, filterSkips, emitted, loadErrors)
\t\t}
\t}()
\treturn ch
}'''

    if old_stream in content:
        content = content.replace(old_stream, new_stream)
        print("    [+] Patched StreamTemplates with stats logging")
    else:
        print("    [!] StreamTemplates block not found (already patched or different formatting)")

    if content != original:
        write_file(path, content)
        print(f"    [OK] {path} saved")
        return True
    else:
        print(f"    [SKIP] {path} — no changes needed")
        return False


def patch_repo_go(path):
    """Fix pkg/repo/repo.go"""
    print(f"[*] Patching {path} ...")
    content = read_file(path)
    original = content

    old_meta = '''// templateMeta is a minimal YAML struct for indexing only.
type templateMeta struct {
\tID   string `yaml:"id"`
\tInfo struct {
\t\tSeverity string   `yaml:"severity"`
\t\tTags     []string `yaml:"tags"`
\t} `yaml:"info"`
}

func readTemplateMeta(path string) (templateMeta, error) {
\tf, err := os.Open(path)
\tif err != nil {
\t\treturn templateMeta{}, err
\t}
\tdefer f.Close()

\tvar meta templateMeta
\tdec := yaml.NewDecoder(f)
\terr = dec.Decode(&meta)
\treturn meta, err
}'''

    new_meta = '''// templateMeta is a minimal YAML struct for indexing only.
type templateMeta struct {
\tID   string `yaml:"id"`
\tInfo struct {
\t\tSeverity string      `yaml:"severity"`
\t\tTags     []string    `yaml:"-"` // decoded manually
\t\ttagsNode yaml.Node   `yaml:"tags"`
\t} `yaml:"info"`
}

func readTemplateMeta(path string) (templateMeta, error) {
\tf, err := os.Open(path)
\tif err != nil {
\t\treturn templateMeta{}, err
\t}
\tdefer f.Close()

\tvar meta templateMeta
\tdec := yaml.NewDecoder(f)
\terr = dec.Decode(&meta)
\tif err != nil {
\t\treturn templateMeta{}, err
\t}
\t// Decode tags from the raw node
\tmeta.Info.Tags = decodeRepoTagNode(&meta.Info.tagsNode)
\treturn meta, nil
}

// decodeRepoTagNode handles both comma-separated string and YAML list formats.
func decodeRepoTagNode(node *yaml.Node) []string {
\tswitch node.Kind {
\tcase yaml.ScalarNode:
\t\tvar tags []string
\t\tfor _, t := range strings.Split(node.Value, ",") {
\t\t\tt = strings.TrimSpace(t)
\t\t\tif t != "" {
\t\t\t\ttags = append(tags, t)
\t\t\t}
\t\t}
\t\treturn tags
\tcase yaml.SequenceNode:
\t\tvar tags []string
\t\tfor _, child := range node.Content {
\t\t\tt := strings.TrimSpace(child.Value)
\t\t\tif t != "" {
\t\t\t\ttags = append(tags, t)
\t\t\t}
\t\t}
\t\treturn tags
\t}
\treturn nil
}'''

    if old_meta in content:
        content = content.replace(old_meta, new_meta)
        print("    [+] Patched templateMeta + readTemplateMeta + decodeRepoTagNode")
    else:
        print("    [!] templateMeta block not found (already patched or different formatting)")

    if content != original:
        write_file(path, content)
        print(f"    [OK] {path} saved")
        return True
    else:
        print(f"    [SKIP] {path} — no changes needed")
        return False


def patch_main_go(path):
    """Fix cmd/nuclei-go/main.go — add diagnostic filter logging"""
    print(f"[*] Patching {path} ...")
    content = read_file(path)
    original = content

    # Insert diagnostic logging after the filter block
    old_filter = '''        // ── Template filter ────────────────────────────────────────────
        filter := tmpl.Filter{
                Severities:  cfg.Severities,
                Tags:        cfg.Tags,
                ExcludeTags: cfg.ExcludeTags,
        }

        // ── Stats counters & reporter ─────────────────────────────────'''

    new_filter = '''        // ── Template filter ────────────────────────────────────────────
        filter := tmpl.Filter{
                Severities:  cfg.Severities,
                Tags:        cfg.Tags,
                ExcludeTags: cfg.ExcludeTags,
        }

        // Diagnostic: show active filters (helps debug tag/severity filtering)
        if !cfg.Silent {
                if len(cfg.Tags) > 0 || len(cfg.ExcludeTags) > 0 || len(cfg.Severities) > 0 {
                        parts := []string{}
                        if len(cfg.Tags) > 0 {
                                parts = append(parts, fmt.Sprintf("tags=%v", cfg.Tags))
                        }
                        if len(cfg.ExcludeTags) > 0 {
                                parts = append(parts, fmt.Sprintf("etags=%v", cfg.ExcludeTags))
                        }
                        if len(cfg.Severities) > 0 {
                                parts = append(parts, fmt.Sprintf("severity=%v", cfg.Severities))
                        }
                        fmt.Fprintf(os.Stderr, "[*] Active filters: %s\\n", strings.Join(parts, " "))
                } else {
                        fmt.Fprintf(os.Stderr, "[*] No tag/severity filters active — loading all templates\\n")
                }
        }

        // ── Stats counters & reporter ─────────────────────────────────'''

    if old_filter in content:
        content = content.replace(old_filter, new_filter)
        print("    [+] Patched diagnostic filter logging")
    else:
        print("    [!] Filter block not found (already patched or different formatting)")

    if content != original:
        write_file(path, content)
        print(f"    [OK] {path} saved")
        return True
    else:
        print(f"    [SKIP] {path} — no changes needed")
        return False


def main():
    # Auto-detect nuclei-go root (script must be run from inside the repo)
    repo_root = os.getcwd()
    required_files = [
        "pkg/template/template.go",
        "pkg/repo/repo.go",
        "cmd/nuclei-go/main.go",
    ]

    # Check all files exist
    for f in required_files:
        full = os.path.join(repo_root, f)
        if not os.path.isfile(full):
            print(f"[ERROR] File not found: {full}")
            print(f"[ERROR] Make sure you run this script from the nuclei-go project root directory.")
            print(f'         cd ~/nuclei-go && python3 {os.path.abspath(__file__)}')
            sys.exit(1)

    # Backup first
    import shutil
    backup_dir = os.path.join(repo_root, "_patch_backup")
    if not os.path.exists(backup_dir):
        for f in required_files:
            dst = os.path.join(backup_dir, f)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(os.path.join(repo_root, f), dst)
        print(f"[*] Backup created at {backup_dir}/\n")
    else:
        print(f"[*] Backup already exists at {backup_dir}/ (not overwriting)\n")

    # Apply patches
    changed = 0
    changed += patch_template_go(os.path.join(repo_root, "pkg/template/template.go"))
    print()
    changed += patch_repo_go(os.path.join(repo_root, "pkg/repo/repo.go"))
    print()
    changed += patch_main_go(os.path.join(repo_root, "cmd/nuclei-go/main.go"))
    print()

    if changed > 0:
        print(f"[OK] {changed} file(s) patched successfully!")
        print()
        print("Next steps:")
        print("  1. Verify the patch looks correct:")
        print(f"     diff -r {backup_dir}/ pkg/ cmd/")
        print()
        print("  2. Rebuild the binary:")
        print("     GOOS=android GOARCH=arm64 go build -o nuclei-go ./cmd/nuclei-go")
        print()
        print("  3. Test tag filtering:")
        print("     ./nuclei-go scan -u https://example.com -t ~/.nuclei-go/templates/cves/ -tags nextjs -stats")
        print()
        print("  4. If something goes wrong, restore from backup:")
        print(f"     cp {backup_dir}/* pkg/template/template.go   # (repeat for each file)")
    else:
        print("[SKIP] No files needed patching (already patched?)")


if __name__ == "__main__":
    main()
