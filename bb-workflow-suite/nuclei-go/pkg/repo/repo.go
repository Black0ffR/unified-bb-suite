package repo

import (
    "encoding/json"
    "fmt"
    "io/fs"
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "time"

    "gopkg.in/yaml.v3"
)

const (
    OfficialTemplates = "https://github.com/projectdiscovery/nuclei-templates"
)

type TemplateIndex struct {
    Built      time.Time           `json:"built"`
    ByTag      map[string][]string `json:"by_tag"`
    BySeverity map[string][]string `json:"by_severity"`
    ByID       map[string]string   `json:"by_id"`
    Total      int                 `json:"total"`
}

func UpdateTemplates(src, dst string) error {
    if _, err := os.Stat(dst); os.IsNotExist(err) {
        fmt.Printf("[*] Cloning templates from %s\n", src)
        cmd := exec.Command("git", "clone", "--depth=1", src, dst)
        cmd.Stdout = os.Stdout
        cmd.Stderr = os.Stderr
        return cmd.Run()
    }
    fmt.Printf("[*] Updating templates in %s\n", dst)
    cmd := exec.Command("git", "-C", dst, "pull", "--ff-only")
    cmd.Stdout = os.Stdout
    cmd.Stderr = os.Stderr
    return cmd.Run()
}

func BuildIndex(root string) (*TemplateIndex, error) {
    idx := &TemplateIndex{
        Built:      time.Now(),
        ByTag:      make(map[string][]string),
        BySeverity: make(map[string][]string),
        ByID:       make(map[string]string),
    }
    err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
        if err != nil || d.IsDir() {
            return nil
        }
        if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
            return nil
        }
        meta, err := readTemplateMeta(path)
        if err != nil || meta.ID == "" {
            return nil
        }
        idx.ByID[meta.ID] = path
        sev := strings.ToLower(meta.Info.Severity)
        if sev != "" {
            idx.BySeverity[sev] = append(idx.BySeverity[sev], path)
        }
        for _, tag := range meta.Info.Tags {
            tag = strings.ToLower(tag)
            idx.ByTag[tag] = append(idx.ByTag[tag], path)
        }
        idx.Total++
        return nil
    })
    return idx, err
}

func SaveIndex(idx *TemplateIndex, path string) error {
    if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
        return err
    }
    data, err := json.MarshalIndent(idx, "", "  ")
    if err != nil {
        return err
    }
    return os.WriteFile(path, data, 0644)
}

func LoadIndex(path string) (*TemplateIndex, error) {
    data, err := os.ReadFile(path)
    if err != nil {
        return nil, err
    }
    var idx TemplateIndex
    return &idx, json.Unmarshal(data, &idx)
}

func FilterPaths(idx *TemplateIndex, severities, tags []string) []string {
    if idx == nil {
        return nil
    }
    var paths []string
    seen := make(map[string]bool)
    add := func(p string) {
        if !seen[p] {
            seen[p] = true
            paths = append(paths, p)
        }
    }
    if len(severities) > 0 {
        for _, sev := range severities {
            for _, p := range idx.BySeverity[strings.ToLower(sev)] {
                add(p)
            }
        }
    }
    if len(tags) > 0 {
        for _, tag := range tags {
            for _, p := range idx.ByTag[strings.ToLower(tag)] {
                add(p)
            }
        }
    }
    if len(severities) == 0 && len(tags) == 0 {
        for _, p := range idx.ByID {
            add(p)
        }
    }
    return paths
}

func PrintList(root string, severities, tags []string) error {
    idx, err := BuildIndex(root)
    if err != nil {
        return fmt.Errorf("index build: %w", err)
    }
    paths := FilterPaths(idx, severities, tags)
    if len(paths) == 0 {
        paths = FilterPaths(idx, nil, nil)
    }
    fmt.Printf("Templates (%d/%d):\n", len(paths), idx.Total)
    for _, p := range paths {
        rel, _ := filepath.Rel(root, p)
        meta, _ := readTemplateMeta(p)
        sev := strings.ToLower(meta.Info.Severity)
        fmt.Printf("  [%-8s] %s  (%s)\n", sev, rel, meta.ID)
    }
    return nil
}

type templateMeta struct {
    ID   string `yaml:"id"`
    Info struct {
        Severity string   `yaml:"severity"`
        TagsRaw  yaml.Node `yaml:"tags"`
        Tags     []string `yaml:"-"`
    } `yaml:"info"`
}

func readTemplateMeta(path string) (templateMeta, error) {
    f, err := os.Open(path)
    if err != nil {
        return templateMeta{}, err
    }
    defer f.Close()
    var meta templateMeta
    dec := yaml.NewDecoder(f)
    err = dec.Decode(&meta)
    if err != nil {
        return meta, err
    }
    meta.Info.Tags = decodeTagNode(&meta.Info.TagsRaw)
    return meta, err
}

func decodeTagNode(n *yaml.Node) []string {
    if n == nil {
        return nil
    }
    if n.Kind == yaml.ScalarNode {
        var tags []string
        for _, s := range strings.Split(n.Value, ",") {
            if t := strings.TrimSpace(s); t != "" {
                tags = append(tags, t)
            }
        }
        return tags
    }
    var tags []string
    if err := n.Decode(&tags); err != nil {
        return nil
    }
    return tags
}
