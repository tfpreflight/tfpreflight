package apilimits

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sync"

	"github.com/tfpreflight/tfpreflight/internal/packs"
)

// formatVersion is the constraints file layout this check reads. A file with
// another number is not read.
const formatVersion = 1

// limit is what AWS accepts for one attribute.
type limit struct {
	Service   string   `json:"service"`
	Operation string   `json:"operation"`
	Member    string   `json:"member"`
	MinLength *int     `json:"min_length"`
	MaxLength *int     `json:"max_length"`
	Pattern   string   `json:"pattern"`
	Enum      []string `json:"enum"`
	Min       *int64   `json:"min"`
	Max       *int64   `json:"max"`

	pattern *regexp.Regexp
}

// table maps a resource type to its attributes' limits.
type table map[string]map[string]*limit

type file struct {
	Format    int                          `json:"format"`
	Version   string                       `json:"provider_version"`
	Resources map[string]map[string]*limit `json:"resources"`
}

// readPack returns the bytes of a pack file. Tests replace it.
var readPack = packs.ReadFile

var (
	mu     sync.Mutex
	loaded = map[string]table{}
)

// load returns the limits for one provider version. It returns nil and no
// error when the pack has no constraints for the version, which is the normal
// case until the pack builder ships them.
func load(version string) (table, error) {
	mu.Lock()
	defer mu.Unlock()
	if t, ok := loaded[version]; ok {
		return t, nil
	}
	data, err := readPack("aws/constraints/constraints-" + version + ".json")
	if errors.Is(err, fs.ErrNotExist) {
		loaded[version] = nil
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := parse(data, version)
	if err != nil {
		return nil, err
	}
	loaded[version] = t
	return t, nil
}

func parse(data []byte, version string) (table, error) {
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("constraints pack: %w", err)
	}
	if f.Format != formatVersion {
		return nil, fmt.Errorf("constraints pack: format %d is not supported", f.Format)
	}
	if f.Version != version {
		return nil, fmt.Errorf("constraints pack: built for provider %s, not %s", f.Version, version)
	}
	t := table{}
	for resource, attributes := range f.Resources {
		for name, l := range attributes {
			if l.Pattern != "" {
				// A pattern Go cannot read is dropped, not guessed at.
				if re, err := regexp.Compile(l.Pattern); err == nil {
					l.pattern = re
				}
			}
			if t[resource] == nil {
				t[resource] = map[string]*limit{}
			}
			t[resource][name] = l
		}
	}
	return t, nil
}
