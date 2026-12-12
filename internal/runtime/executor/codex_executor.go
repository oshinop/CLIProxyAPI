package executor

import (
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
)

type CodexExecutor struct {
	cfg     *config.Config
	privacy helps.CodexPrivacy
}

func NewCodexExecutor(cfg *config.Config) *CodexExecutor {
	var authDir string
	if cfg != nil {
		authDir = cfg.AuthDir
	}
	return &CodexExecutor{cfg: cfg, privacy: helps.NewCodexPrivacy(authDir)}
}

func (e *CodexExecutor) Identifier() string { return "codex" }

func (e *CodexExecutor) modelLevelCooling() bool {
	return e != nil && e.cfg != nil && e.cfg.Codex.ModelLevelCooling
}

// SupportsApplyPatch reports the actual executor contract, independent of its provider name.
func (e *CodexExecutor) SupportsApplyPatch() bool { return e != nil }
