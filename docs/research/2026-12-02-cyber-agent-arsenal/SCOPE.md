# SCOPE · Cyber Agent Arsenal Run · 2026-12-02

## The question
Which plugins, skills, MCP servers, frameworks, toolchains and harness changes make this Claude Code agent dramatically better at authorized offensive security work, mainly bug bounty hunting on web apps and identity providers?

## The decision it feeds
George picks installs and harness upgrades from a ranked shortlist, then wires them into daily tokens-to-dollars bug bounty workflow (current lead target Auth0, OAuth/OIDC surfaces) starting the next session. No fixed deadline. Baseline expectation: decisions usable immediately after synthesis lands.

## What done looks like
A ranked stack recommendation with exact install commands, a rejected pile with reasons, overlap-filtered against everything already installed, plus wiring blueprints (subagent skeletons, settings, caveats) that can be executed without further research. Companion note saved in the Obsidian vault.

## Limits
- Public sources only. No login walls or paywalls worked around.
- Authorized security testing context throughout. Bug bounty scope discipline respected in every recommendation.
- Vendor self-published material (bestmcp.it, PulseMCP listings, Snyk blog roundups) is allowed but must be flagged vendor-published, never treated as proof of quality.
- Repo stats are checked as of 2026-12-02.

## Freshness
Very fast-moving topic. Every findings table carries "as of 2026-12-02". This run is a snapshot. Weekly delta re-sweeps are offered at delivery and can append to the same RUN_DIR.

## Mechanics
RUN_DIR: ~/projects/Personal/research/2026-12-02-cyber-agent-arsenal/
raw/: hub repos cloned, search dumps pinned. notes/: one note per agent, grouped in mcp/, plugins/, frameworks/, intel/, ops/.
