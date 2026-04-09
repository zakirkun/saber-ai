# Built-in YAML skills (disabled)

SABER no longer ships playbook YAML in this directory. Skills are loaded from:

- `saber/skills/community/airecon_skills/` (Markdown playbooks)
- `$SABER_HOME/skills/` (optional user overrides)

`SkillRegistry.load_builtin()` remains available for development but is not called from `load_all()`.
