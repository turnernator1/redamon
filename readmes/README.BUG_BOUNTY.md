# Bug bounty safe mode

RedAmon can run in **`deployment_mode=bug_bounty`** so the stack behaves as a **human-in-the-loop, scope-aware assistant**: hypotheses and non-destructive validation only—no Metasploit MCP, no interactive shell, no Hydra, no arbitrary code execution on the Kali sandbox, and no transitions into exploitation/post-exploitation agent phases.

## Enabling

1. **`redamon.sh` (typical)** — bug bounty overlay + env (persists in `.bug-bounty-enabled` so `down`/`update` use the same compose files):

   ```bash
   sudo ./redamon.sh up bounty
   ```

   Other combinations:

   ```bash
   sudo ./redamon.sh install --bounty    # first-time install in safe mode
   sudo ./redamon.sh up dev bounty       # dev + hot-reload + bounty overlay
   sudo ./redamon.sh up                  # normal mode (clears bug bounty flag)
   ```

   To turn **off** bug bounty compose overlay, run `./redamon.sh up` without `bounty` (removes `.bug-bounty-enabled`).

2. **Docker Compose manually** — same as the script:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.bounty.yml up -d
   ```

   This sets `DEPLOYMENT_MODE=bug_bounty` on the agent, `kali-sandbox`, `recon-orchestrator`, and `webapp`.

2. **Per project** — in the project form, **Target → Program mode & scope → Deployment mode → Bug bounty safe**. This persists to PostgreSQL and is applied when the agent loads project settings.

## What changes

- **MCP**: Metasploit server is not started; `kali_shell`, `execute_code`, `execute_hydra`, and Metasploit tools are not registered on the agent.
- **Nuclei**: Custom template paths, `-it`, and Interactsh are blocked; severity defaults to informational–high unless you specify `-severity` yourself.
- **Agent**: `TOOL_PHASE_MAP` is replaced with a safe allowlist; phase transitions to exploitation/post-exploitation are rejected; `execute_validation_probe` is available for header checks and safe two-URL comparison.
- **GVM**: The Greenbone stack is **opt-in** — start with `docker compose --profile gvm up -d` (or add `--profile gvm` alongside the bounty overlay).

## Compliance

You remain responsible for program rules, rate limits, and manual verification. This mode **reduces** risky automation; it does not replace reading the vendor’s bug bounty policy.

## Related files

- [`docker-compose.bounty.yml`](../docker-compose.bounty.yml)
- [`redamon_policy/`](../redamon_policy/) (scope + rate helpers)
- [`agentic/project_settings.py`](../agentic/project_settings.py) (`apply_bug_bounty_defaults`)
