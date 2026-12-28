# container-incident-starter

Free MIT starter for read-only Kubernetes incident triage. This starter covers OOMKilled, CrashLoopBackOff, and ImagePullBackOff.

The paid kit is **Docker + Kubernetes Incident Runbook Kit**. It adds Docker diagnostics, the full scenario library, the safety-action matrix, and Pro fault drills.

The diagnostic scripts in this kit are strictly read-only: they only run inspection commands (get, describe, logs, events, inspect, stats) and refuse any command that changes state. They never read Kubernetes Secrets or container environment variables. With --out they refuse to overwrite an existing file unless --force-overwrite is given. Only the Pro drill scripts create or modify resources, and they run only against local disposable Docker containers and local kind clusters.

## Contents

- `fault-layer-card.md`
- `scripts/k8s_triage.sh`
- `runbooks/oomkilled.md`
- `runbooks/crashloopbackoff.md`
- `runbooks/imagepullbackoff.md`

## Quick start

```bash
bash scripts/k8s_triage.sh -n default --format md
```

Requires bash 4+ and kubectl 1.27 or newer.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Full permissions, no findings |
| 1 | Findings reported |
| 2 | Cannot reach Docker daemon or cluster API |
| 3 | Invalid arguments, denied verb/flag/resource/streaming rejected before exec, or --out exists without --force-overwrite |
| 4 | Degraded privilege |
| 5 | Drill safety guard refusal (Pro drill scripts only) |

## Tested on

- kit_version: 1.0.0
- os: Ubuntu 24.04.5 LTS
- kernel: 6.12.120+
- arch: x86_64
- docker_engine: 29.1.3
- docker_compose: 2.40.3
- containerd_in_kind: 2.3.4
- kubectl_client: v1.37.4
- kind: v0.33.0
- kubernetes_server: v1.37.0
- python: 3.12.3
- python_alt: 3.9.25
- bash: 5.2.21
- bats: 1.10.0
- shellcheck: 0.9.0
- cgroup: v2
- storage_driver: overlay2
- kind_cni: kindnet (default)
- tested_date: 2026-12-28

## Not tested on

- rootless Docker
- Docker Desktop on macOS and Windows
- containerd with nerdctl or crictl
- cgroups v1 hosts
- macOS system bash 3.2
- bash 4.4
- managed Kubernetes EKS/GKE/AKS/OpenShift
- Podman
- Windows containers
- NetworkPolicy enforcement on the default kind CNI
- a second kind/Kubernetes minor version

## Support

Contact the seller through the Gumroad product page or your Gumroad receipt.

## License

MIT. See `LICENSE`.

## Related Field Guides & Companion Kits

- [Container CrashLoopBackOff and OOMKilled first 10 minutes: field guide](https://github.com/a6304212002/dev-incident-tools/blob/main/guides/06-container-crashloop-oom-first-10-min.md)
- [All field guides](https://github.com/a6304212002/dev-incident-tools/tree/main/guides)
- Companion MIT starters:
  - [Git Recovery Starter](https://github.com/a6304212002/git-recovery-starter)
  - [Database Incident Starter](https://github.com/a6304212002/db-incident-starter)
  - [Incident Command Starter](https://github.com/a6304212002/incident-command-starter)
  - [Release Gate Starter](https://github.com/a6304212002/release-gate-starter)
