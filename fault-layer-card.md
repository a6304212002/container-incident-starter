# Fault layer card

The diagnostic scripts in this kit are strictly read-only: they only run inspection commands (get, describe, logs, events, inspect, stats) and refuse any command that changes state. They never read Kubernetes Secrets or container environment variables. With --out they refuse to overwrite an existing file unless --force-overwrite is given. Only the Pro drill scripts create or modify resources, and they run only against local disposable Docker containers and local kind clusters.

| Symptom | First layer to inspect | Read-only starting point |
| --- | --- | --- |
| OOMKilled or exit 137 | container memory limit / node memory | `kubectl describe pod` and last terminated state |
| CrashLoopBackOff | application process exit | `kubectl logs` and restart count |
| ImagePullBackOff | image name, tag, and node image cache | `kubectl describe pod` events |
| Pending | scheduler, requests, selectors, PVC | `kubectl get events` |
| Probe failure | readiness or liveness path | `kubectl describe pod` |
| Empty Service endpoints | selector and pod labels | `kubectl get endpoints` |
| PVC Pending | StorageClass and provisioner | `kubectl get pvc` |
| Node NotReady | kubelet and node conditions | `kubectl get nodes` |
