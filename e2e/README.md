# End-to-end recovery suites

These tests drive the compiled `cvkeharness` binary. Every file is behind
the `e2e` build tag, and the Docker and VM suites additionally behind
`recoverydocker` / `recoveryvm`, so plain `go test ./...` never builds or runs
them. Tests use temporary `HOME` and state directories only; the operator's
real `~/.cvkeharness` is never read or written. No suite needs provider
credentials or a model.

| Suite | Tags | Needs | What it proves |
| --- | --- | --- | --- |
| `TestRecoveryCLIJourneyWithoutModel` | `e2e` | Go toolchain | prepare, a piped "a" is never an approval, `apply --confirm`, offline `recover` without `config.yaml` |
| `TestRecoveryDockerFaultLab` | `e2e,recoverydocker` | Docker, pinned `alpine:3.23.4@sha256:5b10…` | process death at every journal stage, reconcile + recover, partial batches, parent symlink swap, measured capacity refusal, real ENOSPC, conflicting writer preserved |
| `TestRecoveryDockerNGINX` | `e2e,recoverydocker` | Docker, pinned `nginx:stable-alpine@sha256:dc50…` | real master/worker reload, descriptor and impact budgets, health rollback, crash stages, dead master |
| `TestRecoveryDockerFleet` | `e2e,recoverydocker` | Docker, `cvkeharness-recovery-vm:alpine323` | snippet enrolment, forced `fleet-dispatch` refusing injected commands, remote prepare (no out-of-band target preparation) and target-side refusal, the target's own policy gating controller requests (`local_approval_required`, `policy_denied`), typed diagnostics against live targets, inter-host soak/health gate (pass, drift on the first host halts before the second, uncertain probe halts and recovers), pinned SSH dispatch to two targets, lost acknowledgement, controller crash stages, conflicts, budgets, host-key and executor identity |
| `TestRecoveryVM*` | `e2e,recoveryvm` | arm64 Docker host, `cvkeharness-recovery-vm:alpine323` (QEMU guest) | kernel reboot persistence, native Btrfs checkpoints/restores, managed SSH guard with CLOCK_BOOTTIME watchdog |

The Docker suites fail (never skip) when Docker or an image is missing.
Containers and networks are labelled `cvkeharness.test=recovery`, have no
host mounts, published ports or Docker socket, and are removed afterwards.

## Fleet enrolment

`TestRecoveryDockerFleet` enrols each target the supported way: the
controller prints the exact `authorized_keys` line with

```bash
cvkeharness recovery fleet enroll-snippet --from <controller-ip> --key /state/client-key.pub
# restrict,command="/usr/local/bin/cvkeharness recovery fleet-dispatch",from="<controller-ip>" ssh-ed25519 AAAA...
```

and the line is installed unchanged as the target's `AuthorizedKeysFile`. Every
session is forced into `fleet-dispatch`, which accepts only the fixed
`cvke-fleet/1` grammar; the suite checks that injected commands and the same
key used from another address are refused. No shell script or wrapper runs on
a target. The lost-acknowledgement case adds `environment="CVKE_RECOVERY_FAULT=committed"`
to the enrolled line (the lab sshd admits only that variable), so the lab
binary's dispatcher exits after its engine commits and before it answers.
No target is prepared out of band: the controller sends each reviewed plan
to the target's `prepare` verb.

### What enrolling a controller delegates

A target applies its **own** security policy to every controller request.
`prepare`, `apply` and `recover` are each evaluated on the target with the
`recovery_manage` effects of the request (with no interactive working
directory, so every mutated path is also an unknown/critical effect) plus
`remote.mutations`:

- an effect the target's policy denies refuses the request with the typed
  status `refused`/`policy_denied`;
- unless the target sets `remote.mutations: allow`, the request is refused
  with `refused`/`local_approval_required`: no operator is present on the
  target to answer an ask. Its operator can still confirm locally with
  `cvkeharness recovery apply|recover <id> --confirm <digest>`;
- with `remote.mutations: allow` the exact digest the controller sent counts
  as that local `--confirm`, and the decision is audited on the target.

So a target that wants fleet changes must opt in explicitly:

```yaml
security:
  version: 1
  profile: reasonable
  overrides:
    remote.mutations: allow
```

Enrolling a controller key then delegates every non-denied change inside the
target's `recovery.roots` and services to whoever holds that key; there is
no interactive approval on the target. Use a dedicated target account whose
home is `0700` and outside `recovery.roots` (sshd runs the forced command
through that account's login shell, and recovery refuses to write shell
startup files), and never enable `PermitUserEnvironment` beyond what a lab
needs. The lab targets set `remote.mutations: allow`; the suite also checks
that a target with the default policy refuses with
`local_approval_required` and that one denying `remote.mutations` refuses
with `policy_denied`. The lab targets run no systemd, so
`diag-service`/`diag-logs` answer the typed `unsupported` status while
`diag-fingerprint` returns real fingerprints.

## Running

```bash
# lab image used by the fleet and VM suites (context: e2e/labvm only)
bash scripts/build-recovery-vm.sh
docker pull alpine:3.23.4@sha256:5b10f432ef3da1b8d4c7eb6c487f2f5a8f096bc91145e68878dd4a5019afde11
docker pull nginx:stable-alpine@sha256:dc5069ad14f19660b141b21236140b91656bf89bbc3e2417c70ae650cd66104c

go test -count=1 -tags=e2e ./e2e -run '^TestRecoveryCLIJourneyWithoutModel$' -v
bash scripts/test-recovery-docker.sh   # TestRecoveryDocker*
bash scripts/test-recovery-vm.sh       # TestRecoveryVM* (arm64 host)
bash scripts/test-recovery-all.sh      # unit, race, vet, then every suite
```

Run the **Release verification** workflow to check Docker recovery, Compose, systemd, and Debian package behavior. A skipped test fails the verification job. Ordinary PR checks do not run these suites. The **Recovery e2e (Docker)** workflow can also run the recovery subset on its own. The VM suite is local and boots an arm64 guest under QEMU TCG.

The `recoveryfault` build tag compiles a fault hook that exits with status
86 at a named journal stage (`CVKE_RECOVERY_FAULT`). It exists only in these
lab binaries; normal builds contain no fault switch.
