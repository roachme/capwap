# acctl — CAPWAP AC CLI

`acctl` is a small local CLI that connects to the **AC daemon** over its
management Unix-domain socket and prints the current state of the AC: the
number of attached WTPs and each WTP's live protocol state.

## Build

```sh
make -C ac/cli          # -> build/acctl
```

or from the repo root:

```sh
make build              # builds the daemon (acd) and acctl together
```

## Usage

```sh
# Human-readable status table
build/acctl status

# Machine-readable JSON
build/acctl status --json

# Against a non-default management socket
build/acctl status --sock /run/capwap-ac.sock
```

Example output:

```
AC:                 CAPWAP-AC-01
Attached WTPs:      1/32

WTP NAME                 STATE            ADDRESS
--------                 -----            -------
WTP-AP-01                RUN              ::ffff:127.0.0.1:36920
```

JSON mode emits a small document for scripting:

```json
{
  "ac_name": "CAPWAP-AC-01",
  "max_wtps": 32,
  "attached_wtps": 1,
  "wtps": [
    { "name": "WTP-AP-01", "state": "RUN", "address": "::ffff:127.0.0.1:36920" }
  ]
}
```

## How it works

The AC daemon exposes a separate, local management endpoint (a Unix-domain
stream socket) in addition to the CAPWAP control plane on UDP 5246. It is
**only** for local management queries and never touches the CAPWAP protocol.
The socket path comes from `CW_AC_MGMT_SOCK` and defaults to
`/tmp/capwap-ac.sock`. Point both the daemon and `acctl` at the same path with
that environment variable (or `acctl --sock <path>`).

### Reaching a containerized AC (compose stand)

When the AC daemon runs inside the compose `ac` container (`make up`), its
`/tmp` is isolated from the host, so the default `/tmp` path is not reachable
from a host `acctl`. The stand binds the repo `build/` dir into the container
and sets `CW_AC_MGMT_SOCK=/capwap-build/capwap-ac.sock`, so the socket appears
on the host as `build/capwap-ac.sock`. `acctl` automatically falls back to
that path, so `./build/acctl status` from the repo root works either way.

The daemon makes the socket world-writable (`0666`) after binding, so a CLI
running as a different user than the daemon (e.g. root in a container) can
still connect.