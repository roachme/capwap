# daemon

The AC daemon (`acd`, from `ac.c`) is the CAPWAP control-plane server. It also
exposes a **local management Unix-domain socket** (`/tmp/capwap-ac.sock`,
overridable via `CW_AC_MGMT_SOCK`) that serves live status to the `acctl`
CLI in `../cli`. Query it for the current AC state, the number of attached
WTPs, and each WTP's state:

```sh
build/acctl status
```
