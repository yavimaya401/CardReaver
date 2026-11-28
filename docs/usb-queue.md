# CardReaver USB command queue

Run one local worker in normal macOS Terminal. It accesses only the CardReaver
workspace's `.usb-queue` directory and `/dev/cu.usbmodem*` serial devices. It
uses the existing `usb-control.py` CRCTL validator and `Session` at 38400 baud.
It never invokes a shell or accepts firmware-write commands.

```sh
cd "$HOME/.codex/.chatgpt-projects/g-p-6a924a1f93bc819188d1932772e1fefb/CardReaver" && \
  .pio-venv/bin/python scripts/usb-queue.py
```

If more than one USB modem is connected, specify the Cardputer explicitly:

```sh
.pio-venv/bin/python scripts/usb-queue.py --port /dev/cu.usbmodem1101
```

The worker locks the queue against a second worker, opens one serial session,
sends `PING`, then keeps that connection open. When the cable or device resets,
the active request fails without replay; the next request attempts reconnection.
Press Ctrl-C to stop. The `status.json` file reports the worker PID, readiness,
and selected port.

## Queue format

The fixed queue is `CardReaver/.usb-queue/` with private `inbox/`, `working/`,
and `results/` directories. A producer writes a complete temporary JSON file,
then atomically renames it to `inbox/<32-lowercase-hex-id>.json`. Example:

```json
{"id":"0123456789abcdef0123456789abcdef","commands":["STATE"],"timeout":3}
```

Only `PING`, `STATE`, `KEY X`, `KEY ENTER`, `KEY BACK`, and bounded `WAIT`
commands accepted by `usb-control.py` are permitted. Requests contain 1–8
commands, each reply timeout is 0.1–5 seconds, and the sum of command deadlines
and WAIT durations cannot exceed 25 seconds. Queue files are capped at 16 KiB.
The worker claims each request once into `working/`, and atomically publishes
`results/<same-id>.json` with `id`, `ok`, `lines`, and, on failure, `error`.
Partial command sequences are never replayed. The worker refuses new work when
128 files are pending or 256 results are retained; inspect/archive results
before continuing.

The request producer must use only the workspace queue, validate its generated
UUID, and use atomic file creation/rename. Never place credentials in a request.
CRCTL lines may include diagnostic SSIDs; results stay in this workspace and
should be handled accordingly.

## USB maintenance (explicit, opt-in)

Maintenance requires the explicit `--maintenance` option. Only one queue worker
can hold the queue lock. Start the maintenance helper only from the CardReaver
directory with the pinned project Python:

```sh
cd "$HOME/.codex/.chatgpt-projects/g-p-6a924a1f93bc819188d1932772e1fefb/CardReaver"
.pio-venv/bin/python scripts/usb-queue.py --maintenance
```

The first operation is a read-only ROM probe. The helper independently probes
the bootloader at 38400 baud. A flash request is authorized only when a separate
one-use record exists at `.usb-queue/approvals/<request-id>.json`; approval is
not carried in the queue request. The record must be an owned, single-link,
regular 0600 file in the private 0700 approvals directory, with exactly these
fields (the offset is a JSON number):

```json
{"id":"0123456789abcdef0123456789abcdef","sha256":"0000000000000000000000000000000000000000000000000000000000000000","mac":"d8:85:ac:a4:39:a0","offset":65536,"expires_at":1800000000}
```

`expires_at` is Unix time in seconds and must be current, no more than ten
minutes in the future. The ID must match the queued request, the digest must
match both the request and the project-fixed release image, and the MAC and
offset must match the fixed target and app slot. The worker unlinks a valid
record before entering transport, so it can authorize only one attempt. Invalid,
missing, expired, or reused records fail closed. Queue envelopes remain exact:
`{id,op}` for `probe` and `reset`, and
`{id,op:"flash-app",sha256:<lowercase 64 hex>}` for an application flash. No
other fields or operations are accepted.

The approval directory is a same-user workspace trust boundary: a process with
the workspace user's access can write a record. The Work controller must create
the record only after explicit human consent for the exact request, image hash,
target MAC, and app offset; queue contents or request flags alone never count as
consent. `status.json` reports `approval_mode: "workspace-v1"` when maintenance
is enabled, allowing the controller to confirm the running helper supports this
contract without submitting a flash request. The current helper process must be
restarted once after updating this script to activate the contract.

Release inputs are fixed to `.usb-release/firmware.bin`,
`.usb-release/partitions.bin`, and `.usb-release/boot_app0.bin`. The bundled,
pinned esptool v4.11 is used; `flash-app` writes only the application at
offset `0x10000`. A rejected approval, failed probe, missing release file, or
transport error produces a failure result and never retries a claimed job.
The helper cannot run automatically at startup. Maintenance mode must be
explicitly enabled for the running worker. Each flash requires a new
request-bound record; an approval is consumed before transport and is never
replayed.
