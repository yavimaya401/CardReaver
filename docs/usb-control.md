# USB control CLI

`scripts/usb-control.py` is a deliberately small USB serial client. It sends
each explicit positional command as newline-terminated ASCII at 38400 baud
(override with `--baud`), waits at most `--timeout` seconds per command, and
prints only protocol replies. Boot logs and other unsolicited lines are
ignored. `CRCTL ERR` or a missing reply stops the batch with a non-zero exit.
`WAIT N` (N = 1–15) is host-only: it keeps the same opened port and drains
output for N seconds without sending a device command. During a wait, a
`[CardReaver] boot;` line fails immediately, preventing an accidental restart
of a scan after a reboot.
Pass `--show-logs` to also print complete unsolicited `[CardReaver]` lines
(useful for checking results such as SD mount diagnostics); protocol filtering
and deadlines are unchanged.

The port is never guessed: pass an exact device with `--port`. The client
configures DTR and RTS low before opening it. It accepts only `PING`, `STATE`,
`KEY ENTER`, `KEY BACK`, or `KEY X` where X is one printable ASCII non-space
character; it cannot send arbitrary bytes or flash firmware.

Use the project environment:

```sh
CardReaver/.pio-venv/bin/python CardReaver/scripts/usb-control.py \
  --port /dev/cu.usbmodemXXXX PING STATE
```

The following batch verifies synthetic discovery and menu navigation without
manual button presses (the expected state fields are emitted by firmware):

```sh
CardReaver/.pio-venv/bin/python CardReaver/scripts/usb-control.py \
  --port /dev/cu.usbmodemXXXX \
  PING 'KEY D' STATE 'KEY J' 'KEY ENTER' STATE 'KEY BACK' STATE
```

Run this only after identifying the intended device. No relay server is used.
