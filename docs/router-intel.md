# Router intelligence database

CardReaver's passive scan catalog describes what was observed over the air. Router intelligence is a separate, optional lookup that annotates a likely device identity and published advisory evidence. It does not establish that a particular unit is vulnerable.

## Data and bounds

`sd-card/intel.tsv` is UTF-8 TSV. The first non-comment line is the version header `cardreaver-intel-v1` followed by the column names. Each subsequent row has 13 cells: `id`, manufacturer, model, hardware, firmware, OUI, match kind, match value, WPS PIN characteristic, vulnerability, affected versions, reference URL, and evidence note. Empty cells mean unknown. `unknown` is an explicit unknown characteristic, never a PIN guess. Match kinds are `model-exact`, `model-prefix`, `ssid-exact`, `ssid-prefix`, or `none` (OUI-only). The parser accepts at most 32 KiB, 128 records, and 1 KiB per line. A malformed header, row, duplicate id, or oversize database rejects the load and preserves the previously loaded records.

The seed has eight rows: exact model entries for NETGEAR WNR614 (CVE-2024-36792); NETGEAR WN604, WNAP210v2, WNAP320, WNDAP350, WNDAP360, and WND930 (CVE-2016-1556); and Motorola MR2600 (CVE-2022-3681). The NETGEAR advisory rows carry each model's fixed firmware threshold separately. These records describe advisory scope; the matcher does not inspect a scanned device's firmware, so a model match does not assert that the scanned unit is vulnerable. Sources: [CVE-2024-36792](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-36792), [NETGEAR CVE-2016-1556 notice](https://kb.netgear.com/30481/CVE-2016-1556-Notification), [CVE-2016-1556](https://nvd.nist.gov/vuln/detail/cve-2016-1556), [CVE-2022-3681](https://cve.mitre.org/cgi-bin/cvename.cgi?name=2022-3681). OUIs and hardware revisions remain unknown because these sources do not establish a safe mapping for a scanned BSSID. Coverage is small and is not exhaustive.

## C++ API

Include `cr/intel.h`; call `RouterIntel::load_text` or `load_file(FileStore&, path)`, then `match(oui, hint, IntelHintSource)`. Use `ConfirmedModel` only for a separately established model identity, `AdvertisedModel` for a model string reported in WPS metadata, and `Ssid` for an SSID-derived hint. Exact confirmed-model evidence is High; exact WPS-advertised model and SSID hits are Medium. Prefix hits are lower confidence (Medium for confirmed model, Low for advertised model or SSID). `None` permits only explicitly OUI-scoped rows, at Low confidence. A row with an OUI requires a supplied exact OUI match; a manufacturer name alone is never used as an OUI. A same-strength tie yields `ambiguous=true` and no record pointer. Advisory details remain accessible on the returned `IntelRecord`; callers should render the citation and affected-version scope.

`RouterIntel::compare_firmware(record, reported, known)` returns `Unknown`, `Unavailable`, `ExactMatch`, or `Different`. It compares only literal exact firmware scope values; range expressions such as “v1.0.18 and earlier” return `Unavailable`. The result is a text comparison, not a vulnerability determination. No seed entry currently uses OUI or SSID matching.

`RouterIntel::bundled_seed()` returns an empty schema seed for deployments that do not load an SD database. This keeps unverified bundled claims out of firmware. The checked-in removable-card seed is separately maintained at `sd-card/intel.tsv`.

Run focused host checks with `tests/run-intel.sh`.
