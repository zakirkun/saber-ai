# Vendored Assets: airecon-promax

## Source

- **Repository:** <https://github.com/yuusha-project/airecon-promax>
- **Upstream paths:**
  - `airecon/proxy/data/*.json`
  - `airecon/proxy/prompts/*.txt`
  - `airecon/proxy/prompts/phases/*.txt`
- **Branch:** `main`
- **Synchronisation method:** Files are downloaded from `raw.githubusercontent.com`.
  Pin the commit hash in the release notes whenever the vendored files are updated.

## Licence

These assets are redistributed in accordance with the licence of the upstream
**airecon-promax** repository. If the upstream repository does not include an
explicit licence file, the assets should be treated as **all rights reserved** to the
original authors until clarified.

## Intended Use

The bundled data and prompts are provided exclusively for **authorised security
testing and research**. SABER adapts the upstream prompts through its own system
message (`system_saber.txt`) and the `saber.prompts` configuration namespace.

> **Important:** The upstream `system.txt` is written for the AIRecon tool-calling
> convention. Do not use unmodified upstream prompts as the sole agent instructions
> without reviewing and adapting them for the SABER agent loop.

## Updating Vendored Files

To refresh the vendored assets, re-run the synchronisation script or download the
individual files manually:

```text
https://raw.githubusercontent.com/yuusha-project/airecon-promax/main/airecon/proxy/data/<filename>.json
https://raw.githubusercontent.com/yuusha-project/airecon-promax/main/airecon/proxy/prompts/<filename>.txt
https://raw.githubusercontent.com/yuusha-project/airecon-promax/main/airecon/proxy/prompts/phases/<filename>.txt
```

After updating, verify that `saber/knowledge/store.py` and `saber/prompts/catalog.py`
still load the new files correctly by running the test suite:

```bash
cd saber-core
python -m pytest tests/ -q
```
