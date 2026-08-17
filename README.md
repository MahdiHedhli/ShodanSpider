# ShodanSpider v3 (local fork)

This fork is a passive IP exporter for Shodan. It never connects to returned
hosts.

It has two modes:

- `facet` parses the anonymous facet page's displayed IP labels. It is limited
  to the one page Shodan exposes there.
- `api` uses Shodan's official host-search API and supports bounded pagination
  when an API key is available.

## Requirements

- Python 3.10+
- `bash` for the wrapper
- Network access to Shodan
- An API key only for `--mode api`

## Anonymous facet mode

```bash
chmod +x shodanspider.sh
./shodanspider.sh -q "product:Ollama port:11434" -o ollama-facet.txt
./shodanspider.sh -q "product:Ollama port:11434" --format json -o ollama-facet.json
```

The facet endpoint currently ignores `page=2`, so `--max-pages` does not create
pagination in this mode. The tool reports that rather than returning repeated
data. The parser reads rendered `<strong>` labels, avoiding the original
script's false IPs created by `%22` inside encoded links.

The normal `/search?query=...&page=N` URL is a separate authenticated search
surface. Without an account/session it returns a login gate rather than the
requested page, so this fork does not pretend that appending `page=N` bypasses
Shodan access controls.

## Official API pagination

```bash
export SHODAN_API_KEY="..."
./shodanspider.sh \
  --mode api \
  -q "product:Ollama port:11434" \
  --max-pages 5 \
  --delay 2 \
  -o ollama-api.txt
```

API pagination consumes Shodan query credits. `--max-pages` is intentionally
bounded and defaults to one page. Pages are deduplicated, and pagination stops
on an empty, short, or repeated page.

Supported output formats are `text`, `json`, and `csv`.

## Tests

```bash
python3 -m unittest -v
```

The tests are offline and cover encoded-link parsing, public-IP filtering,
integer API addresses, deduplication, short-page termination, and repeated-page
termination.

## Scope

Use this only for passive index research within Shodan's terms and your account
permissions. It does not perform network scans, service probes, exploitation,
or inference requests against returned hosts.

The original project is MIT licensed; see [LICENSE](LICENSE).
