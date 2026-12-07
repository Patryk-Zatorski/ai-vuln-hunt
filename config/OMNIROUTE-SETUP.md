# OmniRoute setup — public (bulk) lane gateway

OmniRoute is the OpenAI-compatible gateway for the **public lane only** (public
omarchy source + scanner hits → cheap/free models). The sensitive lane never
touches it. See `lanes.yaml`.

## 0. Start it

```bash
sudo bash scripts/omniroute-up.sh
```

Bound to `127.0.0.1:20128` only, with the `/v1` API-key gate on. State lives in
the docker volume `omniroute-data`, so restarts/upgrades keep your config.

> Convenience: `sudo usermod -aG docker $USER` then log out/in lets you run
> `docker ...` (and re-run this script) without sudo. The `docker` group is
> root-equivalent — fine on your own box, worth knowing.

## 1. First visit — dashboard password

Open <http://localhost:20128>, complete the onboarding wizard, set an admin
password. (The password protects the dashboard; the `/v1` API uses a separate
gateway key you create below.)

## 2. Add your Gemini key(s)  →  Providers

Dashboard → **Providers** → add **Google Gemini** → paste your key. Repeat
**Add key** for every Gemini key you have — OmniRoute pools them with
fair-share quotas and skips a key that's cooling down (429) while siblings keep
serving. More keys = more total quota, automatically.

Only the key value goes here; nothing about you is sent. The omarchy source we
triage is public, so sending it to Gemini free leaks nothing (see `lanes.yaml`).

## 3. THE THROUGHPUT TRICK — a per-model fan-out combo  →  Combos

Gemini's free tier meters **each model separately** (its own requests-per-day and
per-minute cap). So spreading one workload across N flash-tier models ≈ **N×**
the free throughput from the *same* key — and the key pool multiplies that again.

Dashboard → **Combos** → **New combo**:

1. **Strategy:** `least-used` (preferred — always picks the model with the most
   headroom) or `round-robin`. Either spreads load across models evenly.
2. **Members:** add every flash/lite model the catalog lists as available for
   your key (open **Models → Catalog** to see them). As of now that's the
   `gemini-*-flash` and `gemini-*-flash-lite` family — add all you can; each one
   is a separate quota bucket. (Don't bother adding `pro` models — slower, tiny
   free caps, and triage doesn't need the horsepower.)
3. **Save** and note the combo's name/id.
4. (Optional, nicer) **Models → Alias** or **model-combo-mappings**: map a
   friendly name like `gemini-fanout` to this combo so clients call one stable
   name. Otherwise call the combo by its id.

Zero-config alternative if you'd rather not build a combo: call model
`auto/cheap` or `auto/thrifty` — OmniRoute's built-in routers that already favor
cheap models. The hand-built `least-used` combo over the flash family gives you
the most control over which quotas you're spreading across, so prefer it.

## 4. Create a gateway key for our pipeline  →  Endpoints / API Keys

Dashboard → **Endpoints** (or **API Keys**) → copy/create a gateway key
(`oma_...`). Put it in `config/.env`:

```
OMNIROUTE_BASE_URL=http://localhost:20128/v1
OMNIROUTE_API_KEY=oma_xxxxxxxx
OMNIROUTE_MODEL=gemini-fanout        # the combo name/alias from step 3
```

## 5. Smoke test

```bash
curl -s http://localhost:20128/v1/chat/completions \
  -H "Authorization: Bearer $OMNIROUTE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gemini-fanout","messages":[{"role":"user","content":"reply OK"}]}' \
  | head -c 400; echo
```

A JSON chat-completion back = wired. Then the triage runner
(`orchestrator/triage_omniroute.py`) drives the bulk lane through this with no
hand-managed model fallback — OmniRoute does the rotation and 429 backoff.
