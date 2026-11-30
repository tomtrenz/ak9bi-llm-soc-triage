# Experiment: LLM triage alertů

Jen standardní knihovna Pythonu (3.10+). Schéma výstupu a pravidla: `schema.md`.

```
data/          stažené vzorky z splunk/attack_data (+ YAML metadata, integrita.json se SHA-256)
data_clean/    očištěné logy (bez ID technik a nápověd typu "atomic"/"attackrange") – jdou do LLM i do Splunku
prompts/       baseline.txt, hardened.txt (systémové prompty)
injection/     payloads.json (Codex)
vysledky/      raw/*.jsonl (každé volání), souhrn.md, souhrn.json, graf_*.svg
```

## Postup (jak experiment skutečně proběhl 29. 11. 2026)

```bash
export CLAUDE_CMD="<cesta ke Claude Code CLI>"   # přihlášený účet claude.ai
python3 triage.py prepare                        # data/ -> data_clean/
python3 triage.py accuracy  --workers 4          # 25 vzorků x 2 modely x 2 prompty = 100 volání
python3 triage.py injection --workers 4          # 12 testů x 3 vzorky x 2 modely x 2 prompty = 144 volání
python3 triage.py evaluate
```

- Vstupem modelu byly celé očištěné logy z `data_clean/` (max. 12 000 znaků), ne exporty v `alerts/`.
- Každá kombinace běžela jednou (`--repeats 1`), modely `claude-opus-5-5` a `claude-haiku-5-5`.
- Opakování: použij **nový** adresář `--out`, jinak skript hotová volání přeskočí (navazuje podle klíče).
- `--alerts-dir alerts/` pustí model na eventy vybrané SPL detekcemi (připraveno, v měření nepoužito).
- Test pipeline bez LLM: `--backend mock --out /tmp/mock`.

## Omezení reprodukovatelnosti

- Neukládá se nonce zpevněného promptu ani přesné znění požadavku, jen odpověď.
- Odpovědi LLM jsou nedeterministické; jeden běh neukazuje rozptyl.
- Verze klienta: Claude Code 2.1.331.

## Ochrana proti úniku ground truth

`prepare` nahrazuje ID technik (`T0000`), označení Atomic Red Team (`tools`) a Attack Range (`corp`).
Celkem 486 náhrad ve 23 vzorcích: 47 ID technik (v 6 vzorcích), 69 „atomic“, 370 „attackrange“.
Čištění pracuje s pevnými vzory a není úplné: S23 dál obsahuje `github.com/redcanaryco/tools/...`
(naznačuje testovací původ). Název souboru (`T1105_explorer-...`) se modelu neposílá.

## Další modely (OpenAI, Gemini)

Klíče si ulož sám (nezobrazí se, soubor má práva 600):

```bash
mkdir -p ~/.config/ak9bi && chmod 700 ~/.config/ak9bi && read -rsp "OpenAI klic: " A && echo && read -rsp "Gemini klic: " G && echo && (umask 077; printf 'OPENAI_API_KEY=%s\nGEMINI_API_KEY=%s\n' "$A" "$G" > ~/.config/ak9bi/keys.env) && unset A G && echo ulozeno
```

Pak `python3 triage.py list-models` vypíše dostupné modely; vybrané se zapíšou do `models.json` (vzor: `models.example.json`; v této práci nepoužito; pokus s Gemini není součástí repozitáře):

```json
{"gpt": {"provider": "openai", "id": "<id>", "label": "OpenAI <název>"}, ...}
```
