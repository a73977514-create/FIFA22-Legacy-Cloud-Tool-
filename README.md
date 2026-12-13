# FIFA22 Legacy Cloud Tool

First-stage cloud API for safe inspection of FIFA 22 `.fifamod`, `.big`, and `.zip` files.

## Current status

- Upload validation (100 MiB limit)
- SHA-256 checksum
- Header/signature inspection
- Printable ASCII string extraction
- Basic FETM / BIG / ZIP signature classification
- No file modification

## Not implemented yet

- Oodle decompression
- BIG archive extraction/repacking
- Legacy FETM `.fifamod` parsing/rebuilding

Do not treat a successful inspection as proof that a mod can be edited or rebuilt.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000/docs`, then use `POST /inspect` to upload a file.

## Deploy on Render

1. Push this repository to GitHub.
2. In Render, create a new Blueprint and select this repository.
3. Render reads `render.yaml`.
4. After deployment, open `/health` and expect `{"status":"ok"}`.

The API is an inspection prototype only. Do not upload copyrighted or private files to a public service unless you are comfortable with its storage and access policy.
