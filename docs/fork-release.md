# Release mod fork (jsell74/KAT)

## Ordine obbligatorio per `workflow_dispatch`

Il job **Upload to the release** usa `gh release upload "$TAG" …`. Se la release GitHub non esiste ancora, **tutti** i job (Linux, Windows, macOS) falliscono in upload con `release not found` — anche quando build e test sono ok.

1. Tag sul fork: `git tag -f kat-mods-vX.Y.Z-<sha> <sha> && git push fork kat-mods-vX.Y.Z-<sha> --force`
2. **Creare la release** (anche solo asset Mac locale):  
   `gh release create kat-mods-vX.Y.Z-<sha> -R jsell74/KAT --title … --notes … [asset …]`
3. Poi **una** di:
   - pubblicazione release → workflow `Release binaries` su evento `release` (consigliato), oppure
   - `gh workflow run release.yml -R jsell74/KAT --ref <branch|tag> -f tag=kat-mods-vX.Y.Z-<sha>`

Mac aarch64: **nessun job CI** in `Release binaries` (evita runner macOS in coda/cancelled). Build locale + `codesign --force --sign -`, poi tar `.sha256` su `gh release upload` insieme agli asset Win/Linux.