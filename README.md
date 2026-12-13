# team-c-app

Demo repo for the **flat** dependency scan: Trivy and Renovate results merged into one list and
imported into DefectDojo (Organization `team-c`, Asset `team-c-app`, Engagement `Flat scan`,
test `Trivy + Renovate (flat)`).

| Folder | Manifest | Packages |
|---|---|---|
| `web/` | `package.json` + `package-lock.json` | dayjs, json5, ua-parser-js |
| `api/` | `requirements.txt` | PyJWT, tqdm, six |
| `worker/` | `requirements.txt` | pyjwt, zipp |
| `service/` | `pom.xml` | org.jsoup:jsoup |

Each row in DefectDojo is one of:

- `CVE-… in <package> <version>` – a vulnerability Trivy found (severity from Trivy)
- `Update <package> <current> → <new> (patch|minor|major)` – an update Renovate proposes (Info)
- `<package> <version>: no known vulnerability, up to date` (Info)

Package names are written the way Trivy writes them, also for Renovate rows.
The workflow is `.github/workflows/security-scan.yml`, the merge script `.github/scripts/flatten.mjs`.
