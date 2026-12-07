# Release checklist

Completed during packaging: frozen 3000-row dataset merge; independent re-audit of the supplied private archive; corrected communication metric; descriptive statistics, Type III ANOVA, HC3/log sensitivity, assumption diagnostics and Wilson intervals; local-path adaptation; original source preservation; exclusion of keys, captures and host/certificate identifiers; syntax and offline statistical reproduction checks.

Before public release:

- Review `docs/LIMITATIONS.md`, especially the different recorded OpenSSL package builds and separate algorithm execution periods. Discuss corrected dataset and published-paper implications with supervisor/coauthors.
- Keep the historical experiment, incomplete ECC run and original validation ZIP privately; retain an immutable backup. Do not silently overwrite historical publication data.
- Test setup on a clean dedicated Ubuntu VM. Run all three `check` modes and optionally pilots. Compare expected TLS version, cipher and group. Document exact packages and Python-linked OpenSSL. New timings will vary.
- Inspect every staged file for sensitive content. The raw PCAP archive is intentionally excluded; arrange controlled evidence access or a separately approved public evidence release if required.
- Decide software/data license, citation and repository metadata with the research team. No license or author list has been invented.
- Create a PRIVATE GitHub repository or private review branch/repository. Push only the contents of this extracted package, not the original dissertation folder or full validation ZIP. Make public only after approval and reproducibility checks.
- Revise dissertation chapters 3–6, appendices and abstract using the same metric definitions and regenerated results. Report effect sizes and sensitivity, not just p-values.
