# NETSECUREPRO IA

Architecture d'un Security Copilot souverain multi-agents pour M365 / Entra ID, orienté **Zero Trust**, conformité **Loi 25 (Québec)** et garde-fous déterministes.

## Aperçu

- **Préprocesseur local :** filtrage par *allowlist*, masquage PII, hachage salé et `raw_data_excluded: true` avant toute sortie.
- **Workers spécialisés :** collecte en lecture seule et dégradation gracieuse explicite (`partial`, `missing_sources`).
- **Watchdog déterministe :** contrôle des règles et des secrets en priorité, zone grise encadrée et escalade humaine.
- **Rapport CISO :** synthèse structurée avec limites d'analyse et traçabilité des versions de règles/prompts.

## Exécution rapide (Termux / Python standard)

python3 zt_pipeline.py
