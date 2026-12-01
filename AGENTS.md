# eKYC — instructions agents

## Tests

```bash
python -m pytest tests/ -q
```

## Déploiement production (srv1992558.hstgr.cloud)

SSH : `ssh -i ~/.ssh/afripaie_actions root@srv1992558.hstgr.cloud`, code dans `/var/www/ekyc` (pas de git sur le serveur — scp des fichiers modifiés, puis rebuild).

**Important** : la reconstruction doit inclure les TROIS fichiers compose, sinon l'API perd sa publication sur le port 8300 attendu par nginx (erreur 502 publique) :

```bash
cd /var/www/ekyc
docker compose -p ekyc -f docker-compose.yml -f docker-compose.prod.yml -f deploy/vps/docker-compose.vps.yml up -d --build
```

- nginx hôte (`/etc/nginx/sites-enabled/ekyc.conf` + `ekyc-trusdy.conf`) → `127.0.0.1:8300` ; domaines publics `ekyc.srv1992558.hstgr.cloud` et `ekyc.trusdy.online`.
- Le code est intégré aux images (pas de bind mount) : un simple `docker cp` ne survit pas à une recréation — toujours finir par un rebuild.
- Vérification post-déploiement : `curl -s http://127.0.0.1:8300/health` et `curl -s https://ekyc.srv1992558.hstgr.cloud/verify/X | grep <marqueur>`.
